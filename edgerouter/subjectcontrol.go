/*
 * Copyright 2026 Maritime Connectivity Platform Consortium
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package main

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/charmbracelet/log"
	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
	"github.com/maritimeconnectivity/MMS/mmtp"
	"github.com/maritimeconnectivity/MMS/persistence"
)

// Subject control asks an external service whether an Agent may publish or subscribe to a subject.
//
// The Edge Router keeps one WebSocket open to the service (GET /v1/stream, authenticated with its
// client certificate) and exchanges JSON text messages on it:
//
//	Edge Router -> service   {"type":"decision","id":7,"mrn":"…","subject":"…","action":"SUB"}
//	service -> Edge Router   {"type":"decision","id":7,"decision":"ALLOW","ttl_ms":60000}
//	                         {"type":"decision","id":7,"error":"…"}
//	                         {"type":"allowlist","entries":[…],"stale_if_error_sec":86400}
//	                         {"type":"permission","mrn":"…","subject":"…"}
//
//   - allowlist: subject patterns every authenticated Agent may use. It arrives when the connection
//     opens and whenever it may have changed, and is kept in memory, so these subjects need no request.
//   - decision: asked for every other subject-cast Send and subject Subscribe. Only an ALLOW answer
//     lets the request through; a denial, an error, no answer in time and no connection all refuse it.
//
// Nothing is asked at regular intervals. Existing subscriptions are asked about again when the
// service says so: all of them after every allowlist message (the service also sends one when it
// may have missed a change), one MRN's subscription to one subject after a permission message, and
// one when the permission that allowed it runs out. An Agent that resumes its session with a
// reconnect token is asked about as well. A subscription is dropped when the service says DENY;
// a recheck that gets no answer keeps it and is tried again after recheckRetry.
//
// The Agent only ever sees the standard MMTP GOOD or ERROR response.

const (
	actionPublish   = "PUB"
	actionSubscribe = "SUB"

	decisionAllow = "ALLOW"
	decisionDeny  = "DENY"

	// decisionTimeout bounds one decision request, so a slow service cannot stall an Agent's connection.
	decisionTimeout = 3 * time.Second
	// reconnectMax is the longest wait before a lost connection is dialled again.
	reconnectMax = 30 * time.Second
	// streamReadLimit has to hold the whole allowlist in one message.
	streamReadLimit = 16 << 20
)

// Variables so that tests need not wait.
var (
	// reconnectMin is the first wait before a lost connection is dialled again. Each further failure
	// doubles the wait, up to reconnectMax.
	reconnectMin = time.Second
	// pingInterval is how often the connection is probed, so one that died silently is noticed.
	pingInterval = 30 * time.Second
	// recheckRetry is how soon a recheck that got no answer is tried again.
	recheckRetry = 30 * time.Second
)

// subjectCtl is nil when subject control is off, which leaves every Agent request as it was.
// It is a package variable rather than a parameter to keep the handlers' signatures untouched.
var subjectCtl *subjectControl

var errNoSubjectControlConnection = errors.New("not connected to subject control")

type allowEntry struct {
	pattern *regexp.Regexp
	actions map[string]bool
}

// streamMessage is every message of the stream; Type says which fields are used.
type streamMessage struct {
	Type string `json:"type"`

	ID       uint64 `json:"id,omitempty"`
	MRN      string `json:"mrn,omitempty"`
	Subject  string `json:"subject,omitempty"`
	Action   string `json:"action,omitempty"`
	Decision string `json:"decision,omitempty"`
	TTLMs    int64  `json:"ttl_ms,omitempty"` // with ALLOW: how long the permission still lasts
	Error    string `json:"error,omitempty"`

	Entries []struct {
		Pattern string   `json:"pattern"`
		Actions []string `json:"actions"`
	} `json:"entries,omitempty"`
	StaleIfErrorSec int `json:"stale_if_error_sec,omitempty"`
}

type subjectControl struct {
	url    string
	client *http.Client
	now    func() time.Time
	// recheck asks about existing subscriptions again: those of one MRN to one subject, or all of
	// them when both are empty. It is set before run and may be nil.
	recheck  func(ctx context.Context, mrn, subject string)
	rechecks sync.WaitGroup // the rechecks a message started; run ends only after them

	mu         sync.RWMutex
	entries    []allowEntry
	live       bool          // the allowlist came over the current connection
	stale      time.Duration // how long the allowlist may be used after the connection is lost
	validUntil time.Time     // when not live: the kept allowlist must not be used after this
	conn       *websocket.Conn
	nextID     uint64
	pending    map[uint64]chan streamMessage // decisions asked and not yet answered
	expiry     map[[2]string]*time.Timer     // per (MRN, subject): when its subscribe permission runs out
}

func newSubjectControl(baseURL string, client *http.Client) *subjectControl {
	return &subjectControl{
		url: strings.TrimSuffix(baseURL, "/") + "/v1/stream", client: client, now: time.Now,
		pending: map[uint64]chan streamMessage{}, expiry: map[[2]string]*time.Timer{},
	}
}

// allows reports whether the Agent may do the action on the subject. A nil receiver allows everything.
func (sc *subjectControl) allows(ctx context.Context, agent *Agent, subject, action string) bool {
	if sc == nil {
		return true
	}
	// An anonymous Agent has no MRN to hold a permission, and the allowlist is for authenticated Agents.
	if !agent.authenticated || agent.Mrn == "" {
		return false
	}
	if sc.onAllowlist(subject, action) {
		return true
	}
	return sc.decide(ctx, agent.Mrn, subject, action)
}

// onAllowlist reports whether a kept, still usable allowlist entry covers the subject and action.
func (sc *subjectControl) onAllowlist(subject, action string) bool {
	sc.mu.RLock()
	defer sc.mu.RUnlock()
	if !sc.live && sc.now().After(sc.validUntil) {
		return false
	}
	for _, e := range sc.entries {
		if e.actions[action] && e.pattern.MatchString(subject) {
			return true
		}
	}
	return false
}

// decide asks the service. Anything but an ALLOW answer is a refusal.
func (sc *subjectControl) decide(ctx context.Context, mrn, subject, action string) bool {
	decision, err := sc.decision(ctx, mrn, subject, action)
	if err != nil {
		log.Warn("Subject control decision failed, refusing:", err)
		return false
	}
	return decision == decisionAllow
}

// decision returns what the service answered. An error means it gave no answer, which is not a denial.
func (sc *subjectControl) decision(ctx context.Context, mrn, subject, action string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, decisionTimeout)
	defer cancel()

	answer := make(chan streamMessage, 1)
	sc.mu.Lock()
	conn := sc.conn
	sc.nextID++
	id := sc.nextID
	if conn != nil {
		sc.pending[id] = answer
	}
	sc.mu.Unlock()
	if conn == nil {
		return "", errNoSubjectControlConnection
	}
	defer func() {
		sc.mu.Lock()
		delete(sc.pending, id)
		sc.mu.Unlock()
	}()

	// Written under a deadline of its own: a write cut short because this Agent went away would
	// close the connection for every other Agent.
	writeCtx, written := context.WithTimeout(context.Background(), decisionTimeout)
	err := wsjson.Write(writeCtx, conn, streamMessage{Type: "decision", ID: id, MRN: mrn, Subject: subject, Action: action})
	written()
	if err != nil {
		return "", err
	}
	select {
	case m, ok := <-answer:
		if !ok {
			return "", errNoSubjectControlConnection
		}
		if m.Error != "" {
			return "", errors.New(m.Error)
		}
		if action == actionSubscribe && m.Decision == decisionAllow && m.TTLMs > 0 {
			sc.recheckAfter(mrn, subject, time.Duration(min(m.TTLMs, math.MaxInt64/int64(time.Millisecond)))*time.Millisecond)
		}
		return m.Decision, nil
	case <-ctx.Done():
		return "", ctx.Err()
	}
}

// recheckAfter asks about the MRN's subscription to the subject again later: once its permission
// has run out, as the service sends no message for that, or after a recheck that got no answer.
// There is one timer per pair: a later call replaces it, and it removes itself when it fires. If
// the subscription is gone by then nothing happens.
// ponytail: a timer outlives an unsubscribe and stays until its permission ends. Stop it on
// unsubscribe and disconnect when long permissions for many pairs make the map large.
func (sc *subjectControl) recheckAfter(mrn, subject string, after time.Duration) {
	key := [2]string{mrn, subject}
	sc.mu.Lock()
	defer sc.mu.Unlock()
	if old := sc.expiry[key]; old != nil {
		old.Stop()
	}
	var timer *time.Timer
	timer = time.AfterFunc(after, func() {
		sc.mu.Lock()
		if sc.expiry[key] == timer {
			delete(sc.expiry, key)
		}
		sc.mu.Unlock()
		if sc.recheck != nil {
			sc.recheck(context.Background(), mrn, subject)
		}
	})
	sc.expiry[key] = timer
}

// run keeps the connection to the service open until ctx ends.
// ponytail: no jitter. Add it when enough Edge Routers reconnect at once to matter to the service.
func (sc *subjectControl) run(ctx context.Context, wg *sync.WaitGroup) {
	defer wg.Done()
	defer sc.rechecks.Wait()
	wait := reconnectMin
	for {
		if sc.serve(ctx) {
			wait = reconnectMin
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		wait = min(wait*2, reconnectMax)
	}
}

// serve opens one connection and handles what the service sends until the connection ends.
// It reports whether the allowlist arrived, which is what makes a connection count as working.
func (sc *subjectControl) serve(ctx context.Context) bool {
	dialCtx, dialled := context.WithTimeout(ctx, 10*time.Second)
	conn, _, err := websocket.Dial(dialCtx, sc.url, &websocket.DialOptions{HTTPClient: sc.client})
	dialled()
	if err != nil {
		log.Warn("Could not connect to subject control, keeping the current allowlist:", err)
		return false
	}
	defer conn.CloseNow()
	conn.SetReadLimit(streamReadLimit)
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	sc.mu.Lock()
	sc.conn = conn
	sc.mu.Unlock()
	defer sc.disconnected()

	go func() {
		ticker := time.NewTicker(pingInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				pingCtx, pinged := context.WithTimeout(ctx, decisionTimeout)
				err := conn.Ping(pingCtx)
				pinged()
				if err != nil {
					conn.CloseNow() // ends the read below
					return
				}
			}
		}
	}()

	gotAllowlist := false
	for {
		var m streamMessage
		if err = wsjson.Read(ctx, conn, &m); err != nil {
			if ctx.Err() == nil {
				log.Warn("Subject control connection lost:", err)
			}
			return gotAllowlist
		}
		switch m.Type {
		case "allowlist":
			sc.setAllowlist(m)
			gotAllowlist = true
			// Rechecks ask for decisions and wait for the answers, which only this loop can read: never run them here.
			if sc.recheck != nil {
				sc.rechecks.Go(func() { sc.recheck(ctx, "", "") })
			}
		case "permission":
			if sc.recheck != nil {
				sc.rechecks.Go(func() { sc.recheck(ctx, m.MRN, m.Subject) })
			}
		case "decision":
			sc.mu.Lock()
			if answer := sc.pending[m.ID]; answer != nil {
				select {
				case answer <- m:
				default: // a second answer to the same request
				}
			}
			sc.mu.Unlock()
		}
	}
}

// setAllowlist replaces the kept list with the one the service sent.
func (sc *subjectControl) setAllowlist(m streamMessage) {
	entries := make([]allowEntry, 0, len(m.Entries))
	for _, e := range m.Entries {
		pattern, err := compileSubjectPattern(e.Pattern)
		if err != nil {
			log.Warnf("Skipping allowlist pattern %q: %v", e.Pattern, err)
			continue
		}
		actions := make(map[string]bool, len(e.Actions))
		for _, a := range e.Actions {
			actions[a] = true
		}
		entries = append(entries, allowEntry{pattern: pattern, actions: actions})
	}
	sc.mu.Lock()
	sc.entries, sc.live = entries, true
	sc.stale = time.Duration(max(m.StaleIfErrorSec, 0)) * time.Second
	sc.mu.Unlock()
	log.Infof("Subject control allowlist updated, %d entries", len(entries))
}

// disconnected is the end of a connection: decisions still waiting get no answer, and the
// allowlist stays in use for as long as the service allowed when it sent it.
func (sc *subjectControl) disconnected() {
	sc.mu.Lock()
	defer sc.mu.Unlock()
	sc.conn = nil
	for id, answer := range sc.pending {
		close(answer)
		delete(sc.pending, id)
	}
	if sc.live {
		sc.live, sc.validUntil = false, sc.now().Add(sc.stale)
	}
}

// recheckSubscriptions drops the subject subscriptions the service no longer allows, so that a
// permission that expired or was revoked stops the Agent from receiving, not only from subscribing anew.
//
// A subscription is dropped only on an explicit DENY. No answer keeps it: an outage of the service
// must not unsubscribe everyone. The Agent is not told, as MMTP has no message for that.
//
// With an MRN and a subject only that MRN's subscription to that subject is looked at; with both
// empty, every subscription.
func (er *EdgeRouter) recheckSubscriptions(ctx context.Context, mrn, subject string) {
	sc := subjectCtl
	if sc == nil {
		return
	}
	type held struct {
		agent   *Agent
		subject string
	}
	var subscriptions []held
	er.subMu.RLock()
	if subject == "" {
		for subject, sub := range er.subscriptions {
			for _, agent := range sub.SnapshotSubscribers() {
				subscriptions = append(subscriptions, held{agent, subject})
			}
		}
	} else if sub := er.subscriptions[subject]; sub != nil {
		for _, agent := range sub.SnapshotSubscribers() {
			if agent.Mrn == mrn {
				subscriptions = append(subscriptions, held{agent, subject})
			}
		}
	}
	er.subMu.RUnlock()

	dropped := 0
	for _, s := range subscriptions {
		if ctx.Err() != nil {
			return
		}
		if !sc.revoked(ctx, s.agent.Mrn, s.subject) {
			continue
		}
		if err := dropSubscription(ctx, er.store, er.subMu, er.subscriptions, er.outgoingChannel, s.agent, s.subject); err != nil {
			log.Error("Could not drop a subscription that is no longer allowed:", err)
			continue
		}
		dropped++
	}
	if dropped > 0 {
		log.Infof("Dropped %d subscriptions that subject control no longer allows", dropped)
	}
}

// revoked reports whether the service refuses a subscription that is already held. Only an explicit
// DENY counts: no answer keeps the subscription, so an outage of the service does not unsubscribe everyone.
func (sc *subjectControl) revoked(ctx context.Context, mrn, subject string) bool {
	// A subscription without an MRN was made anonymously, before subject control was switched on.
	if mrn == "" {
		return true
	}
	if sc.onAllowlist(subject, actionSubscribe) {
		return false
	}
	decision, err := sc.decision(ctx, mrn, subject, actionSubscribe)
	if err != nil {
		log.Warn("Could not recheck a subscription, keeping it:", err)
		// Nobody else will ask again, so try later. Without a connection there is no need: the next
		// connection asks about every subscription.
		if !errors.Is(err, errNoSubjectControlConnection) {
			sc.recheckAfter(mrn, subject, recheckRetry)
		}
		return false
	}
	return decision == decisionDeny
}

// dropRevokedSubscriptions rechecks the subscriptions of one Agent that resumes its session, so that a
// reconnect does not carry on a subscription whose revocation this Edge Router did not hear about.
func dropRevokedSubscriptions(ctx context.Context, store persistence.Store, subMu *sync.RWMutex, subs map[string]*Subscription, outgoingChannel chan<- *mmtp.MmtpMessage, agent *Agent) {
	sc := subjectCtl
	if sc == nil {
		return
	}
	// Asked of the store, as Interests belong to the goroutine serving the Agent's other connection, if any.
	subjects, err := store.Subscriptions(ctx, agent.ID)
	if err != nil {
		log.Error("Could not list the subscriptions of a resumed session, keeping them:", err)
		return
	}
	for _, subject := range subjects {
		if !sc.revoked(ctx, agent.Mrn, subject) {
			continue
		}
		if err = dropSubscription(ctx, store, subMu, subs, outgoingChannel, agent, subject); err != nil {
			log.Error("Could not drop a subscription that is no longer allowed:", err)
		}
	}
}

// dropSubscription removes one Agent's subscription to a subject, and the Edge Router's own
// subscription at the Router when that was the last Agent. The Agent's Interests are left alone:
// they belong to the goroutine serving its connection and are only used to clean up on disconnect.
func dropSubscription(ctx context.Context, store persistence.Store, subMu *sync.RWMutex, subs map[string]*Subscription, outgoingChannel chan<- *mmtp.MmtpMessage, agent *Agent, subject string) error {
	if err := store.Unsubscribe(ctx, agent.ID, subject); err != nil {
		return err
	}
	unsubscribeUpstream := false
	subMu.Lock()
	if sub := subs[subject]; sub != nil {
		sub.DeleteSubscriber(agent)
		if len(sub.SnapshotSubscribers()) == 0 {
			delete(subs, subject)
			unsubscribeUpstream = true
		}
	}
	subMu.Unlock()
	if unsubscribeUpstream {
		outgoingChannel <- newUpstreamSubscription(subject, false)
	}
	return nil
}

// checkSubjectControlFlags refuses flag combinations that could never work or would not be safe.
func checkSubjectControlFlags(subjectControlURL, clientCert, clientCertKey string, insecure bool) error {
	if subjectControlURL == "" {
		return nil
	}
	parsed, err := url.Parse(subjectControlURL)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" {
		return fmt.Errorf("-subject-control must be an https URL")
	}
	// The service identifies this Edge Router by its client certificate.
	if clientCert == "" || clientCertKey == "" {
		return fmt.Errorf("-subject-control needs -client-cert and -client-cert-key")
	}
	// Without server verification anyone on the path could answer ALLOW.
	if insecure {
		return fmt.Errorf("-subject-control cannot be combined with -i")
	}
	return nil
}

// compileSubjectPattern compiles an allowlist pattern so that it has to match the whole subject,
// whether or not the pattern itself is anchored.
func compileSubjectPattern(pattern string) (*regexp.Regexp, error) {
	if pattern == "" {
		return nil, fmt.Errorf("empty pattern")
	}
	return regexp.Compile("^(?:" + pattern + ")$")
}
