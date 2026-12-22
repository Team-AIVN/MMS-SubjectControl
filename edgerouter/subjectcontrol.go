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
	"sync/atomic"
	"time"
	"unicode/utf8"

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
//	service -> Edge Router   {"type":"decision","id":7,"decision":"ALLOW","ttl_ms":3600000}
//	                         {"type":"decision","id":7,"error":"…"}
//	                         {"type":"allowlist","entries":[…],"stale_if_error_sec":86400}
//	                         {"type":"permission","mrn":"…","subject":"…"}
//
//   - allowlist: subject patterns every authenticated Agent may use. It arrives when the connection
//     opens and whenever it may have changed, and is kept in memory, so these subjects need no request.
//   - decision: asked for every other subject-cast Send and subject Subscribe. Only an ALLOW answer
//     lets the request through; a denial, an error, no answer in time and no connection all refuse it.
//     An ALLOW to publish is remembered for the ttl_ms the service names, so the same Agent
//     publishing to the same subject again needs no request. It is forgotten as soon as the service
//     says that the pair's permission changed, with every allowlist message, and when the
//     connection is lost. A Subscribe always asks: its answer is what starts the timer below.
//
// Changes are pushed, so asking again is only a safety net. Existing subscriptions are asked about
// again when the service says so: all of them after every allowlist message, one MRN's
// subscription to one subject after a permission message, both at once and once more recheckRetry
// later, and one when the ttl_ms of the answer that allowed it is over (at the latest when its
// permission ends, and otherwise once per the service's upper limit, a day by default). An Agent
// that resumes its session with a reconnect token is asked about as well. A subscription is dropped
// when the service says DENY; a recheck that gets no answer, or cannot drop what was denied, keeps
// it and is tried again after recheckRetry.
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
	// maxRemembered is how many ALLOW answers are kept before all of them are forgotten.
	maxRemembered = 100_000
	// maxNameLen is the longest MRN or subject the service looks up, in characters.
	maxNameLen = 512
)

// Variables so that tests need not wait.
var (
	// reconnectMin is the first wait before a lost connection is dialled again. Each further failure
	// doubles the wait, up to reconnectMax.
	reconnectMin = time.Second
	// pingInterval is how often the connection is probed, so one that died silently is noticed.
	pingInterval = 30 * time.Second
	// pingTimeout is how long the service has to show that it is there once a ping is sent. It is
	// longer than the five seconds the service gives one lookup, so that a service that is only
	// slow is not taken for a dead connection.
	pingTimeout = 10 * time.Second
	// recheckRetry is how soon a recheck that could not finish is tried again, and how long after
	// a pushed change the subscriptions it is about are looked at once more.
	recheckRetry = 30 * time.Second
)

// subjectCtl is nil when subject control is off, which leaves every Agent request as it was.
// It is a package variable rather than a parameter to keep the handlers' signatures untouched.
var subjectCtl *subjectControl

var (
	errNoSubjectControlConnection = errors.New("not connected to subject control")
	errOutdatedDenial             = errors.New("the denial may be from before a change that subject control announced")
)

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
	TTLMs    int64  `json:"ttl_ms,omitempty"` // with ALLOW: how long it may be used without asking again
	Error    string `json:"error,omitempty"`

	Entries []struct {
		Pattern string   `json:"pattern"`
		Actions []string `json:"actions"`
	} `json:"entries,omitempty"`
	StaleIfErrorSec int `json:"stale_if_error_sec,omitempty"`

	// outdated is not part of the message: it is set on an answer whose request was outdated, see asked.
	outdated bool
}

// asked is a decision request that has not been answered yet.
type asked struct {
	mrn, subject, action string
	answer               chan streamMessage
	// outdated is set when a change for the pair, or an allowlist message, arrives before the
	// answer does: the answer may have been made before that change. An ALLOW is then used once
	// and not remembered, and a DENY counts as no answer.
	outdated bool
}

type subjectControl struct {
	url    string
	client *http.Client
	now    func() time.Time
	// recheck asks about existing subscriptions again: those of one MRN to one subject, or all of
	// them when both are empty. It is set before run and may be nil.
	recheck  func(ctx context.Context, mrn, subject string)
	rechecks sync.WaitGroup // the rechecks a message started; run ends only after them
	expiring sync.Mutex     // rechecks started by a pair's timer go one at a time, however many are due at once

	mu         sync.RWMutex
	entries    []allowEntry
	live       bool          // the allowlist came over the current connection
	stale      time.Duration // how long the allowlist may be used after the connection is lost
	validUntil time.Time     // when not live: the kept allowlist must not be used after this
	conn       *websocket.Conn
	nextID     uint64
	pending    map[uint64]*asked         // decisions asked and not yet answered
	allowed    map[[2]string]time.Time   // ALLOW answers to publish by (MRN, subject): usable until then
	expiry     map[[2]string]*time.Timer // per (MRN, subject): asks about its subscription again
}

func newSubjectControl(baseURL string, client *http.Client) *subjectControl {
	return &subjectControl{
		url: strings.TrimSuffix(baseURL, "/") + "/v1/stream", client: client, now: time.Now,
		pending: map[uint64]*asked{}, allowed: map[[2]string]time.Time{}, expiry: map[[2]string]*time.Timer{},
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
	if sc.onAllowlist(subject, action) || action == actionPublish && sc.remembered(agent.Mrn, subject) {
		return true
	}
	return sc.decide(ctx, agent.Mrn, subject, action)
}

// remembered reports whether the service allowed the MRN to publish to the subject before and the
// answer is still usable. Subscribing never uses it: the answer to a Subscribe is what arms the
// timer that asks about the subscription again, and a recheck is what finds out about a change
// the service did not announce.
func (sc *subjectControl) remembered(mrn, subject string) bool {
	sc.mu.RLock()
	defer sc.mu.RUnlock()
	until, ok := sc.allowed[[2]string{mrn, subject}]
	return ok && sc.now().Before(until)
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
	// A Subscribe that this lets in is not a subscription yet, and a timer that fires before it
	// is one finds nothing to ask about. So the timer of the answer waits recheckRetry at least.
	decision, err := sc.decision(ctx, mrn, subject, action, recheckRetry)
	if err != nil {
		log.Warn("Subject control decision failed, refusing:", err)
		return false
	}
	return decision == decisionAllow
}

// decision returns what the service answered. An error means it gave no answer, which is not a denial.
// An ALLOW to subscribe sets the timer that asks about the subscription again, not sooner than soonest.
func (sc *subjectControl) decision(ctx context.Context, mrn, subject, action string, soonest time.Duration) (string, error) {
	// The service cannot allow a name it does not look up, and that is a denial without asking.
	// Asking would only get an error, which keeps a subscription that is held. It would also let
	// one Agent end the connection for all of them: a subject of an Agent's choosing can be
	// larger than the largest message the service reads.
	if !lookedUp(mrn) || !lookedUp(subject) {
		return decisionDeny, nil
	}
	ctx, cancel := context.WithTimeout(ctx, decisionTimeout)
	defer cancel()

	answer := make(chan streamMessage, 1)
	sc.mu.Lock()
	conn := sc.conn
	sc.nextID++
	id := sc.nextID
	if conn != nil {
		sc.pending[id] = &asked{mrn: mrn, subject: subject, action: action, answer: answer}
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
		// Not acted on: a subscription dropped on it would not come back, as the recheck that the
		// change started may have asked already and been told ALLOW.
		if m.outdated && m.Decision != decisionAllow {
			return "", errOutdatedDenial
		}
		if action == actionSubscribe && m.Decision == decisionAllow && m.TTLMs > 0 {
			sc.recheckAfter(mrn, subject, max(ttl(m), soonest))
		}
		return m.Decision, nil
	case <-ctx.Done():
		return "", ctx.Err()
	}
}

// lookedUp reports whether the service looks a name up at all. The rule is the service's own:
// not empty, valid UTF-8 without a NUL, and maxNameLen characters at most.
func lookedUp(name string) bool {
	return name != "" && utf8.ValidString(name) && !strings.ContainsRune(name, 0) && utf8.RuneCountInString(name) <= maxNameLen
}

// ttl is how long the service said an ALLOW may be used.
func ttl(m streamMessage) time.Duration {
	return time.Duration(min(m.TTLMs, math.MaxInt64/int64(time.Millisecond))) * time.Millisecond
}

// answered handles a decision message: it hands the answer to whoever asked, and remembers an
// ALLOW to publish. This runs in the loop that reads the connection, and so does forget. That keeps the two
// in the order the service sent them: a change that came first marks the request, and a change
// that comes later removes what is remembered here.
func (sc *subjectControl) answered(m streamMessage) {
	sc.mu.Lock()
	defer sc.mu.Unlock()
	q := sc.pending[m.ID]
	if q == nil {
		return // given up, or never asked
	}
	if q.action == actionPublish && !q.outdated && m.Error == "" && m.Decision == decisionAllow && m.TTLMs > 0 {
		// ponytail: forgets everything when full, which only costs requests. Evict the oldest when that shows.
		if len(sc.allowed) >= maxRemembered {
			clear(sc.allowed)
		}
		sc.allowed[[2]string{q.mrn, q.subject}] = sc.now().Add(ttl(m))
	}
	m.outdated = q.outdated
	select {
	case q.answer <- m:
	default: // a second answer to the same request
	}
}

// forget drops what is remembered about a pair whose permission changed, or about every pair when
// both are empty. Answers still on their way may predate the change, so they will not be remembered.
// The caller holds sc.mu.
func (sc *subjectControl) forget(mrn, subject string) {
	if mrn == "" && subject == "" {
		clear(sc.allowed)
	} else {
		delete(sc.allowed, [2]string{mrn, subject})
	}
	for _, q := range sc.pending {
		if mrn == "" && subject == "" || q.mrn == mrn && q.subject == subject {
			q.outdated = true
		}
	}
}

// recheckAfter asks about the MRN's subscription to the subject again later: when the ttl_ms of
// the answer that allowed it is over, which is at the latest when its permission ends, as the
// service sends no message for that, or after a recheck that could not finish.
// There is one timer per pair, and it removes itself when it fires. A call replaces the timer
// that is there: an answer is newer than whatever set it, and a recheck that could not finish
// puts off a look that was due sooner by recheckRetry at most. So a timer never stands in for a
// later one, and none is used up before the subscription it is for exists. If the subscription
// is gone when it fires nothing happens.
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
			sc.expiring.Lock()
			defer sc.expiring.Unlock()
			sc.recheck(context.Background(), mrn, subject)
		}
	})
	sc.expiry[key] = timer
}

// pushed starts the rechecks that the messages of one connection call for: of one MRN's
// subscription to one subject, or of every subscription when both are empty.
//
// Each is taken twice, at once and recheckRetry later. A Subscribe that is being let in while the
// message arrives, on the allowlist or on an answer from before the change, is not a subscription
// yet, so the first cannot see it, and its own timer would only ask when the answer's ttl_ms is
// over, if it has one at all.
//
// A burst of messages does not start as many rechecks. A new message for the same pair puts the
// second look off, as its own first look sees what the earlier one was waiting for. And of the
// rechecks of everything one runs at a time, with at most one more waiting for it to end.
type pushed struct {
	sc  *subjectControl
	ctx context.Context // the connection's: what it started ends with it

	mu    sync.Mutex
	looks map[[2]string]*time.Timer // the second looks to come
	all   bool                      // a recheck of everything is running
	again bool                      // and it was asked for once more meanwhile
}

func (p *pushed) recheck(mrn, subject string) {
	if p.sc.recheck == nil {
		return
	}
	p.start(mrn, subject)
	key := [2]string{mrn, subject}
	p.mu.Lock()
	defer p.mu.Unlock()
	if old := p.looks[key]; old != nil {
		old.Stop()
	}
	var timer *time.Timer
	timer = time.AfterFunc(recheckRetry, func() {
		p.mu.Lock()
		if p.looks[key] == timer {
			delete(p.looks, key)
		}
		p.mu.Unlock()
		p.start(mrn, subject)
	})
	p.looks[key] = timer
}

// start runs one recheck in the background. Rechecks ask for decisions and wait for the answers,
// which only the loop that reads the connection can deliver, so they never run in that loop.
func (p *pushed) start(mrn, subject string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	// Looked at under the lock that stop takes: once the connection is over nothing is added to
	// what run waits for.
	if p.ctx.Err() != nil {
		return
	}
	if mrn != "" || subject != "" {
		p.sc.rechecks.Go(func() { p.sc.recheck(p.ctx, mrn, subject) })
		return
	}
	if p.all {
		p.again = true
		return
	}
	p.all = true
	p.sc.rechecks.Go(func() {
		for {
			p.sc.recheck(p.ctx, "", "")
			p.mu.Lock()
			if !p.again {
				p.all = false
				p.mu.Unlock()
				return
			}
			p.again = false
			p.mu.Unlock()
		}
	})
}

// stop ends the second looks to come. It is called when the connection's context has ended, and
// the next connection asks about every subscription anyway.
func (p *pushed) stop() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, timer := range p.looks {
		timer.Stop()
	}
	p.looks = nil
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
	changes := &pushed{sc: sc, ctx: ctx, looks: map[[2]string]*time.Timer{}}
	defer func() {
		cancel()
		changes.stop()
	}()

	sc.mu.Lock()
	sc.conn = conn
	sc.mu.Unlock()
	defer sc.disconnected()

	var heard atomic.Uint64 // messages read from the service
	go func() {
		ticker := time.NewTicker(pingInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				before := heard.Load()
				pingCtx, pinged := context.WithTimeout(ctx, pingTimeout)
				err := conn.Ping(pingCtx)
				pinged()
				// A service that is busy answering decisions reads nothing meanwhile, pings included,
				// so a message from it shows that it is there just as well as a pong does.
				if err != nil && heard.Load() == before {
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
		heard.Add(1)
		switch m.Type {
		case "allowlist":
			sc.setAllowlist(m)
			gotAllowlist = true
			changes.recheck("", "")
		case "permission":
			sc.mu.Lock()
			sc.forget(m.MRN, m.Subject)
			sc.mu.Unlock()
			changes.recheck(m.MRN, m.Subject)
		case "decision":
			sc.answered(m)
		}
	}
}

// setAllowlist replaces the kept list with the one the service sent. Every such message means
// "ask about everything again", so every remembered ALLOW is forgotten with it.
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
	sc.forget("", "")
	sc.mu.Unlock()
	log.Infof("Subject control allowlist updated, %d entries", len(entries))
}

// disconnected is the end of a connection: decisions still waiting get no answer, every remembered
// ALLOW is forgotten, as a revocation could no longer be heard, and the allowlist stays in use for
// as long as the service allowed when it sent it.
func (sc *subjectControl) disconnected() {
	sc.mu.Lock()
	defer sc.mu.Unlock()
	sc.conn = nil
	sc.forget("", "")
	for id, q := range sc.pending {
		close(q.answer)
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
		// The service said DENY, so the subscription goes even if the connection that asked is lost meanwhile.
		if err := dropSubscription(context.WithoutCancel(ctx), er.store, er.subMu, er.subscriptions, er.outgoingChannel, s.agent, s.subject); err != nil {
			log.Error("Could not drop a subscription that is no longer allowed, trying again:", err)
			sc.recheckAfter(s.agent.Mrn, s.subject, recheckRetry)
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
	decision, err := sc.decision(ctx, mrn, subject, actionSubscribe, 0)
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
		if err = dropSubscription(context.WithoutCancel(ctx), store, subMu, subs, outgoingChannel, agent, subject); err != nil {
			log.Error("Could not drop a subscription that is no longer allowed, trying again:", err)
			sc.recheckAfter(agent.Mrn, subject, recheckRetry)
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
