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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
	"github.com/google/uuid"
	"github.com/maritimeconnectivity/MMS/mmtp"
	"github.com/maritimeconnectivity/MMS/persistence"
	"github.com/maritimeconnectivity/MMS/utils/rw"
	"github.com/stretchr/testify/require"
)

// fakeSubjectControl stands in for the subject control service: it accepts the stream, sends the
// allowlist first and answers every decision request the way its fields say.
type fakeSubjectControl struct {
	t  *testing.T
	mu sync.Mutex

	decision      string          // the word every decision is answered with
	decisionError string          // when set, the answer is this error and no decision
	ttlMs         int64           // sent along with the answer
	silent        bool            // decision requests get no answer at all
	changeFirst   bool            // each answer is preceded by a permission message for the pair asked about
	decisions     []string        // "mrn subject action" of every decision asked
	denied        map[string]bool // MRNs that get DENY whatever decision says

	allowlist string // the entries, as JSON
	stale     int    // stale_if_error_sec
	refuse    bool   // new connections are turned away, as if the service were down
	deaf      bool   // connections are accepted and written to, but nothing is read from them, pings included
	accepted  int    // connections accepted so far

	conns  map[*websocket.Conn]bool
	server *httptest.Server
}

func newFakeSubjectControl(t *testing.T) *fakeSubjectControl {
	f := &fakeSubjectControl{t: t, decision: decisionDeny, allowlist: `[]`, stale: 86400, conns: map[*websocket.Conn]bool{}}
	f.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		refuse := f.refuse || r.URL.Path != "/v1/stream"
		f.mu.Unlock()
		if refuse {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		c, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer c.CloseNow()
		f.mu.Lock()
		f.conns[c] = true
		f.accepted++
		f.mu.Unlock()
		defer f.set(func(f *fakeSubjectControl) { delete(f.conns, c) })
		f.push()
		for deaf := true; deaf; time.Sleep(time.Millisecond) {
			f.set(func(f *fakeSubjectControl) { deaf = f.deaf && !f.refuse })
		}
		for {
			var req streamMessage
			if err = wsjson.Read(context.Background(), c, &req); err != nil {
				return
			}
			f.mu.Lock()
			f.decisions = append(f.decisions, req.MRN+" "+req.Subject+" "+req.Action)
			answer := streamMessage{Type: "decision", ID: req.ID, Decision: f.decision, TTLMs: f.ttlMs, Error: f.decisionError}
			if f.decisionError != "" {
				answer.Decision = ""
			} else if f.denied[req.MRN] {
				answer.Decision = decisionDeny
			}
			silent, changeFirst := f.silent, f.changeFirst
			f.mu.Unlock()
			if changeFirst {
				_ = wsjson.Write(context.Background(), c, streamMessage{Type: "permission", MRN: req.MRN, Subject: req.Subject})
			}
			if !silent {
				_ = wsjson.Write(context.Background(), c, answer)
			}
		}
	}))
	t.Cleanup(func() {
		f.down()
		f.server.Close()
	})
	return f
}

func (f *fakeSubjectControl) set(change func(*fakeSubjectControl)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	change(f)
}

// send writes one raw message to every connected Edge Router.
func (f *fakeSubjectControl) send(message string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for c := range f.conns {
		_ = c.Write(context.Background(), websocket.MessageText, []byte(message))
	}
}

// push sends the allowlist, as the service does on connect and after every change.
func (f *fakeSubjectControl) push() {
	f.mu.Lock()
	message := fmt.Sprintf(`{"type":"allowlist","entries":%s,"stale_if_error_sec":%d}`, f.allowlist, f.stale)
	f.mu.Unlock()
	f.send(message)
}

// changed says that the permission of the pair changed.
func (f *fakeSubjectControl) changed(mrn, subject string) {
	f.send(fmt.Sprintf(`{"type":"permission","mrn":%q,"subject":%q}`, mrn, subject))
}

// down makes the service unreachable: connections are cut and new ones refused. up ends that.
func (f *fakeSubjectControl) down() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.refuse = true
	for c := range f.conns {
		c.CloseNow()
	}
}

func (f *fakeSubjectControl) up() { f.set(func(f *fakeSubjectControl) { f.refuse = false }) }

func (f *fakeSubjectControl) connections() (n int) {
	f.set(func(f *fakeSubjectControl) { n = f.accepted })
	return n
}

func (f *fakeSubjectControl) asked() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.decisions...)
}

// control returns a subject control that is connected to the fake and has its allowlist, unless the fake is down.
func (f *fakeSubjectControl) control() *subjectControl {
	f.t.Helper()
	sc := newSubjectControl(f.server.URL+"/", f.server.Client())
	f.connect(sc)
	return sc
}

// connect runs the subject control until the test ends, and waits for its allowlist unless the fake is down.
func (f *fakeSubjectControl) connect(sc *subjectControl) {
	f.t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	wg := &sync.WaitGroup{}
	wg.Add(1)
	go sc.run(ctx, wg)
	f.t.Cleanup(func() {
		cancel()
		wg.Wait()
	})
	f.mu.Lock()
	refuse := f.refuse
	f.mu.Unlock()
	if !refuse {
		require.Eventually(f.t, sc.connected, 5*time.Second, time.Millisecond, "no allowlist arrived")
	}
}

// connected reports whether the allowlist of the current connection has arrived.
func (sc *subjectControl) connected() bool {
	sc.mu.RLock()
	defer sc.mu.RUnlock()
	return sc.live
}

// Short enough that every test of a connection also sees it pinged and, when lost, dialled again.
func init() {
	reconnectMin, pingInterval, recheckRetry = 10*time.Millisecond, 20*time.Millisecond, 50*time.Millisecond
}

var knownAgent = &Agent{authenticated: true}

func init() { knownAgent.Mrn = "urn:mrn:mcp:entity:idp1:org1:agent" }

func TestSubjectControlOffAllowsEverything(t *testing.T) {
	var off *subjectControl
	require.True(t, off.allows(context.Background(), &Agent{}, "any", actionPublish))
}

func TestDecisionAllowsOnlyOnAllow(t *testing.T) {
	for _, tc := range []struct {
		name            string
		decision, error string
		want            bool
	}{
		{"ALLOW", "ALLOW", "", true},
		{"DENY", "DENY", "", false},
		{"unknown word", "MAYBE", "", false},
		{"no word", "", "", false},
		{"an error", "ALLOW", "cannot check the permission right now", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake := newFakeSubjectControl(t)
			fake.set(func(f *fakeSubjectControl) { f.decision, f.decisionError = tc.decision, tc.error })
			got := fake.control().allows(context.Background(), knownAgent, "urn:mrn:mcp:service:x:y", actionSubscribe)
			require.Equal(t, tc.want, got)
			require.Equal(t, []string{knownAgent.Mrn + " urn:mrn:mcp:service:x:y SUB"}, fake.asked())
		})
	}
}

func TestDecisionRefusesWhenTheServiceIsUnreachable(t *testing.T) {
	fake := newFakeSubjectControl(t)
	fake.set(func(f *fakeSubjectControl) { f.decision = decisionAllow })
	fake.down()
	require.False(t, fake.control().allows(context.Background(), knownAgent, "s", actionPublish))
}

func TestDecisionRefusesWhenTheServiceIsSlow(t *testing.T) {
	fake := newFakeSubjectControl(t)
	fake.set(func(f *fakeSubjectControl) { f.decision, f.silent = decisionAllow, true })
	sc := fake.control()

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	require.False(t, sc.allows(ctx, knownAgent, "s", actionPublish))
	require.Less(t, time.Since(start), 2*time.Second)
	require.Empty(t, sc.pending, "a request that was given up is not kept")
}

// An ALLOW is used again without asking for as long as the service said, and no longer than until
// the service says anything that could make it wrong.
func TestAnAllowIsRememberedUntilSomethingChanges(t *testing.T) {
	fake := newFakeSubjectControl(t)
	fake.set(func(f *fakeSubjectControl) { f.decision, f.ttlMs = decisionAllow, 60_000 })
	var clock atomic.Int64 // seconds added to the wall clock
	sc := newSubjectControl(fake.server.URL, fake.server.Client())
	sc.now = func() time.Time { return time.Now().Add(time.Duration(clock.Load()) * time.Second) }
	fake.connect(sc)

	ctx, mrn := context.Background(), knownAgent.Mrn
	publish := func() bool { return sc.allows(ctx, knownAgent, "s", actionPublish) }
	forgotten := func() bool { return !sc.remembered(mrn, "s") }
	asked := func() int { return len(fake.asked()) }

	require.True(t, publish())
	require.True(t, publish())
	require.Equal(t, 1, asked(), "the second time needs no request")
	require.True(t, sc.allows(ctx, knownAgent, "another subject", actionPublish))
	require.Equal(t, 2, asked(), "another subject is another question")

	// Subscribing asks every time, remembered or not: its answer starts the timer that asks about
	// the subscription again.
	require.True(t, sc.allows(ctx, knownAgent, "s", actionSubscribe))
	require.True(t, sc.allows(ctx, knownAgent, "s", actionSubscribe))
	require.Equal(t, 4, asked())

	// A recheck of an existing subscription asks even though the answer is remembered: it is what
	// finds out about a change nobody announced.
	require.False(t, sc.revoked(ctx, mrn, "s"))
	require.Equal(t, 5, asked())

	// The time the service named is over, for everything remembered so far.
	clock.Store(61)
	require.True(t, publish())
	require.True(t, sc.allows(ctx, knownAgent, "another subject", actionPublish))
	require.Equal(t, 7, asked())

	// The service says the pair's permission changed.
	fake.changed(mrn, "s")
	require.Eventually(t, forgotten, 5*time.Second, time.Millisecond)
	require.True(t, sc.remembered(mrn, "another subject"), "other pairs stay")
	require.True(t, publish())
	require.Equal(t, 8, asked())

	// An allowlist message: the service may have missed a change, so nothing is kept.
	fake.push()
	require.Eventually(t, forgotten, 5*time.Second, time.Millisecond)
	require.False(t, sc.remembered(mrn, "another subject"))

	// A DENY is never remembered: a grant must work at once.
	fake.set(func(f *fakeSubjectControl) { f.decision = decisionDeny })
	require.False(t, publish())
	require.False(t, publish())
	require.Equal(t, 10, asked())

	// The permission changes while the question is on its way, and the change arrives first. The
	// answer may be older than the change: it is used this once and not remembered.
	fake.set(func(f *fakeSubjectControl) { f.decision, f.changeFirst = decisionAllow, true })
	require.True(t, publish())
	require.True(t, forgotten())
	require.True(t, publish())
	require.Equal(t, 12, asked())
	fake.set(func(f *fakeSubjectControl) { f.changeFirst = false })
	require.True(t, publish())
	require.False(t, forgotten())

	// Without a connection a revocation could not be heard, so nothing remembered is used.
	fake.down()
	require.Eventually(t, func() bool { return !sc.connected() }, 5*time.Second, time.Millisecond)
	require.True(t, forgotten())
	require.False(t, publish())
}

func TestAnonymousAgentIsRefusedWithoutAsking(t *testing.T) {
	fake := newFakeSubjectControl(t)
	fake.set(func(f *fakeSubjectControl) {
		f.decision = decisionAllow
		f.allowlist = `[{"pattern":".*","actions":["PUB","SUB"]}]`
	})
	sc := fake.control()

	require.False(t, sc.allows(context.Background(), &Agent{}, "open", actionSubscribe))
	require.Empty(t, fake.asked())
}

func TestAllowlistMatching(t *testing.T) {
	fake := newFakeSubjectControl(t)
	fake.set(func(f *fakeSubjectControl) {
		f.allowlist = `[
			{"pattern":"urn:mrn:mcp:service:chatsea:notice:.*","actions":["SUB"]},
			{"pattern":"urn:mrn:mcp:service:chatsea:h3:[0-9a-f]{15}","actions":["PUB","SUB"]},
			{"pattern":"urn:mrn:mcp:service:chatsea:notice:kr","actions":["PUB"]},
			{"pattern":"urn:mrn:[","actions":["PUB","SUB"]},
			{"pattern":"","actions":["PUB","SUB"]}
		]`
	})
	sc := fake.control()
	require.Len(t, sc.entries, 3, "the two patterns that cannot be used are skipped")

	for _, tc := range []struct {
		name, subject, action string
		want                  bool
	}{
		{"'.*' crosses ':' boundaries", "urn:mrn:mcp:service:chatsea:notice:kr:busan", actionSubscribe, true},
		{"the action must be listed", "urn:mrn:mcp:service:chatsea:notice:kr:busan", actionPublish, false},
		{"entries that match add up", "urn:mrn:mcp:service:chatsea:notice:kr", actionPublish, true},
		{"the whole subject must match", "urn:mrn:mcp:service:chatsea:h3:8a2a1072b59ffff:extra", actionSubscribe, false},
		{"exact", "urn:mrn:mcp:service:chatsea:h3:8a2a1072b59ffff", actionPublish, true},
		{"a prefix is no match", "urn:mrn:mcp:service:chatsea:notice", actionSubscribe, false},
		{"case-sensitive", "URN:MRN:mcp:service:chatsea:notice:kr", actionSubscribe, false},
	} {
		require.Equal(t, tc.want, sc.onAllowlist(tc.subject, tc.action), tc.name)
	}

	// A listed subject needs no decision; any other subject does.
	require.True(t, sc.allows(context.Background(), knownAgent, "urn:mrn:mcp:service:chatsea:notice:kr:busan", actionSubscribe))
	require.Empty(t, fake.asked())
	require.False(t, sc.allows(context.Background(), knownAgent, "urn:mrn:mcp:service:chatsea:other", actionSubscribe))
	require.Len(t, fake.asked(), 1)
}

// The allowlist is replaced by every message, survives a lost connection for as long as the service
// said it may, and is brought up to date by the next connection. Meanwhile decisions are refused.
func TestAllowlistFollowsTheConnection(t *testing.T) {
	fake := newFakeSubjectControl(t)
	fake.set(func(f *fakeSubjectControl) {
		f.allowlist, f.stale, f.decision = `[{"pattern":"open","actions":["SUB"]}]`, 3600, decisionAllow
	})
	require.False(t, newSubjectControl(fake.server.URL, fake.server.Client()).onAllowlist("open", actionSubscribe),
		"nothing is allowed before the first list arrives")

	rechecks := make(chan [2]string, 8)
	var clock atomic.Int64 // seconds added to the wall clock
	sc := newSubjectControl(fake.server.URL, fake.server.Client())
	sc.recheck = func(_ context.Context, mrn, subject string) { rechecks <- [2]string{mrn, subject} }
	sc.now = func() time.Time { return time.Now().Add(time.Duration(clock.Load()) * time.Second) }
	fake.connect(sc)
	require.True(t, sc.onAllowlist("open", actionSubscribe))
	require.Equal(t, [2]string{}, <-rechecks, "a new connection asks about every subscription again")
	require.Equal(t, [2]string{}, <-rechecks, "and once more a little later, for a Subscribe that was being let in meanwhile")

	// A changed list replaces the kept one, and again every subscription is asked about, twice.
	fake.set(func(f *fakeSubjectControl) { f.allowlist = `[{"pattern":"other","actions":["PUB"]}]` })
	fake.push()
	require.Equal(t, [2]string{}, <-rechecks)
	require.Equal(t, [2]string{}, <-rechecks)
	require.False(t, sc.onAllowlist("open", actionSubscribe))
	require.True(t, sc.onAllowlist("other", actionPublish))

	// A permission change asks about that pair only: at once, and once more a little later for a
	// subscription that was being let in while the change was announced.
	fake.changed("urn:mrn:a", "s")
	require.Equal(t, [2]string{"urn:mrn:a", "s"}, <-rechecks)
	require.Equal(t, [2]string{"urn:mrn:a", "s"}, <-rechecks)

	// Pings do not disturb the connection: a new one would have asked about every subscription.
	time.Sleep(5 * pingInterval)
	require.True(t, sc.connected())
	require.Empty(t, rechecks)

	// The service goes away: the list stays in use, a decision cannot be had.
	fake.down()
	require.Eventually(t, func() bool { return !sc.connected() }, 5*time.Second, time.Millisecond)
	require.True(t, sc.onAllowlist("other", actionPublish))
	require.False(t, sc.allows(context.Background(), knownAgent, "not listed", actionPublish), "no connection refuses")
	clock.Store(3599)
	require.True(t, sc.onAllowlist("other", actionPublish), "still inside stale_if_error_sec")
	clock.Store(3601)
	require.False(t, sc.onAllowlist("other", actionPublish), "the list has outlived stale_if_error_sec")
	require.Empty(t, rechecks, "nothing can be learned while the service is down")

	// Back again, with a list that changed meanwhile.
	fake.set(func(f *fakeSubjectControl) { f.allowlist = `[{"pattern":"open","actions":["SUB"]}]` })
	fake.up()
	require.Equal(t, [2]string{}, <-rechecks)
	require.True(t, sc.onAllowlist("open", actionSubscribe))
	require.False(t, sc.onAllowlist("other", actionPublish))
	require.True(t, sc.allows(context.Background(), knownAgent, "not listed", actionPublish))
}

func TestCheckSubjectControlFlags(t *testing.T) {
	require.NoError(t, checkSubjectControlFlags("", "", "", true), "off: nothing to check")
	require.NoError(t, checkSubjectControlFlags("https://sc.example:8443", "er.crt", "er.key", false))
	require.Error(t, checkSubjectControlFlags("https://sc.example:8443", "", "", false), "no client certificate")
	require.Error(t, checkSubjectControlFlags("https://sc.example:8443", "er.crt", "er.key", true), "insecure TLS")
	require.Error(t, checkSubjectControlFlags("http://sc.example", "er.crt", "er.key", false), "not https")
	require.Error(t, checkSubjectControlFlags("sc.example:8443", "er.crt", "er.key", false), "not a URL")
}

func TestRunRefusesSubjectControlWithoutClientCertificate(t *testing.T) {
	err := run([]string{"-subject-control", "https://sc.example:8443", "-db", ""})
	require.ErrorContains(t, err, "-client-cert")
}

// The tests below drive a real Agent connection, to prove where the check sits: a refused request
// must leave no trace in the Edge Router and must never reach the Router.

type authenticatedAgent struct {
	*testAgentConnection
	mrn            string
	key            *ecdsa.PrivateKey
	reconnectToken string // what the Edge Router handed out on Connect
}

// testEdgeRouter is one Edge Router that any number of Agents can connect to over TLS.
type testEdgeRouter struct {
	*testAgentConnection // state shared by every Agent; conn is unset
	server               *httptest.Server
	caCert               *x509.Certificate
	caKey                *ecdsa.PrivateKey
}

func newTestEdgeRouter(t *testing.T, store persistence.Store) *testEdgeRouter {
	t.Helper()

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	caTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test CA"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), IsCA: true, KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	require.NoError(t, err)
	caCert, err := x509.ParseCertificate(caDER)
	require.NoError(t, err)

	serverCtx, cancel := context.WithCancel(context.Background())
	ioCtx, ioCancel := context.WithTimeout(context.Background(), 5*time.Second)
	state := &testAgentConnection{
		ctx: ioCtx, receive: make(chan *mmtp.MmtpMessage, 16), subs: make(map[string]*Subscription), subMu: &sync.RWMutex{},
		agents: make(map[string]*Agent), agentsMu: &sync.RWMutex{}, mrnToAgent: make(map[string]*Agent),
		mrnToAgentMu: &sync.RWMutex{}, store: store,
	}
	wg := &sync.WaitGroup{}
	server := httptest.NewUnstartedServer(handleHttpConnection(state.receive, state.subs, state.subMu, state.agents, state.agentsMu,
		state.mrnToAgent, state.mrnToAgentMu, serverCtx, wg, state.store))
	clientCAs := x509.NewCertPool()
	clientCAs.AddCert(caCert)
	server.TLS = &tls.Config{ClientAuth: tls.VerifyClientCertIfGiven, ClientCAs: clientCAs}
	server.StartTLS()
	t.Cleanup(server.Close)
	t.Cleanup(ioCancel)
	t.Cleanup(cancel)
	return &testEdgeRouter{testAgentConnection: state, server: server, caCert: caCert, caKey: caKey}
}

// connect connects an Agent with an MCP-style client certificate, so the Edge Router treats it as
// authenticated. With mrn "" the Agent connects anonymously.
func (er *testEdgeRouter) connect(t *testing.T, mrn string) *authenticatedAgent {
	t.Helper()
	return er.resume(t, mrn, "")
}

// resume connects like connect, presenting a reconnect token to pick up an earlier session.
func (er *testEdgeRouter) resume(t *testing.T, mrn, reconnectToken string) *authenticatedAgent {
	t.Helper()

	agentKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	agentTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(2), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		Subject: pkix.Name{CommonName: "agent", ExtraNames: []pkix.AttributeTypeAndValue{
			{Type: asn1.ObjectIdentifier{0, 9, 2342, 19200300, 100, 1, 1}, Value: mrn},
		}},
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	agentDER, err := x509.CreateCertificate(rand.Reader, agentTemplate, er.caCert, &agentKey.PublicKey, er.caKey)
	require.NoError(t, err)

	transport := er.server.Client().Transport.(*http.Transport).Clone()
	if mrn != "" {
		transport.TLSClientConfig.Certificates = []tls.Certificate{{Certificate: [][]byte{agentDER}, PrivateKey: agentKey}}
	}
	t.Cleanup(transport.CloseIdleConnections)
	conn := *er.testAgentConnection
	conn.conn, _, err = websocket.Dial(conn.ctx, "wss"+strings.TrimPrefix(er.server.URL, "https"),
		&websocket.DialOptions{HTTPClient: &http.Client{Transport: transport}})
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.conn.Close(websocket.StatusNormalClosure, "test complete") })

	connect := newConnectMessage()
	if mrn != "" {
		connect.GetProtocolMessage().GetConnectMessage().OwnMrn = &mrn
	}
	if reconnectToken != "" {
		connect.GetProtocolMessage().GetConnectMessage().ReconnectToken = &reconnectToken
	}
	require.NoError(t, rw.WriteMessage(conn.ctx, conn.conn, connect))
	response, _, err := rw.ReadMessage(conn.ctx, conn.conn)
	require.NoError(t, err)
	require.Equal(t, mmtp.ResponseEnum_GOOD, response.GetResponseMessage().GetResponse())
	return &authenticatedAgent{testAgentConnection: &conn, mrn: mrn, key: agentKey,
		reconnectToken: response.GetResponseMessage().GetReconnectToken()}
}

// openAuthenticatedAgentConnection connects one Agent to an Edge Router of its own.
func openAuthenticatedAgentConnection(t *testing.T, mrn string) *authenticatedAgent {
	t.Helper()
	return newTestEdgeRouter(t, persistence.NewMemoryStore()).connect(t, mrn)
}

// request sends a message and returns GOOD or ERROR from the Edge Router's response to it.
func (a *authenticatedAgent) request(t *testing.T, msg *mmtp.MmtpMessage) mmtp.ResponseEnum {
	t.Helper()
	require.NoError(t, rw.WriteMessage(a.ctx, a.conn, msg))
	response, _, err := rw.ReadMessage(a.ctx, a.conn)
	require.NoError(t, err)
	require.Equal(t, msg.GetUuid(), response.GetResponseMessage().GetResponseToUuid())
	return response.GetResponseMessage().GetResponse()
}

// sendMessage builds a Send message signed the way the Edge Router verifies it.
func (a *authenticatedAgent) sendMessage(t *testing.T, subject string, recipients ...string) *mmtp.MmtpMessage {
	t.Helper()
	body := []byte("hello")
	header := &mmtp.ApplicationMessageHeader{
		Expires: time.Now().Add(time.Hour).Unix(), Sender: a.mrn, BodySizeNumBytes: uint32(len(body)),
	}
	var signed []byte
	if len(recipients) > 0 {
		header.SubjectOrRecipient = &mmtp.ApplicationMessageHeader_Recipients{Recipients: &mmtp.Recipients{Recipients: recipients}}
		signed = append(signed, strings.Join(recipients, "")...)
	} else {
		header.SubjectOrRecipient = &mmtp.ApplicationMessageHeader_Subject{Subject: subject}
		signed = append(signed, subject...)
	}
	signed = append(signed, strconv.FormatInt(header.Expires, 10)...)
	signed = append(signed, a.mrn...)
	signed = append(signed, strconv.Itoa(len(body))...)
	signed = append(signed, body...)
	digest := sha256.Sum256(signed)
	signature, err := ecdsa.SignASN1(rand.Reader, a.key, digest[:])
	require.NoError(t, err)

	return &mmtp.MmtpMessage{
		MsgType: mmtp.MsgType_PROTOCOL_MESSAGE,
		Uuid:    uuid.NewString(),
		Body: &mmtp.MmtpMessage_ProtocolMessage{ProtocolMessage: &mmtp.ProtocolMessage{
			ProtocolMsgType: mmtp.ProtocolMessageType_SEND_MESSAGE,
			Body: &mmtp.ProtocolMessage_SendMessage{SendMessage: &mmtp.Send{
				ApplicationMessage: &mmtp.ApplicationMessage{Header: header, Body: body, Signature: signature},
			}},
		}},
	}
}

// forwarded returns the message the Edge Router passed on towards the Router, or nil if there is none.
func (a *authenticatedAgent) forwarded() *mmtp.MmtpMessage {
	select {
	case msg := <-a.receive:
		return msg
	case <-time.After(200 * time.Millisecond):
		return nil
	}
}

// A subject is of the Agent's choosing. One the service would not look up is refused without
// asking: sent as it is, it could be larger than the largest message the service reads, which ends
// the connection and with it every other Agent's decisions.
func TestNameTheServiceWouldNotLookUpIsNotAskedAbout(t *testing.T) {
	fake := newFakeSubjectControl(t)
	fake.set(func(f *fakeSubjectControl) { f.decision = decisionAllow })
	sc := fake.control()
	ctx := context.Background()

	// The limit counts characters, as the service does.
	require.True(t, sc.allows(ctx, knownAgent, strings.Repeat("가", maxNameLen), actionSubscribe))
	require.Len(t, fake.asked(), 1)

	for _, subject := range []string{strings.Repeat("s", maxNameLen+1), strings.Repeat("s", 40<<10), "s\x00", "s\xff"} {
		require.False(t, sc.allows(ctx, knownAgent, subject, actionSubscribe))
		require.False(t, sc.allows(ctx, knownAgent, subject, actionPublish))
		require.True(t, sc.revoked(ctx, knownAgent.Mrn, subject), "a subscription to it that is held already goes")
	}
	require.Len(t, fake.asked(), 1, "none of them was asked about")
	require.True(t, sc.allows(ctx, knownAgent, "s", actionPublish))
	require.Equal(t, 1, fake.connections(), "the connection is the one that was there before")
}

// The service read DENY, and a change for the pair was announced before that answer arrived. The
// answer may be from before the change, and what is dropped on it nothing brings back: the recheck
// that the change starts may have asked already. So it is no answer, and the pair is asked about again.
func TestDenialThatAChangeOvertookDropsNothing(t *testing.T) {
	fake := newFakeSubjectControl(t) // answers DENY
	fake.set(func(f *fakeSubjectControl) { f.changeFirst = true })
	useSubjectControl(t, fake)
	er, _ := heldSubscriptions(t, testSubject, testAgentMrn)

	er.recheckSubscriptions(context.Background(), "", "")
	require.Equal(t, 1, er.subscribers(testSubject))
	require.False(t, subjectCtl.allows(context.Background(), knownAgent, testSubject, actionSubscribe), "a new Subscribe is refused all the same")
	subjectCtl.mu.RLock()
	require.Len(t, subjectCtl.expiry, 1, "and it is asked about again")
	subjectCtl.mu.RUnlock()

	fake.set(func(f *fakeSubjectControl) { f.changeFirst = false })
	er.recheckSubscriptions(context.Background(), "", "")
	require.Equal(t, 0, er.subscribers(testSubject))
}

// A service that is busy answering reads nothing, so it answers no ping either. As long as it
// sends anything it is there. One that sends nothing at all is given up on.
func TestBusyServiceIsNotTakenForADeadConnection(t *testing.T) {
	old := pingTimeout
	pingTimeout = 100 * time.Millisecond
	t.Cleanup(func() { pingTimeout = old })
	fake := newFakeSubjectControl(t)
	fake.set(func(f *fakeSubjectControl) { f.deaf = true })
	sc := fake.control()

	for start := time.Now(); time.Since(start) < 5*pingTimeout; time.Sleep(5 * time.Millisecond) {
		fake.changed("urn:mrn:a", "s")
	}
	require.True(t, sc.connected())
	require.Equal(t, 1, fake.connections(), "several pings went unanswered, and the connection was kept")

	require.Eventually(t, func() bool { return fake.connections() > 1 }, 5*time.Second, time.Millisecond,
		"nothing is heard any more: the connection is closed and dialled again")
}

// failingUnsubscribe is a store that cannot unsubscribe the first few times it is asked to.
type failingUnsubscribe struct {
	persistence.Store
	failures atomic.Int32
}

func (s *failingUnsubscribe) Unsubscribe(ctx context.Context, id, subject string) error {
	if s.failures.Add(-1) >= 0 {
		return errors.New("the store is busy")
	}
	return s.Store.Unsubscribe(ctx, id, subject)
}

// The service says DENY and the store cannot drop the subscription just then. It is not left for
// the next message from the service, which may never come: the Edge Router tries again by itself.
func TestDeniedSubscriptionThatCouldNotBeDroppedIsTriedAgain(t *testing.T) {
	const alice = "urn:mrn:mcp:entity:idp1:org1:alice"
	er, _ := heldSubscriptions(t, testSubject, alice)
	store := &failingUnsubscribe{Store: er.store}
	store.failures.Store(1)
	er.store = store
	fake := newFakeSubjectControl(t) // answers DENY
	subjectCtl = newSubjectControl(fake.server.URL, fake.server.Client())
	// Only what is asked about one pair: not the rechecks of everything that a connection starts.
	subjectCtl.recheck = func(ctx context.Context, mrn, subject string) {
		if mrn != "" {
			er.recheckSubscriptions(ctx, mrn, subject)
		}
	}
	t.Cleanup(func() { subjectCtl = nil })
	fake.connect(subjectCtl)

	er.recheckSubscriptions(context.Background(), alice, testSubject)
	require.Equal(t, 1, er.subscribers(testSubject), "the store could not drop it")
	require.Eventually(t, func() bool { return er.subscribers(testSubject) == 0 }, 5*time.Second, time.Millisecond)
	requireUpstreamUnsubscribe(t, er, testSubject)
}

func useSubjectControl(t *testing.T, fake *fakeSubjectControl) {
	t.Helper()
	subjectCtl = fake.control()
	t.Cleanup(func() { subjectCtl = nil })
}

const (
	testAgentMrn = "urn:mrn:mcp:entity:idp1:org1:agent"
	testSubject  = "urn:mrn:mcp:service:idp1:org1:notice"
)

func TestSubscribeIsCheckedBySubjectControl(t *testing.T) {
	fake := newFakeSubjectControl(t)
	useSubjectControl(t, fake)
	agent := openAuthenticatedAgentConnection(t, testAgentMrn)

	t.Run("refused: ERROR, nothing registered, nothing sent to the Router", func(t *testing.T) {
		require.Equal(t, mmtp.ResponseEnum_ERROR, agent.request(t, newSubscribeMessage(testSubject)))
		require.Nil(t, agent.forwarded())
		agent.subMu.RLock()
		require.Empty(t, agent.subs)
		agent.subMu.RUnlock()
		for _, session := range agent.agents {
			stored, err := agent.store.Subscriptions(agent.ctx, session.ID)
			require.NoError(t, err)
			require.Empty(t, stored)
		}
		require.Equal(t, []string{testAgentMrn + " " + testSubject + " SUB"}, fake.asked())
	})

	t.Run("allowed: GOOD, and the subscription goes to the Router", func(t *testing.T) {
		fake.set(func(f *fakeSubjectControl) { f.decision = decisionAllow })
		subscribe := newSubscribeMessage(testSubject)
		require.Equal(t, mmtp.ResponseEnum_GOOD, agent.request(t, subscribe))
		forwarded := agent.forwarded()
		require.NotNil(t, forwarded)
		require.Equal(t, subscribe.GetUuid(), forwarded.GetUuid())
		agent.subMu.RLock()
		require.Contains(t, agent.subs, testSubject)
		agent.subMu.RUnlock()
	})
}

func TestSubjectCastSendIsCheckedBySubjectControl(t *testing.T) {
	fake := newFakeSubjectControl(t)
	useSubjectControl(t, fake)
	agent := openAuthenticatedAgentConnection(t, testAgentMrn)

	t.Run("refused: ERROR, and the message never reaches the Router", func(t *testing.T) {
		require.Equal(t, mmtp.ResponseEnum_ERROR, agent.request(t, agent.sendMessage(t, testSubject)))
		require.Nil(t, agent.forwarded())
		require.Equal(t, []string{testAgentMrn + " " + testSubject + " PUB"}, fake.asked())
	})

	t.Run("allowed: GOOD, and the message goes to the Router", func(t *testing.T) {
		fake.set(func(f *fakeSubjectControl) { f.decision = decisionAllow })
		send := agent.sendMessage(t, testSubject)
		require.Equal(t, mmtp.ResponseEnum_GOOD, agent.request(t, send))
		forwarded := agent.forwarded()
		require.NotNil(t, forwarded)
		require.Equal(t, send.GetUuid(), forwarded.GetUuid())
	})

	t.Run("the service is down: ERROR", func(t *testing.T) {
		fake.down()
		require.Equal(t, mmtp.ResponseEnum_ERROR, agent.request(t, agent.sendMessage(t, testSubject)))
		require.Nil(t, agent.forwarded())
	})
}

func TestDirectlyAddressedSendIsNotChecked(t *testing.T) {
	fake := newFakeSubjectControl(t) // answers DENY to everything
	useSubjectControl(t, fake)
	agent := openAuthenticatedAgentConnection(t, testAgentMrn)

	require.Equal(t, mmtp.ResponseEnum_GOOD, agent.request(t, agent.sendMessage(t, "", "urn:mrn:mcp:entity:idp1:org1:other")))
	require.NotNil(t, agent.forwarded())
	require.Empty(t, fake.asked())
}

func TestAllowlistedSubjectNeedsNoDecision(t *testing.T) {
	fake := newFakeSubjectControl(t) // answers DENY to every decision
	fake.set(func(f *fakeSubjectControl) {
		f.allowlist = `[{"pattern":"urn:mrn:mcp:service:idp1:org1:.*","actions":["SUB"]}]`
	})
	useSubjectControl(t, fake)
	agent := openAuthenticatedAgentConnection(t, testAgentMrn)

	require.Equal(t, mmtp.ResponseEnum_GOOD, agent.request(t, newSubscribeMessage(testSubject)))
	require.NotNil(t, agent.forwarded())
	require.Empty(t, fake.asked())

	// The entry lists SUB only, so publishing still needs a decision, and that is DENY.
	require.Equal(t, mmtp.ResponseEnum_ERROR, agent.request(t, agent.sendMessage(t, testSubject)))
	require.Equal(t, []string{testAgentMrn + " " + testSubject + " PUB"}, fake.asked())
}

func TestAnonymousAgentCannotSubscribeWhenSubjectControlIsOn(t *testing.T) {
	fake := newFakeSubjectControl(t)
	fake.set(func(f *fakeSubjectControl) {
		f.decision = decisionAllow
		f.allowlist = `[{"pattern":".*","actions":["PUB","SUB"]}]`
	})
	useSubjectControl(t, fake)
	agent := openAuthenticatedAgentConnection(t, "")

	require.Equal(t, mmtp.ResponseEnum_ERROR, agent.request(t, newSubscribeMessage(testSubject)))
	require.Nil(t, agent.forwarded())
	require.Empty(t, fake.asked())
}

func TestWithoutSubjectControlNothingChanges(t *testing.T) {
	require.Nil(t, subjectCtl)
	agent := openAuthenticatedAgentConnection(t, testAgentMrn)
	require.Equal(t, mmtp.ResponseEnum_GOOD, agent.request(t, newSubscribeMessage(testSubject)))
	require.NotNil(t, agent.forwarded())
	require.Equal(t, mmtp.ResponseEnum_GOOD, agent.request(t, agent.sendMessage(t, testSubject)))
	require.NotNil(t, agent.forwarded())
}

// The tests below are about subscriptions that already exist.

// heldSubscriptions builds an Edge Router holding the given subject subscriptions, one Agent per MRN.
func heldSubscriptions(t *testing.T, subject string, mrns ...string) (*EdgeRouter, []*Agent) {
	t.Helper()
	er := &EdgeRouter{
		subscriptions: map[string]*Subscription{}, subMu: &sync.RWMutex{}, store: persistence.NewMemoryStore(),
		outgoingChannel: make(chan *mmtp.MmtpMessage, 8),
	}
	agents := make([]*Agent, 0, len(mrns))
	for _, mrn := range mrns {
		agent := &Agent{agentUuid: uuid.NewString()}
		agent.ID, agent.Mrn = agent.agentUuid, mrn
		require.NoError(t, er.store.UpsertSession(context.Background(), persistence.Session{ID: agent.ID, Kind: persistence.SessionKindAgent, MRN: mrn}, uuid.NewString()))
		require.NoError(t, er.store.Subscribe(context.Background(), agent.ID, subject))
		sub := er.subscriptions[subject]
		if sub == nil {
			sub = NewSubscription(subject)
			er.subscriptions[subject] = sub
		}
		sub.AddSubscriber(agent)
		agents = append(agents, agent)
	}
	return er, agents
}

func (er *EdgeRouter) subscribers(subject string) int {
	er.subMu.RLock()
	defer er.subMu.RUnlock()
	if sub := er.subscriptions[subject]; sub != nil {
		return len(sub.SnapshotSubscribers())
	}
	return 0
}

func requireUpstreamUnsubscribe(t *testing.T, er *EdgeRouter, subject string) {
	t.Helper()
	select {
	case msg := <-er.outgoingChannel:
		require.Equal(t, mmtp.ProtocolMessageType_UNSUBSCRIBE_MESSAGE, msg.GetProtocolMessage().GetProtocolMsgType())
		require.Equal(t, subject, msg.GetProtocolMessage().GetUnsubscribeMessage().GetSubject())
	// The subscriber is gone a moment before the message is sent, and that is what callers wait for.
	case <-time.After(5 * time.Second):
		t.Fatal("the Edge Router did not unsubscribe at the Router")
	}
}

func TestRecheckDropsOnlyWhatIsDenied(t *testing.T) {
	const alice, bob = "urn:mrn:mcp:entity:idp1:org1:alice", "urn:mrn:mcp:entity:idp1:org1:bob"
	fake := newFakeSubjectControl(t)
	fake.set(func(f *fakeSubjectControl) { f.decision = decisionAllow })
	useSubjectControl(t, fake)
	er, agents := heldSubscriptions(t, testSubject, alice, bob)
	ctx := context.Background()

	er.recheckSubscriptions(ctx, "", "")
	require.Equal(t, 2, er.subscribers(testSubject), "both are still allowed")
	require.ElementsMatch(t, []string{alice + " " + testSubject + " SUB", bob + " " + testSubject + " SUB"}, fake.asked())

	// Alice's permission is revoked: only hers goes, and the Router subscription stays for Bob.
	fake.set(func(f *fakeSubjectControl) { f.denied = map[string]bool{alice: true} })
	er.recheckSubscriptions(ctx, "", "")
	require.Equal(t, 1, er.subscribers(testSubject))
	stored, err := er.store.Subscriptions(ctx, agents[0].ID)
	require.NoError(t, err)
	require.Empty(t, stored, "the dropped subscription must not come back after a restart")
	stored, err = er.store.Subscriptions(ctx, agents[1].ID)
	require.NoError(t, err)
	require.Equal(t, []string{testSubject}, stored)
	require.Empty(t, er.outgoingChannel)

	// Bob's goes too: now the Edge Router unsubscribes at the Router.
	fake.set(func(f *fakeSubjectControl) { f.denied[bob] = true })
	er.recheckSubscriptions(ctx, "", "")
	require.Equal(t, 0, er.subscribers(testSubject))
	require.NotContains(t, er.subscriptions, testSubject)
	requireUpstreamUnsubscribe(t, er, testSubject)
}

func TestRecheckKeepsSubscriptionsWhenTheServiceGivesNoAnswer(t *testing.T) {
	fake := newFakeSubjectControl(t) // would answer DENY
	useSubjectControl(t, fake)
	er, _ := heldSubscriptions(t, testSubject, testAgentMrn)

	for name, breakIt := range map[string]func(*fakeSubjectControl){
		"error":        func(f *fakeSubjectControl) { f.decisionError = "cannot check the permission right now" },
		"unknown word": func(f *fakeSubjectControl) { f.decision = "MAYBE" },
	} {
		fake.set(func(f *fakeSubjectControl) {
			f.decision, f.decisionError = decisionDeny, ""
			breakIt(f)
		})
		er.recheckSubscriptions(context.Background(), "", "")
		require.Equal(t, 1, er.subscribers(testSubject), name)
	}

	fake.down()
	require.Eventually(t, func() bool { return !subjectCtl.connected() }, 5*time.Second, time.Millisecond)
	er.recheckSubscriptions(context.Background(), "", "")
	require.Equal(t, 1, er.subscribers(testSubject), "unreachable")
	require.Empty(t, er.outgoingChannel)
}

func TestRecheckFollowsTheAllowlist(t *testing.T) {
	fake := newFakeSubjectControl(t) // answers DENY to every decision
	fake.set(func(f *fakeSubjectControl) {
		f.allowlist = `[{"pattern":"urn:mrn:mcp:service:idp1:org1:.*","actions":["SUB"]}]`
	})
	useSubjectControl(t, fake)
	er, _ := heldSubscriptions(t, testSubject, testAgentMrn)

	er.recheckSubscriptions(context.Background(), "", "")
	require.Equal(t, 1, er.subscribers(testSubject), "on the allowlist")
	require.Empty(t, fake.asked(), "an allowlisted subscription needs no decision")

	// The entry is removed. Once the new list is here the subscription depends on a decision, which is DENY.
	fake.set(func(f *fakeSubjectControl) { f.allowlist = `[]` })
	fake.push()
	require.Eventually(t, func() bool { return !subjectCtl.onAllowlist(testSubject, actionSubscribe) }, 5*time.Second, time.Millisecond)
	er.recheckSubscriptions(context.Background(), "", "")
	require.Equal(t, 0, er.subscribers(testSubject))
	requireUpstreamUnsubscribe(t, er, testSubject)
}

func TestRecheckDropsAnonymousSubscriptionsMadeBeforeSubjectControl(t *testing.T) {
	fake := newFakeSubjectControl(t)
	fake.set(func(f *fakeSubjectControl) { f.decision = decisionAllow })
	useSubjectControl(t, fake)
	er, _ := heldSubscriptions(t, testSubject, "")

	er.recheckSubscriptions(context.Background(), "", "")
	require.Equal(t, 0, er.subscribers(testSubject))
	require.Empty(t, fake.asked())
}

func TestRecheckDoesNothingWithoutSubjectControl(t *testing.T) {
	require.Nil(t, subjectCtl)
	er, _ := heldSubscriptions(t, testSubject, "")
	er.recheckSubscriptions(context.Background(), "", "")
	require.Equal(t, 1, er.subscribers(testSubject))
}

// What the service pushes ends subscriptions without anyone asking on a timer.
func TestPushedChangesEndSubscriptions(t *testing.T) {
	const alice, bob = "urn:mrn:mcp:entity:idp1:org1:alice", "urn:mrn:mcp:entity:idp1:org1:bob"
	er, _ := heldSubscriptions(t, testSubject, alice, bob)
	fake := newFakeSubjectControl(t)
	fake.set(func(f *fakeSubjectControl) { f.decision = decisionAllow })
	// As in run(): the variable and the recheck are set before the connection opens.
	subjectCtl = newSubjectControl(fake.server.URL, fake.server.Client())
	subjectCtl.recheck = er.recheckSubscriptions
	t.Cleanup(func() { subjectCtl = nil })
	fake.connect(subjectCtl)
	subscribers := func(n int) func() bool { return func() bool { return er.subscribers(testSubject) == n } }

	asked := func(n int) func() bool { return func() bool { return len(fake.asked()) == n } }
	require.Eventually(t, asked(4), 5*time.Second, time.Millisecond, "the new connection asks about both, at once and once more a little later")

	// Alice's permission is revoked. A change of someone else's permission, or of hers on another subject, is not hers.
	fake.set(func(f *fakeSubjectControl) { f.denied = map[string]bool{alice: true} })
	fake.changed("urn:mrn:mcp:entity:idp1:org1:carol", testSubject)
	fake.changed(alice, "another subject")
	fake.changed(bob, testSubject)
	require.Eventually(t, asked(6), 5*time.Second, time.Millisecond, "only Bob's change is asked about, at once and once more a little later")
	require.Equal(t, 2, er.subscribers(testSubject))
	fake.changed(alice, testSubject)
	require.Eventually(t, subscribers(1), 5*time.Second, time.Millisecond)

	// Bob's permission runs out: the answer said how long it lasts. The service cannot answer when
	// the Edge Router asks again, which keeps the subscription, and the Edge Router goes on asking
	// until the service says DENY.
	bobAgent := &Agent{authenticated: true}
	bobAgent.Mrn = bob
	fake.set(func(f *fakeSubjectControl) { f.ttlMs = 50 })
	require.True(t, subjectCtl.allows(context.Background(), bobAgent, testSubject, actionSubscribe))
	fake.set(func(f *fakeSubjectControl) { f.decisionError, f.ttlMs = "cannot check the permission right now", 0 })
	// Seven so far with the one about Alice, and this Subscribe is the eighth.
	require.Eventually(t, asked(10), 5*time.Second, time.Millisecond, "asked when the permission ran out, and again after no answer")
	require.Equal(t, 1, er.subscribers(testSubject), "no answer keeps the subscription")
	fake.set(func(f *fakeSubjectControl) { f.decisionError, f.denied[bob] = "", true })
	require.Eventually(t, subscribers(0), 5*time.Second, time.Millisecond)
	requireUpstreamUnsubscribe(t, er, testSubject)
	require.Empty(t, subjectCtl.expiry, "the timer removed itself")
}

// A permission is revoked while a Subscribe is being let in: the answer is from before the change,
// and the change is announced before the subscription exists, so the recheck it starts finds
// nothing. The subscription must still be asked about soon, not when the answer's ttl_ms is over.
func TestSubscriptionLetInDuringAChangeIsAskedAboutAgain(t *testing.T) {
	const alice = "urn:mrn:mcp:entity:idp1:org1:alice"
	er, _ := heldSubscriptions(t, testSubject)
	fake := newFakeSubjectControl(t)
	fake.set(func(f *fakeSubjectControl) { f.decision, f.changeFirst, f.ttlMs = decisionAllow, true, 3_600_000 })
	subjectCtl = newSubjectControl(fake.server.URL, fake.server.Client())
	subjectCtl.recheck = er.recheckSubscriptions
	// Long enough for the lines below to make the subscription before the Edge Router asks again.
	old := recheckRetry
	recheckRetry = 500 * time.Millisecond
	t.Cleanup(func() { subjectCtl, recheckRetry = nil, old })
	fake.connect(subjectCtl)

	agent := &Agent{agentUuid: uuid.NewString(), authenticated: true}
	agent.ID, agent.Mrn = agent.agentUuid, alice
	require.True(t, subjectCtl.allows(context.Background(), agent, testSubject, actionSubscribe))
	fake.set(func(f *fakeSubjectControl) { f.changeFirst, f.denied = false, map[string]bool{alice: true} })
	er.subscribe(t, agent, testSubject)
	require.Equal(t, 1, er.subscribers(testSubject))

	require.Eventually(t, func() bool { return er.subscribers(testSubject) == 0 }, 5*time.Second, time.Millisecond)
}

// subscribe makes the Agent a subscriber of the subject, as the Edge Router does once a Subscribe is let in.
func (er *EdgeRouter) subscribe(t *testing.T, agent *Agent, subject string) {
	t.Helper()
	require.NoError(t, er.store.UpsertSession(context.Background(), persistence.Session{ID: agent.ID, Kind: persistence.SessionKindAgent, MRN: agent.Mrn}, uuid.NewString()))
	require.NoError(t, er.store.Subscribe(context.Background(), agent.ID, subject))
	er.subMu.Lock()
	defer er.subMu.Unlock()
	sub := er.subscriptions[subject]
	if sub == nil {
		sub = NewSubscription(subject)
		er.subscriptions[subject] = sub
	}
	sub.AddSubscriber(agent)
}

// The same with the allowlist: a Subscribe passes on an entry, and the list that no longer has the
// entry arrives before the subscription exists. Nothing was asked, so no answer set a timer, and
// the recheck the new list starts finds nothing. The second look after it does.
func TestSubscriptionLetInWhileTheAllowlistChangesIsAskedAbout(t *testing.T) {
	const alice = "urn:mrn:mcp:entity:idp1:org1:alice"
	er, _ := heldSubscriptions(t, testSubject)
	fake := newFakeSubjectControl(t) // answers DENY
	fake.set(func(f *fakeSubjectControl) {
		f.allowlist = `[{"pattern":"urn:mrn:mcp:service:idp1:org1:.*","actions":["SUB"]}]`
	})
	var rechecked atomic.Int32
	subjectCtl = newSubjectControl(fake.server.URL, fake.server.Client())
	subjectCtl.recheck = func(ctx context.Context, mrn, subject string) {
		er.recheckSubscriptions(ctx, mrn, subject)
		rechecked.Add(1)
	}
	// Long enough for the lines below to make the subscription before the Edge Router looks again.
	old := recheckRetry
	recheckRetry = 500 * time.Millisecond
	t.Cleanup(func() { subjectCtl, recheckRetry = nil, old })
	fake.connect(subjectCtl)

	agent := &Agent{agentUuid: uuid.NewString(), authenticated: true}
	agent.ID, agent.Mrn = agent.agentUuid, alice
	require.True(t, subjectCtl.allows(context.Background(), agent, testSubject, actionSubscribe))
	fake.set(func(f *fakeSubjectControl) { f.allowlist = `[]` })
	fake.push()
	require.Eventually(t, func() bool { return rechecked.Load() >= 2 }, 5*time.Second, time.Millisecond,
		"the rechecks that the two lists started are over, and found nothing")
	er.subscribe(t, agent, testSubject)
	require.Empty(t, fake.asked())

	require.Eventually(t, func() bool { return er.subscribers(testSubject) == 0 }, 5*time.Second, time.Millisecond)
}

// Many changes in a row, as when an administrator replaces the allowlist entry by entry, do not
// start as many rechecks of everything, and what a pair's timer asks does not wait for them.
func TestBurstOfChangesDoesNotPileUpRechecks(t *testing.T) {
	const alice, bob = "urn:mrn:mcp:entity:idp1:org1:alice", "urn:mrn:mcp:entity:idp1:org1:bob"
	er, _ := heldSubscriptions(t, testSubject, alice, bob)
	fake := newFakeSubjectControl(t)
	fake.set(func(f *fakeSubjectControl) { f.decision = decisionAllow })
	var all, running atomic.Int32 // rechecks of everything: started so far, and going on now
	var meanwhile atomic.Bool     // a pair was asked about while one of them was going on
	subjectCtl = newSubjectControl(fake.server.URL, fake.server.Client())
	subjectCtl.recheck = func(ctx context.Context, mrn, subject string) {
		if mrn == "" && subject == "" {
			all.Add(1)
			running.Add(1)
			defer running.Add(-1)
			time.Sleep(150 * time.Millisecond) // as with many subscriptions to ask about
		} else if running.Load() > 0 {
			meanwhile.Store(true)
		}
		er.recheckSubscriptions(ctx, mrn, subject)
	}
	old := recheckRetry
	recheckRetry = 300 * time.Millisecond
	t.Cleanup(func() { subjectCtl, recheckRetry = nil, old })
	fake.connect(subjectCtl)

	for range 50 {
		fake.push()
	}
	// Bob's timer is due while the second look after the last message is going on.
	subjectCtl.recheckAfter(bob, testSubject, recheckRetry+50*time.Millisecond)
	time.Sleep(100 * time.Millisecond)
	fake.set(func(f *fakeSubjectControl) { f.denied = map[string]bool{alice: true} })

	subscribers := func() bool { return er.subscribers(testSubject) == 1 }
	require.Eventually(t, subscribers, 5*time.Second, time.Millisecond, "what changed during the burst is still found afterwards")
	require.Eventually(t, meanwhile.Load, 5*time.Second, time.Millisecond, "a pair's timer does not wait for the rechecks of everything")
	time.Sleep(recheckRetry)
	require.LessOrEqual(t, all.Load(), int32(5), "one on connecting, one running and one waiting during the burst, and the second look")
}

// A timer must not fire before the subscription it is for exists: it would find nothing to ask
// about, and nothing else asks when a permission simply ends.
func TestSubscriptionIsStillThereWhenItsTimerFires(t *testing.T) {
	const alice = "urn:mrn:mcp:entity:idp1:org1:alice"
	agent := &Agent{agentUuid: uuid.NewString(), authenticated: true}
	agent.ID, agent.Mrn = agent.agentUuid, alice
	old := recheckRetry
	recheckRetry = 500 * time.Millisecond
	t.Cleanup(func() { subjectCtl, recheckRetry = nil, old })

	connect := func(t *testing.T, ttlMs int64) (*EdgeRouter, *fakeSubjectControl, *atomic.Int32) {
		er, _ := heldSubscriptions(t, testSubject)
		fake := newFakeSubjectControl(t)
		fake.set(func(f *fakeSubjectControl) { f.decision, f.ttlMs = decisionAllow, ttlMs })
		var timed atomic.Int32 // rechecks of the pair, which only its timer starts here
		subjectCtl = newSubjectControl(fake.server.URL, fake.server.Client())
		subjectCtl.recheck = func(ctx context.Context, mrn, subject string) {
			if mrn != "" {
				timed.Add(1)
				er.recheckSubscriptions(ctx, mrn, subject)
			}
		}
		fake.connect(subjectCtl)
		return er, fake, &timed
	}

	// The permission ends a moment after the answer: the timer waits for the Subscribe to become a subscription.
	t.Run("a permission about to end", func(t *testing.T) {
		er, fake, timed := connect(t, 1)
		require.True(t, subjectCtl.allows(context.Background(), agent, testSubject, actionSubscribe))
		time.Sleep(50 * time.Millisecond)
		require.Zero(t, timed.Load())
		er.subscribe(t, agent, testSubject)
		fake.set(func(f *fakeSubjectControl) { f.decision = decisionDeny })
		require.Eventually(t, func() bool { return er.subscribers(testSubject) == 0 }, 5*time.Second, time.Millisecond)
	})

	// A subscription that is held has nothing to wait for: it is asked about when its permission ends.
	t.Run("a held subscription whose permission is about to end", func(t *testing.T) {
		er, fake, timed := connect(t, 20)
		er.subscribe(t, agent, testSubject)
		er.recheckSubscriptions(context.Background(), alice, testSubject)
		require.Eventually(t, func() bool { return timed.Load() > 0 }, 250*time.Millisecond, time.Millisecond)
		fake.set(func(f *fakeSubjectControl) { f.decision = decisionDeny })
		require.Eventually(t, func() bool { return er.subscribers(testSubject) == 0 }, 5*time.Second, time.Millisecond)
	})

	// A timer is left from a subscription that has ended and is due any moment. The answer to a new
	// Subscribe sets the timer anew, so the old one does not fire in its place.
	t.Run("a timer left by an earlier subscription", func(t *testing.T) {
		_, _, timed := connect(t, 3_600_000)
		subjectCtl.recheckAfter(alice, testSubject, 20*time.Millisecond)
		require.True(t, subjectCtl.allows(context.Background(), agent, testSubject, actionSubscribe))
		time.Sleep(100 * time.Millisecond)
		require.Zero(t, timed.Load())
		subjectCtl.mu.RLock()
		defer subjectCtl.mu.RUnlock()
		require.Len(t, subjectCtl.expiry, 1, "the timer of the new answer is waiting")
	})
}

// A revoked permission ends a real subscription: the Agent subscribed over a connection, and after
// the recheck a message published to the subject is no longer queued for it.
func TestRevokedPermissionEndsAnExistingSubscription(t *testing.T) {
	fake := newFakeSubjectControl(t)
	fake.set(func(f *fakeSubjectControl) { f.decision = decisionAllow })
	useSubjectControl(t, fake)
	agent := openAuthenticatedAgentConnection(t, testAgentMrn)
	require.Equal(t, mmtp.ResponseEnum_GOOD, agent.request(t, newSubscribeMessage(testSubject)))
	require.NotNil(t, agent.forwarded())

	er := &EdgeRouter{subscriptions: agent.subs, subMu: agent.subMu, store: agent.store, outgoingChannel: agent.receive}
	fake.set(func(f *fakeSubjectControl) { f.decision = decisionDeny })
	er.recheckSubscriptions(context.Background(), "", "")

	require.Equal(t, 0, er.subscribers(testSubject))
	unsubscribe := agent.forwarded()
	require.NotNil(t, unsubscribe)
	require.Equal(t, mmtp.ProtocolMessageType_UNSUBSCRIBE_MESSAGE, unsubscribe.GetProtocolMessage().GetProtocolMsgType())

	// Subscribing anew is refused as well, and the connection is still usable.
	require.Equal(t, mmtp.ResponseEnum_ERROR, agent.request(t, newSubscribeMessage(testSubject)))
}

// A session resumed with a reconnect token comes back with its subscriptions. The ones revoked in the
// meantime must not come back with it, or the Agent would be refused a new subscription and still
// receive on the old one.
func TestResumedSessionLosesRevokedSubscriptions(t *testing.T) {
	const publisher = "urn:mrn:mcp:entity:idp1:org1:publisher"
	for name, tc := range map[string]struct {
		change func(*fakeSubjectControl)
		kept   bool
	}{
		"denied": {func(f *fakeSubjectControl) { f.denied = map[string]bool{testAgentMrn: true} }, false},
		// An outage of the service must not unsubscribe whoever reconnects during it.
		"no answer": {func(f *fakeSubjectControl) { f.decisionError = "cannot check the permission right now" }, true},
	} {
		t.Run(name, func(t *testing.T) {
			fake := newFakeSubjectControl(t)
			fake.set(func(f *fakeSubjectControl) { f.decision = decisionAllow })
			useSubjectControl(t, fake)
			er := newTestEdgeRouter(t, persistence.NewMemoryStore())
			first := er.connect(t, testAgentMrn)
			require.Equal(t, mmtp.ResponseEnum_GOOD, first.request(t, newSubscribeMessage(testSubject)))

			fake.set(tc.change)
			resumed := er.resume(t, testAgentMrn, first.reconnectToken)

			held, err := er.store.Subscriptions(context.Background(), er.mrnToAgent[testAgentMrn].ID)
			require.NoError(t, err)
			if tc.kept {
				require.Equal(t, []string{testSubject}, held)
				return
			}
			require.Empty(t, held)
			other := er.connect(t, publisher)
			require.Equal(t, mmtp.ResponseEnum_GOOD, other.request(t, other.sendMessage(t, testSubject)))
			require.Empty(t, resumed.inbox(t), "nothing published after the revocation reaches the resumed session")
			require.Empty(t, first.inbox(t), "nor the connection that was open all along, as it is the same session")
		})
	}
}

// An Agent that sends Disconnect has ended its session, even if it goes away without finishing the
// websocket close handshake: nothing is left to resume, and nothing is queued for it any more.
func TestDisconnectEndsTheSessionWhenTheWebsocketDoesNotCloseCleanly(t *testing.T) {
	store, err := persistence.Open(filepath.Join(t.TempDir(), "edgerouter.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })
	er := newTestEdgeRouter(t, store)
	agent := er.connect(t, testAgentMrn)
	require.Equal(t, mmtp.ResponseEnum_GOOD, agent.request(t, newSubscribeMessage(testSubject)))

	disconnect := &mmtp.MmtpMessage{
		MsgType: mmtp.MsgType_PROTOCOL_MESSAGE,
		Uuid:    uuid.NewString(),
		Body: &mmtp.MmtpMessage_ProtocolMessage{ProtocolMessage: &mmtp.ProtocolMessage{
			ProtocolMsgType: mmtp.ProtocolMessageType_DISCONNECT_MESSAGE,
			Body:            &mmtp.ProtocolMessage_DisconnectMessage{DisconnectMessage: &mmtp.Disconnect{}},
		}},
	}
	require.Equal(t, mmtp.ResponseEnum_GOOD, agent.request(t, disconnect))
	require.NoError(t, agent.conn.CloseNow(), "the Agent is gone before the close handshake")

	require.Eventually(t, func() bool {
		_, err := store.SessionByToken(context.Background(), persistence.SessionKindAgent, agent.reconnectToken)
		return errors.Is(err, persistence.ErrNotFound)
	}, 10*time.Second, 50*time.Millisecond, "the session and its reconnect token are gone")
	er.subMu.RLock()
	defer er.subMu.RUnlock()
	require.Empty(t, er.subs, "and so is its subscription")
}

// inbox asks for every message waiting for the Agent and returns who sent each one.
func (a *authenticatedAgent) inbox(t *testing.T) []string {
	t.Helper()
	receive := &mmtp.MmtpMessage{
		MsgType: mmtp.MsgType_PROTOCOL_MESSAGE,
		Uuid:    uuid.NewString(),
		Body: &mmtp.MmtpMessage_ProtocolMessage{ProtocolMessage: &mmtp.ProtocolMessage{
			ProtocolMsgType: mmtp.ProtocolMessageType_RECEIVE_MESSAGE,
			Body:            &mmtp.ProtocolMessage_ReceiveMessage{ReceiveMessage: &mmtp.Receive{}},
		}},
	}
	require.NoError(t, rw.WriteMessage(a.ctx, a.conn, receive))
	response, _, err := rw.ReadMessage(a.ctx, a.conn)
	require.NoError(t, err)
	require.Equal(t, receive.GetUuid(), response.GetResponseMessage().GetResponseToUuid())
	var senders []string
	for _, content := range response.GetResponseMessage().GetMessageContent() {
		senders = append(senders, content.GetMsg().GetHeader().GetSender())
	}
	return senders
}

// A chat room is a subject named by the room's MRN. Every device in the room subscribes to it and
// publishes to it; the Edge Router hands each message to every other device in the room, and subject
// control keeps everyone else out.
func TestDevicesChatThroughTheirRoomMRN(t *testing.T) {
	const (
		room     = "urn:mrn:mcp:vessel:idp1:org1:ship1"
		outsider = "urn:mrn:mcp:device:idp1:org2:stranger"
	)
	devices := []string{
		"urn:mrn:mcp:device:idp1:org1:ship1-bridge",
		"urn:mrn:mcp:device:idp1:org1:ship1-engine",
		"urn:mrn:mcp:device:idp1:org1:ship1-tablet",
	}
	fake := newFakeSubjectControl(t)
	fake.set(func(f *fakeSubjectControl) {
		f.decision = decisionAllow
		f.denied = map[string]bool{outsider: true}
	})
	useSubjectControl(t, fake)
	store, err := persistence.Open(filepath.Join(t.TempDir(), "edgerouter.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })
	er := newTestEdgeRouter(t, store)

	members := make([]*authenticatedAgent, 0, len(devices))
	for _, mrn := range devices {
		device := er.connect(t, mrn)
		require.Equal(t, mmtp.ResponseEnum_GOOD, device.request(t, newSubscribeMessage(room)))
		members = append(members, device)
	}
	forwarded := er.forwardedAll()
	require.Len(t, forwarded, 1, "the room is subscribed at the Router once, not once per device")
	require.Equal(t, room, forwarded[0].GetProtocolMessage().GetSubscribeMessage().GetSubject())

	stranger := er.connect(t, outsider)
	require.Equal(t, mmtp.ResponseEnum_ERROR, stranger.request(t, newSubscribeMessage(room)))
	require.Equal(t, mmtp.ResponseEnum_ERROR, stranger.request(t, stranger.sendMessage(t, room)))

	for _, device := range members {
		require.Equal(t, mmtp.ResponseEnum_GOOD, device.request(t, device.sendMessage(t, room)))
	}
	require.Len(t, er.forwardedAll(), len(members), "every chat message also goes to the Router for other Edge Routers")

	for i, device := range members {
		others := append(append([]string(nil), devices[:i]...), devices[i+1:]...)
		require.ElementsMatch(t, others, device.inbox(t), "%s gets the others' messages, not its own", device.mrn)
		require.Empty(t, device.inbox(t), "a received message is not delivered again")
	}
	require.Empty(t, stranger.inbox(t))
}

// forwardedAll drains every message the Edge Router passed on towards the Router.
func (c *testAgentConnection) forwardedAll() []*mmtp.MmtpMessage {
	var all []*mmtp.MmtpMessage
	for {
		select {
		case msg := <-c.receive:
			all = append(all, msg)
		default:
			return all
		}
	}
}
