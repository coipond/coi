package sshagent

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// shortTempDir makes a directory whose path is short enough for a Unix socket
// (t.TempDir can exceed the 107-byte sun_path limit).
func shortTempDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "ag")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

// fakeAgent stands in for the host ssh-agent: it records every request body it
// receives and answers each with handler, which writes the reply itself and
// returns false to drop the connection instead of replying.
type fakeAgent struct {
	path    string
	ln      net.Listener
	mu      sync.Mutex
	got     [][]byte
	handler func(c net.Conn, req []byte) bool
}

func newFakeAgent(t *testing.T, handler func(c net.Conn, req []byte) bool) *fakeAgent {
	t.Helper()
	fa := &fakeAgent{path: filepath.Join(shortTempDir(t), "agent.sock"), handler: handler}
	ln, err := net.Listen("unix", fa.path)
	if err != nil {
		t.Fatal(err)
	}
	fa.ln = ln
	t.Cleanup(func() { _ = ln.Close() })
	go fa.serve()
	return fa
}

func (fa *fakeAgent) serve() {
	for {
		c, err := fa.ln.Accept()
		if err != nil {
			return
		}
		go fa.handle(c)
	}
}

func (fa *fakeAgent) handle(c net.Conn) {
	defer c.Close()
	for {
		body, err := readFrame(c)
		if err != nil {
			return
		}
		fa.mu.Lock()
		fa.got = append(fa.got, body)
		fa.mu.Unlock()
		if !fa.handler(c, body) {
			return
		}
	}
}

func (fa *fakeAgent) received() [][]byte {
	fa.mu.Lock()
	defer fa.mu.Unlock()
	out := make([][]byte, len(fa.got))
	copy(out, fa.got)
	return out
}

// replyWith answers every request with a fixed body.
func replyWith(body []byte) func(net.Conn, []byte) bool {
	return func(c net.Conn, _ []byte) bool {
		return writeFrame(c, body) == nil
	}
}

// relay is a running Serve over a fake agent.
type relay struct {
	path      string
	dialCount *int32
	done      chan error
	cancel    context.CancelFunc
}

func startRelay(t *testing.T, agentPath string, dialErr func(n int32) error) *relay {
	t.Helper()
	path := filepath.Join(shortTempDir(t), "relay.sock")
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	var dc int32
	r := &relay{path: path, dialCount: &dc, done: make(chan error, 1), cancel: cancel}
	go func() {
		r.done <- Serve(ctx, ln, func() (net.Conn, error) {
			n := atomic.AddInt32(&dc, 1)
			if dialErr != nil {
				if err := dialErr(n); err != nil {
					return nil, err
				}
			}
			return net.Dial("unix", agentPath)
		})
	}()
	// The done channel is buffered, so Serve's return is captured without a
	// reader; a test that wants it (ctx cancel) reads it, the rest do not.
	t.Cleanup(cancel)
	return r
}

func (r *relay) dial(t *testing.T) net.Conn {
	t.Helper()
	c, err := net.Dial("unix", r.path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

// request sends one agent request and returns the full reply frame.
func request(t *testing.T, c net.Conn, body []byte) []byte {
	t.Helper()
	if err := writeFrame(c, body); err != nil {
		t.Fatal(err)
	}
	return readOneFrame(t, c)
}

func readOneFrame(t *testing.T, c net.Conn) []byte {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	frame, err := readFrameWithHeader(c)
	if err != nil {
		t.Fatalf("reading reply: %v", err)
	}
	return frame
}

func TestServe_ForwardsListAndSign(t *testing.T) {
	listReply := []byte{12, 0, 0, 0, 1}
	signReply := []byte{14, 0, 0, 0, 2, 0xaa, 0xbb}
	agent := newFakeAgent(t, func(c net.Conn, req []byte) bool {
		var body []byte
		if req[0] == requestIdentities {
			body = listReply
		} else {
			body = signReply
		}
		return writeFrame(c, body) == nil
	})
	r := startRelay(t, agent.path, nil)

	listReq := []byte{requestIdentities}
	if got := request(t, r.dial(t), listReq); !equalFrame(got, listReply) {
		t.Errorf("list reply = %v, want %v", got, listReply)
	}
	signReq := []byte{signRequest, 'd', 'a', 't', 'a'}
	if got := request(t, r.dial(t), signReq); !equalFrame(got, signReply) {
		t.Errorf("sign reply = %v, want %v", got, signReply)
	}
	got := agent.received()
	if len(got) != 2 || got[0][0] != requestIdentities || got[1][0] != signRequest {
		t.Errorf("agent received %v, want the list then the sign request", got)
	}
}

func TestServe_RefusesEveryOtherRequest(t *testing.T) {
	// 1,3,7,8,9 are the v1 add/remove/lock requests; 17-26 the v2 add, remove,
	// smartcard, lock/unlock and constrained requests; 27 here carries a body
	// that is not the session-bind name; 200 unknown.
	for _, typ := range []byte{1, 3, 7, 8, 9, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 200} {
		t.Run(strconv.Itoa(int(typ)), func(t *testing.T) {
			agent := newFakeAgent(t, replyWith([]byte{6}))
			r := startRelay(t, agent.path, nil)
			reply := request(t, r.dial(t), []byte{typ, 1, 2, 3})
			if !isFailure(reply) {
				t.Errorf("type %d reply = %v, want the failure frame %v", typ, reply, failureFrame)
			}
			if n := atomic.LoadInt32(r.dialCount); n != 0 {
				t.Errorf("type %d dialled the agent %d times, want 0", typ, n)
			}
			if got := agent.received(); len(got) != 0 {
				t.Errorf("type %d reached the agent: %v", typ, got)
			}
		})
	}
}

// extensionBody builds an extension request (27) for the given name and
// payload. The forwarded name is spelled out here, not taken from the
// production constant, so a change there cannot silently move the tests.
func extensionBody(name string, payload []byte) []byte {
	b := []byte{27}
	b = append(b, agentString([]byte(name))...)
	return append(b, payload...)
}

const testBindName = "session-bind@openssh.com"

// The relay forwards a session-bind@openssh.com extension to the agent and
// keeps one agent connection for the client: two binds, a list and a sign all
// reach the agent in order and their replies come back unchanged.
func TestServe_ForwardsSessionBind(t *testing.T) {
	agent := newFakeAgent(t, func(c net.Conn, req []byte) bool {
		return writeFrame(c, []byte{req[0] + 1}) == nil
	})
	r := startRelay(t, agent.path, nil)
	c := r.dial(t)
	bind1 := extensionBody(testBindName, []byte{1, 2})
	bind2 := extensionBody(testBindName, []byte{3})
	listReq := []byte{requestIdentities}
	signReq := []byte{signRequest, 'd'}
	for i, tc := range []struct {
		req   []byte
		reply []byte
	}{
		{bind1, []byte{28}},
		{bind2, []byte{28}},
		{listReq, []byte{12}},
		{signReq, []byte{14}},
	} {
		if got := request(t, c, tc.req); !equalFrame(got, tc.reply) {
			t.Errorf("request %d reply = %v, want %v", i, got, tc.reply)
		}
	}
	if n := atomic.LoadInt32(r.dialCount); n != 1 {
		t.Errorf("agent dialled %d times, want 1", n)
	}
	want := [][]byte{bind1, bind2, listReq, signReq}
	got := agent.received()
	if len(got) != len(want) {
		t.Fatalf("agent received %d requests, want %d: %v", len(got), len(want), got)
	}
	for i := range want {
		if string(got[i]) != string(want[i]) {
			t.Errorf("agent request %d = %v, want %v", i, got[i], want[i])
		}
	}
}

// An agent that does not know the extension refuses it and the relay passes
// that refusal on, so plain keys keep working with such an agent. The agent's
// own failure byte is passed on too: the relay does not answer the bind
// itself.
func TestServe_PassesOnRefusedSessionBind(t *testing.T) {
	for _, refusal := range [][]byte{{28}, {5}} {
		agent := newFakeAgent(t, func(c net.Conn, req []byte) bool {
			if req[0] == 27 {
				return writeFrame(c, refusal) == nil
			}
			return writeFrame(c, []byte{12, 1}) == nil
		})
		r := startRelay(t, agent.path, nil)
		c := r.dial(t)
		if got := request(t, c, extensionBody(testBindName, nil)); !equalFrame(got, refusal) {
			t.Errorf("bind reply = %v, want the agent's refusal %v", got, refusal)
		}
		if got := request(t, c, []byte{requestIdentities}); !equalFrame(got, []byte{12, 1}) {
			t.Errorf("list reply = %v, want the forwarded reply", got)
		}
		if n := atomic.LoadInt32(r.dialCount); n != 1 {
			t.Errorf("agent dialled %d times, want 1", n)
		}
		if got := agent.received(); len(got) != 2 || got[0][0] != 27 {
			t.Errorf("agent received %v, want the bind then the list", got)
		}
	}
}

// Only the session-bind extension passes, and only under its exact name: the
// name is compared with its wire length prefix, so a shorter, longer or
// truncated name, a wrong type, or any other extension is refused and never
// reaches the agent.
func TestServe_RefusesOtherExtensions(t *testing.T) {
	const full = "session-bind@openssh.com"
	for _, tc := range []struct {
		what string
		body []byte
	}{
		{"empty name", extensionBody("", nil)},
		{"shorter name", extensionBody("session-bind@openssh.co", nil)},
		{"longer name", extensionBody("session-bind@openssh.comx", nil)},
		{"prefixed name", extensionBody("xsession-bind@openssh.com", nil)},
		{"wrong case", extensionBody("Session-Bind@openssh.com", nil)},
		{"name plus NUL", extensionBody(full+"\x00", nil)},
		{"other extension", extensionBody("query", nil)},
		{"no name", []byte{27}},
		{"two length bytes", []byte{27, 0, 0}},
		{"length 24, 23 name bytes", append([]byte{27, 0, 0, 0, 24}, full[:23]...)},
		{"length 23, full name", append([]byte{27, 0, 0, 0, 23}, full...)},
		{"length 25, full name", append([]byte{27, 0, 0, 0, 25}, full...)},
		{"length 0xffffffff, full name", append([]byte{27, 0xff, 0xff, 0xff, 0xff}, full...)},
		{"bind name under type 25", append([]byte{25, 0, 0, 0, 24}, full...)},
	} {
		t.Run(tc.what, func(t *testing.T) {
			agent := newFakeAgent(t, replyWith([]byte{6}))
			r := startRelay(t, agent.path, nil)
			if reply := request(t, r.dial(t), tc.body); !isFailure(reply) {
				t.Errorf("reply = %v, want the failure frame", reply)
			}
			if n := atomic.LoadInt32(r.dialCount); n != 0 {
				t.Errorf("dialled the agent %d times, want 0", n)
			}
			if got := agent.received(); len(got) != 0 {
				t.Errorf("request reached the agent: %v", got)
			}
		})
	}
}

func TestServe_SplitFrame(t *testing.T) {
	agent := newFakeAgent(t, replyWith([]byte{12, 9}))
	r := startRelay(t, agent.path, nil)
	c := r.dial(t)
	full := frameBytes([]byte{requestIdentities})
	if _, err := c.Write(full[:3]); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Write(full[3:]); err != nil {
		t.Fatal(err)
	}
	if got := readOneFrame(t, c); !equalFrame(got, []byte{12, 9}) {
		t.Errorf("reply = %v, want the forwarded reply", got)
	}
}

func TestServe_TwoFramesInOneWrite(t *testing.T) {
	agent := newFakeAgent(t, replyWith([]byte{12, 7}))
	r := startRelay(t, agent.path, nil)
	c := r.dial(t)
	joined := append(frameBytes([]byte{requestIdentities}), frameBytes([]byte{requestIdentities})...)
	if _, err := c.Write(joined); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if got := readOneFrame(t, c); !equalFrame(got, []byte{12, 7}) {
			t.Errorf("reply %d = %v, want the forwarded reply", i, got)
		}
	}
}

func TestServe_RefusedThenAllowedOnOneConnection(t *testing.T) {
	agent := newFakeAgent(t, replyWith([]byte{12, 1}))
	r := startRelay(t, agent.path, nil)
	c := r.dial(t)
	if got := request(t, c, []byte{19}); !isFailure(got) {
		t.Errorf("refused reply = %v, want failure", got)
	}
	if got := request(t, c, []byte{requestIdentities}); !equalFrame(got, []byte{12, 1}) {
		t.Errorf("allowed reply = %v, want forwarded reply", got)
	}
	if n := atomic.LoadInt32(r.dialCount); n != 1 {
		t.Errorf("agent dialled %d times, want 1 (only for the allowed request)", n)
	}
	if got := agent.received(); len(got) != 1 || got[0][0] != requestIdentities {
		t.Errorf("agent received %v, want only the list request", got)
	}
}

func TestServe_ZeroLengthClosesConnection(t *testing.T) {
	agent := newFakeAgent(t, replyWith([]byte{12}))
	r := startRelay(t, agent.path, nil)
	c := r.dial(t)
	if _, err := c.Write([]byte{0, 0, 0, 0}); err != nil {
		t.Fatal(err)
	}
	if _, err := readRaw(c); !errors.Is(err, io.EOF) && err == nil {
		t.Fatalf("zero-length frame: read returned %v, want the connection closed", err)
	}
}

func TestServe_OversizedLengthClosesConnection(t *testing.T) {
	agent := newFakeAgent(t, replyWith([]byte{12}))
	r := startRelay(t, agent.path, nil)
	c := r.dial(t)
	hdr := make([]byte, 4)
	binary.BigEndian.PutUint32(hdr, maxFrame+1)
	if _, err := c.Write(hdr); err != nil {
		t.Fatal(err)
	}
	if _, err := readRaw(c); err == nil {
		t.Fatal("oversized length: connection stayed open, want it closed")
	}
}

func TestServe_EarlyCloseMidFrame(t *testing.T) {
	agent := newFakeAgent(t, replyWith([]byte{12}))
	r := startRelay(t, agent.path, nil)
	c := r.dial(t)
	if _, err := c.Write([]byte{0, 0}); err != nil { // partial header
		t.Fatal(err)
	}
	_ = c.Close()
	// The relay must still serve a fresh connection after the half-frame.
	if got := request(t, r.dial(t), []byte{requestIdentities}); !equalFrame(got, []byte{12}) {
		t.Errorf("relay did not recover: reply = %v", got)
	}
}

func TestServe_MaxConns(t *testing.T) {
	agent := newFakeAgent(t, replyWith([]byte{12}))
	r := startRelay(t, agent.path, nil)
	for i := 0; i < maxConns; i++ {
		c := r.dial(t)
		if got := request(t, c, []byte{requestIdentities}); !equalFrame(got, []byte{12}) {
			t.Fatalf("connection %d did not work: %v", i, got)
		}
	}
	// The next connection is refused: its reply read fails at once.
	extra := r.dial(t)
	_ = writeFrame(extra, []byte{requestIdentities})
	_ = extra.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := readRaw(extra); err == nil {
		t.Fatal("connection over the limit was served, want it closed")
	}
}

func TestServe_AgentDialFailsThenRecovers(t *testing.T) {
	agent := newFakeAgent(t, replyWith([]byte{12, 5}))
	r := startRelay(t, agent.path, func(n int32) error {
		if n == 1 {
			return errors.New("dial refused")
		}
		return nil
	})
	c := r.dial(t)
	if got := request(t, c, []byte{requestIdentities}); !isFailure(got) {
		t.Errorf("first reply = %v, want failure while the agent is unreachable", got)
	}
	if got := request(t, c, []byte{requestIdentities}); !equalFrame(got, []byte{12, 5}) {
		t.Errorf("second reply = %v, want the forwarded reply after redial", got)
	}
}

func TestServe_AgentClosesMidReply(t *testing.T) {
	var n int32
	agent := newFakeAgent(t, func(c net.Conn, req []byte) bool {
		if atomic.AddInt32(&n, 1) == 1 {
			return false // read the request, then drop without a reply
		}
		return writeFrame(c, []byte{12, 3}) == nil
	})
	r := startRelay(t, agent.path, nil)
	c := r.dial(t)
	if got := request(t, c, []byte{requestIdentities}); !isFailure(got) {
		t.Errorf("reply = %v, want failure when the agent drops mid-reply", got)
	}
	// The connection survives: the dead agent connection is dropped, and the
	// next request redials and gets the agent's real reply.
	if got := request(t, c, []byte{requestIdentities}); !equalFrame(got, []byte{12, 3}) {
		t.Errorf("second reply = %v, want the redial to succeed", got)
	}
}

// A client that has sent a session-bind is closed, not redialled, when its
// agent connection fails: the bind lives on that connection and a silent
// redial would lose it. The next client is served normally.
func TestServe_AgentFailureClosesBoundClient(t *testing.T) {
	for _, tc := range []struct {
		what      string
		dialErr   func(n int32) error
		dropNth   int32 // 1-based request index the agent drops without a reply (0 = none)
		bindReply byte  // reply to the bind when it is not the dropped request (0 = none)
	}{
		{what: "drop on the bind itself", dropNth: 1},
		{what: "drop on the list after an accepted bind", dropNth: 2, bindReply: 28},
		{what: "drop on the list after a refused bind", dropNth: 2, bindReply: 5},
		{
			what: "dial fails on a first-request bind",
			dialErr: func(n int32) error {
				if n == 1 {
					return errors.New("dial refused")
				}
				return nil
			},
		},
	} {
		t.Run(tc.what, func(t *testing.T) {
			var n int32
			agent := newFakeAgent(t, func(c net.Conn, req []byte) bool {
				if atomic.AddInt32(&n, 1) == tc.dropNth {
					return false
				}
				if req[0] == 27 {
					return writeFrame(c, []byte{tc.bindReply}) == nil
				}
				return writeFrame(c, []byte{12, 1}) == nil
			})
			r := startRelay(t, agent.path, tc.dialErr)
			c := r.dial(t)
			if tc.bindReply != 0 {
				if got := request(t, c, extensionBody(testBindName, nil)); !equalFrame(got, []byte{tc.bindReply}) {
					t.Fatalf("bind reply = %v, want %d", got, tc.bindReply)
				}
				_ = writeFrame(c, []byte{requestIdentities})
			} else {
				_ = writeFrame(c, extensionBody(testBindName, nil))
			}
			_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
			if _, err := readRaw(c); !errors.Is(err, io.EOF) {
				t.Errorf("read after the bound failure = %v, want io.EOF", err)
			}
			if n := atomic.LoadInt32(r.dialCount); n != 1 {
				t.Errorf("agent dialled %d times, want 1: no redial after a bound failure", n)
			}
			if got := request(t, r.dial(t), []byte{requestIdentities}); !equalFrame(got, []byte{12, 1}) {
				t.Errorf("new client reply = %v, want the forwarded reply", got)
			}
		})
	}
}

// A refused request from a bound client still gets the failure reply and
// keeps the agent connection: only a failed agent connection closes it.
func TestServe_BoundClientRefusedRequestKeepsConnection(t *testing.T) {
	agent := newFakeAgent(t, replyWith([]byte{12, 1}))
	r := startRelay(t, agent.path, nil)
	c := r.dial(t)
	if got := request(t, c, extensionBody(testBindName, nil)); !equalFrame(got, []byte{12, 1}) {
		t.Fatalf("bind reply = %v, want the forwarded reply", got)
	}
	if got := request(t, c, []byte{19}); !isFailure(got) {
		t.Errorf("refused reply = %v, want failure", got)
	}
	if got := request(t, c, []byte{requestIdentities}); !equalFrame(got, []byte{12, 1}) {
		t.Errorf("list reply = %v, want the forwarded reply on the same connection", got)
	}
	if n := atomic.LoadInt32(r.dialCount); n != 1 {
		t.Errorf("agent dialled %d times, want 1", n)
	}
}

// A bound client keeps the agent connection it bound on: a changed agent
// path moves only new client connections, never the bound one.
func TestServe_BoundClientKeepsItsAgent(t *testing.T) {
	agent1 := newFakeAgent(t, replyWith([]byte{12, 1}))
	agent2 := newFakeAgent(t, replyWith([]byte{12, 2}))
	var mu sync.Mutex
	current := agent1.path
	dial := func() (net.Conn, error) {
		mu.Lock()
		defer mu.Unlock()
		return net.Dial("unix", current)
	}
	path := filepath.Join(shortTempDir(t), "relay.sock")
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = Serve(ctx, ln, dial) }()

	c, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if got := request(t, c, extensionBody(testBindName, nil)); !equalFrame(got, []byte{12, 1}) {
		t.Fatalf("bind reply = %v, want agent 1's reply", got)
	}
	mu.Lock()
	current = agent2.path
	mu.Unlock()
	if got := request(t, c, []byte{requestIdentities}); !equalFrame(got, []byte{12, 1}) {
		t.Errorf("bound client reply = %v, want agent 1's reply", got)
	}
	c2, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	if got := request(t, c2, []byte{requestIdentities}); !equalFrame(got, []byte{12, 2}) {
		t.Errorf("new client reply = %v, want agent 2's reply", got)
	}
}

// A request the agent never answers (a confirmation prompt, a hardware-key
// touch) must not hold the relay's shutdown: ctx cancel closes the agent
// connection too, not just the container ones.
func TestServe_CtxCancelClosesPendingAgentRequest(t *testing.T) {
	hang := make(chan struct{})
	t.Cleanup(func() { close(hang) })
	agent := newFakeAgent(t, func(c net.Conn, req []byte) bool {
		<-hang
		return false
	})
	path := filepath.Join(shortTempDir(t), "relay.sock")
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- Serve(ctx, ln, func() (net.Conn, error) { return net.Dial("unix", agent.path) })
	}()
	c, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := writeFrame(c, []byte{signRequest}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond) // let the request reach the hanging agent
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Serve did not return after ctx cancel with a request pending on the agent")
	}
}

// A client that leaves while its request is still waiting on the agent must
// free its connection slot: after maxConns such clients, a new one is served,
// not closed. The clients leave only once the agent has their request, so a
// reader that failed to close the agent connection keeps all the slots.
func TestServe_ClientLeavesFreesSlot(t *testing.T) {
	hang := make(chan struct{})
	t.Cleanup(func() { close(hang) })
	var pending int32
	agent := newFakeAgent(t, func(c net.Conn, req []byte) bool {
		if req[0] == signRequest {
			atomic.AddInt32(&pending, 1)
			<-hang // the departed clients' requests never answer
			return false
		}
		return writeFrame(c, []byte{12, 1}) == nil
	})
	r := startRelay(t, agent.path, nil)
	conns := make([]net.Conn, 0, maxConns)
	defer func() {
		for _, c := range conns {
			_ = c.Close()
		}
	}()
	for i := 0; i < maxConns; i++ {
		c, err := net.Dial("unix", r.path)
		if err != nil {
			t.Fatalf("client %d: %v", i, err)
		}
		if err := writeFrame(c, []byte{signRequest}); err != nil {
			t.Fatalf("client %d send: %v", i, err)
		}
		conns = append(conns, c)
	}
	// Wait until every request sits on the agent before the clients leave:
	// leaving earlier would free the slot even if the reader never closed
	// the agent connection.
	pendingDeadline := time.Now().Add(2 * time.Second)
	for atomic.LoadInt32(&pending) < int32(maxConns) {
		if time.Now().After(pendingDeadline) {
			t.Fatalf("only %d of %d requests reached the agent", atomic.LoadInt32(&pending), maxConns)
		}
		time.Sleep(10 * time.Millisecond)
	}
	for _, c := range conns {
		_ = c.Close() // leaves with the request pending on the agent
	}
	conns = nil
	// Give the relay a moment to notice each departure.
	deadline := time.Now().Add(2 * time.Second)
	for {
		c, err := net.Dial("unix", r.path)
		if err != nil {
			t.Fatal(err)
		}
		if err := writeFrame(c, []byte{requestIdentities}); err != nil {
			c.Close()
			t.Fatal(err)
		}
		reply, err := readFrame(c)
		c.Close()
		if err == nil && len(reply) > 0 && reply[0] != agentFailure {
			return // served: slots were freed
		}
		if time.Now().After(deadline) {
			t.Fatalf("new client refused after %d departed clients (reply=%v)", maxConns, reply)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// settledGoroutines returns the goroutine count once it has held still for
// 200 ms: goroutines of earlier tests may still be ending, and a baseline that
// includes them would hide a leak of the same size.
func settledGoroutines(t *testing.T) int {
	t.Helper()
	n, since := runtime.NumGoroutine(), time.Now()
	deadline := since.Add(5 * time.Second)
	for time.Since(since) < 200*time.Millisecond {
		if time.Now().After(deadline) {
			t.Fatalf("goroutine count never settled (at %d)", n)
		}
		time.Sleep(10 * time.Millisecond)
		if now := runtime.NumGoroutine(); now != n {
			n, since = now, time.Now()
		}
	}
	return n
}

// A client that queues a second request and then leaves must not strand the
// reader goroutine on the send: the exchange loop returns when its write to
// the gone client fails, and the reader has to go with it, frame and all.
func TestServe_ReaderExitsWhenLoopReturns(t *testing.T) {
	agent := newFakeAgent(t, replyWith([]byte{12, 1}))
	r := startRelay(t, agent.path, nil)
	before := settledGoroutines(t)
	big := make([]byte, 200*1024)
	big[0] = requestIdentities
	for i := 0; i < 100; i++ {
		c, err := net.Dial("unix", r.path)
		if err != nil {
			t.Fatal(err)
		}
		if err := writeFrame(c, []byte{requestIdentities}); err != nil {
			t.Fatal(err)
		}
		if err := writeFrame(c, big); err != nil {
			t.Fatal(err)
		}
		_ = c.Close() // leaves with the big frame still queued
	}
	deadline := time.Now().Add(3 * time.Second)
	for runtime.NumGoroutine() > before+2 {
		if time.Now().After(deadline) {
			t.Fatalf("goroutines after departed clients: %d, was %d (a reader held its frame)", runtime.NumGoroutine(), before)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestServe_OversizedReplyFromAgent(t *testing.T) {
	agent := newFakeAgent(t, func(c net.Conn, _ []byte) bool {
		hdr := make([]byte, 4)
		binary.BigEndian.PutUint32(hdr, maxFrame+1)
		_, _ = c.Write(hdr)
		return false
	})
	r := startRelay(t, agent.path, nil)
	if got := request(t, r.dial(t), []byte{requestIdentities}); !isFailure(got) {
		t.Errorf("reply = %v, want failure for an oversized agent reply", got)
	}
}

func TestServe_CtxCancelReturns(t *testing.T) {
	agent := newFakeAgent(t, replyWith([]byte{12}))
	r := startRelay(t, agent.path, nil)
	c := r.dial(t)
	_ = request(t, c, []byte{requestIdentities})
	r.cancel()
	select {
	case err := <-r.done:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("Serve returned %v, want context.Canceled", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Serve did not return after cancel")
	}
}

// TestServe_RealSSHAgent drives a throwaway ssh-agent through the relay:
// listing and signing pass, a remove-all is refused and leaves the host agent
// unchanged. Skipped when the OpenSSH tools are not installed.
func TestServe_RealSSHAgent(t *testing.T) {
	agentBin, err := exec.LookPath("ssh-agent")
	if err != nil {
		t.Skip("ssh-agent not installed")
	}
	if _, err := exec.LookPath("ssh-add"); err != nil {
		t.Skip("ssh-add not installed")
	}
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("ssh-keygen not installed")
	}

	dir := shortTempDir(t)
	out, err := exec.Command(agentBin).Output()
	if err != nil {
		t.Skipf("ssh-agent failed to start: %v", err)
	}
	agentSock := parseEnv(string(out), "SSH_AUTH_SOCK")
	if agentSock == "" {
		t.Skip("could not parse SSH_AUTH_SOCK from ssh-agent output")
	}
	t.Cleanup(func() {
		if pid := parseEnv(string(out), "SSH_AGENT_PID"); pid != "" {
			_ = exec.Command("kill", pid).Run()
		}
	})

	key := filepath.Join(dir, "id")
	if err := exec.Command("ssh-keygen", "-t", "ed25519", "-N", "", "-f", key).Run(); err != nil {
		t.Fatalf("ssh-keygen: %v", err)
	}
	add := exec.Command("ssh-add", key)
	add.Env = append(os.Environ(), "SSH_AUTH_SOCK="+agentSock)
	if err := add.Run(); err != nil {
		t.Fatalf("ssh-add: %v", err)
	}

	r := startRelay(t, agentSock, nil)
	c := r.dial(t)

	listReply := request(t, c, []byte{requestIdentities})
	if len(listReply) < 5 || listReply[4] != 12 {
		t.Fatalf("list reply type = %v, want SSH2_AGENT_IDENTITIES_ANSWER (12)", replyType(listReply))
	}
	blob, ok := firstKeyBlob(listReply[4:])
	if !ok {
		t.Fatal("no key blob in the identities answer")
	}
	signReply := request(t, c, signRequestBody(blob, []byte("payload")))
	if replyType(signReply) != 14 {
		t.Errorf("sign reply type = %d, want SSH2_AGENT_SIGN_RESPONSE (14)", replyType(signReply))
	}
	if got := request(t, c, []byte{19}); !isFailure(got) {
		t.Errorf("remove-all reply = %v, want failure", got)
	}
	// The host agent still holds the key: the refused request never reached it.
	again := request(t, c, []byte{requestIdentities})
	if replyType(again) != 12 {
		t.Fatalf("list after refusal = %d, want the agent unchanged", replyType(again))
	}
	if _, ok := firstKeyBlob(again[4:]); !ok {
		t.Error("the host agent lost its key after a refused remove-all")
	}
}

// --- helpers ---

func frameBytes(body []byte) []byte {
	f := make([]byte, 4+len(body))
	binary.BigEndian.PutUint32(f, uint32(len(body)))
	copy(f[4:], body)
	return f
}

func equalFrame(frame, body []byte) bool {
	want := frameBytes(body)
	return string(frame) == string(want)
}

// isFailure reports whether frame is exactly the SSH_AGENT_FAILURE reply: the
// literal bytes, not the relay's own constant, so a wrong failure byte fails
// the test.
func isFailure(frame []byte) bool {
	return string(frame) == "\x00\x00\x00\x01\x05"
}

func readRaw(c net.Conn) ([]byte, error) {
	buf := make([]byte, 1)
	n, err := c.Read(buf)
	if n > 0 {
		return buf[:n], nil
	}
	return nil, err
}

func replyType(frame []byte) byte {
	if len(frame) < 5 {
		return 0
	}
	return frame[4]
}

func parseEnv(out, name string) string {
	for _, line := range strings.Split(out, ";") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, name+"=") {
			return strings.TrimPrefix(line, name+"=")
		}
	}
	return ""
}

func agentString(b []byte) []byte {
	out := make([]byte, 4+len(b))
	binary.BigEndian.PutUint32(out, uint32(len(b)))
	copy(out[4:], b)
	return out
}

func firstKeyBlob(body []byte) ([]byte, bool) {
	if len(body) < 9 || body[0] != 12 {
		return nil, false
	}
	if binary.BigEndian.Uint32(body[1:5]) == 0 {
		return nil, false
	}
	l := int(binary.BigEndian.Uint32(body[5:9]))
	if 9+l > len(body) {
		return nil, false
	}
	return body[9 : 9+l], true
}

func signRequestBody(blob, data []byte) []byte {
	b := []byte{signRequest}
	b = append(b, agentString(blob)...)
	b = append(b, agentString(data)...)
	return append(b, 0, 0, 0, 0)
}
