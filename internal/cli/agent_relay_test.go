package cli

import (
	"encoding/binary"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/container"
)

// restoreIncusConfig puts back the package-level Incus settings after a test
// that runs runAgentRelay, which overwrites them from its state file.
func restoreIncusConfig(t *testing.T) {
	t.Helper()
	project, user, uid := container.IncusProject, container.CodeUser, container.CodeUID
	t.Cleanup(func() { container.Configure(project, user, uid) })
}

func TestStartAgentRelay_PathTooLong(t *testing.T) {
	t.Setenv("HOME", filepath.Join(strings.Repeat("d", 120), "home"))
	a := &App{cfg: &config.Config{}}
	_, err := a.startAgentRelay("c", "/tmp/agent.sock")
	if err == nil || !strings.Contains(err.Error(), "too long") {
		t.Fatalf("err = %v, want the too-long-path error", err)
	}
}

func TestStartAgentRelay_SpawnError(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	prev := startAgentRelayProcess
	t.Cleanup(func() { startAgentRelayProcess = prev })
	startAgentRelayProcess = func(string, string, string) error { return os.ErrPermission }
	a := &App{cfg: &config.Config{}}
	_, err := a.startAgentRelay("c", "/tmp/agent.sock")
	if err == nil || !strings.Contains(err.Error(), "start agent relay") {
		t.Fatalf("err = %v, want the spawn error", err)
	}
}

// A relay process that never listens (it crashed at startup) makes the start
// time out and name the log, so the caller forwards no agent rather than the
// unfiltered socket.
func TestStartAgentRelay_ChildNeverListens(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	prevTimeout := agentRelayDialTimeout
	t.Cleanup(func() { agentRelayDialTimeout = prevTimeout })
	agentRelayDialTimeout = 100 * time.Millisecond
	prev := startAgentRelayProcess
	t.Cleanup(func() { startAgentRelayProcess = prev })
	startAgentRelayProcess = func(string, string, string) error { return nil } // starts nothing
	a := &App{cfg: &config.Config{}}
	_, err := a.startAgentRelay("c", "/tmp/agent.sock")
	if err == nil || !strings.Contains(err.Error(), "did not start") {
		t.Fatalf("err = %v, want the timeout error naming the log", err)
	}
}

// A relay already listening is reused: no second process, and the state is
// rewritten so the running relay forwards the new agent socket.
func TestStartAgentRelay_ReusesRunningRelay(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	statePath, sockPath, _, _, err := agentRelayPaths("c", "proj")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(sockPath), 0o700); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	var started int
	prev := startAgentRelayProcess
	t.Cleanup(func() { startAgentRelayProcess = prev })
	startAgentRelayProcess = func(string, string, string) error { started++; return nil }

	a := &App{cfg: &config.Config{Incus: config.IncusConfig{Project: "proj"}}}
	got, err := a.startAgentRelay("c", "/tmp/new-agent.sock")
	if err != nil {
		t.Fatal(err)
	}
	if got != sockPath {
		t.Errorf("got %q, want the relay socket %q", got, sockPath)
	}
	if started != 0 {
		t.Errorf("started %d processes, want 0 (a relay already runs)", started)
	}
	state, err := readAgentRelayState(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if state.AgentSocket != "/tmp/new-agent.sock" || state.Incus.Project != "proj" {
		t.Errorf("state = %+v, want the new agent socket and the incus config", state)
	}
}

// The relay removes its socket, state and log when its container is gone.
func TestRunAgentRelay_RemovesFilesWhenContainerGone(t *testing.T) {
	restoreIncusConfig(t)
	t.Setenv("HOME", t.TempDir())
	prevPoll := agentRelayPollInterval
	t.Cleanup(func() { agentRelayPollInterval = prevPoll })
	agentRelayPollInterval = 20 * time.Millisecond
	fakeIncusCases(t, "c", "", "Stopped", "")

	statePath, sockPath, _, logPath, err := agentRelayPaths("c", "default")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(statePath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := writeAgentRelayState(statePath, agentRelayState{ContainerName: "c", AgentSocket: "/tmp/a.sock"}); err != nil {
		t.Fatal(err)
	}
	if err := runAgentRelay(statePath); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{sockPath, statePath, logPath} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Errorf("%s still exists after the relay stopped", p)
		}
	}
}

// A second relay for the same container finds the lock held and exits without
// listening, so two starts never race two relays on one socket.
func TestRunAgentRelay_SecondExitsWhenLockHeld(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	statePath, sockPath, lockPath, _, err := agentRelayPaths("c", "default")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(statePath), 0o700); err != nil {
		t.Fatal(err)
	}
	held, err := lockSupervisor(lockPath)
	if err != nil || held == nil {
		t.Fatalf("holding the lock: (%v, %v)", held, err)
	}
	defer held.Close()
	if err := writeAgentRelayState(statePath, agentRelayState{ContainerName: "c"}); err != nil {
		t.Fatal(err)
	}
	if err := runAgentRelay(statePath); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(sockPath); !os.IsNotExist(err) {
		t.Error("the second relay created a socket, want it to exit at once")
	}
}

// The relay re-reads its state per connection, so a start that rewrites the
// state (a new SSH_AUTH_SOCK) is picked up by the next connection without a
// relay restart.
func TestDialAgentSocketPicksUpStateChanges(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	dir := t.TempDir()
	a := filepath.Join(dir, "a.sock")
	b := filepath.Join(dir, "b.sock")
	for _, p := range []string{a, b} {
		ln, err := net.Listen("unix", p)
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
	}
	statePath := filepath.Join(t.TempDir(), "c.default.agent.json")
	for _, want := range []string{a, b} {
		if err := writeAgentRelayState(statePath, agentRelayState{AgentSocket: want}); err != nil {
			t.Fatal(err)
		}
		c, err := dialAgentSocket(statePath)
		if err != nil {
			t.Fatal(err)
		}
		_ = c.Close()
		// The dial reached a live listener; which one is proven by the next
		// iteration changing the state and dialing again without error.
	}
	if err := writeAgentRelayState(statePath, agentRelayState{AgentSocket: filepath.Join(dir, "gone.sock")}); err != nil {
		t.Fatal(err)
	}
	if c, err := dialAgentSocket(statePath); err == nil {
		_ = c.Close()
		t.Error("dial must fail once the state names a dead socket")
	}
}

// A stale socket file left by a killed relay is removed before the bind, and
// the new socket is owner-only.
func TestListenAgentSocketStaleAndMode(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	sock := filepath.Join(t.TempDir(), "r.sock")
	if err := os.WriteFile(sock, []byte("stale"), 0o600); err != nil {
		t.Fatal(err)
	}
	ln, err := listenAgentSocket(sock)
	if err != nil {
		t.Fatalf("bind over a stale socket: %v", err)
	}
	defer ln.Close()
	fi, err := os.Stat(sock)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("socket mode = %v, want 0600", fi.Mode().Perm())
	}
}

// Concurrent state writes must not collide on one temp name.
func TestWriteAgentRelayStateConcurrent(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	statePath := filepath.Join(t.TempDir(), "c.default.agent.json")
	var wg sync.WaitGroup
	errs := make(chan error, 50)
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- writeAgentRelayState(statePath, agentRelayState{AgentSocket: "/tmp/x.sock"})
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent state write: %v", err)
		}
	}
}

// taggedAgent is a one-request-one-reply stand-in for an ssh agent: every
// request is answered with a body naming the agent, so a test can tell which
// agent a relay connection reached.
func taggedAgent(t *testing.T, tag byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "agent.sock")
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				for {
					var hdr [4]byte
					if _, err := io.ReadFull(c, hdr[:]); err != nil {
						return
					}
					body := make([]byte, binary.BigEndian.Uint32(hdr[:]))
					if _, err := io.ReadFull(c, body); err != nil {
						return
					}
					reply := []byte{12, tag}
					framed := append([]byte{0, 0, 0, 2}, reply...)
					if _, err := c.Write(framed); err != nil {
						return
					}
				}
			}(c)
		}
	}()
	return path
}

// relayProbe dials the relay socket and returns the tag of the agent that
// answered, or 0 when nothing served within the deadline.
func relayProbe(t *testing.T, relaySock string, deadline time.Duration) byte {
	t.Helper()
	end := time.Now().Add(deadline)
	for {
		c, err := net.Dial("unix", relaySock)
		if err == nil {
			if _, err := c.Write([]byte{0, 0, 0, 1, 11}); err == nil {
				var hdr [4]byte
				if _, err := io.ReadFull(c, hdr[:]); err == nil {
					body := make([]byte, binary.BigEndian.Uint32(hdr[:]))
					if _, err := io.ReadFull(c, body); err == nil && len(body) == 2 {
						_ = c.Close()
						return body[1]
					}
				}
				_ = c.Close()
			} else {
				_ = c.Close()
			}
		}
		if time.Now().After(end) {
			return 0
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// The relay re-reads its state per connection and confirms the container is
// gone after it stopped accepting: here the container stops (the relay closes
// its listener), comes back while the verdict is in (the relay must re-listen
// and keep serving, now through the rewritten state), and stops again (the
// relay cleans up and exits).
func TestRunAgentRelay_ConfirmsGoneAndRereadsState(t *testing.T) {
	restoreIncusConfig(t)
	t.Setenv("HOME", t.TempDir())
	prevPoll := agentRelayPollInterval
	t.Cleanup(func() { agentRelayPollInterval = prevPoll })
	agentRelayPollInterval = 20 * time.Millisecond

	agentA := taggedAgent(t, 'A')
	agentB := taggedAgent(t, 'B')

	// Scripted incus: poll 1 Running, poll 2 Stopped (supervisor returns),
	// poll 3 Stopped again is the confirm — but the container is back, so it
	// answers Running; the relay re-listens. Poll 4 stalls a moment (the
	// serving window the test probes) and answers Stopped; the confirm after
	// it agrees and the relay exits.
	cnt := filepath.Join(t.TempDir(), "n")
	if err := os.WriteFile(cnt, []byte("0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cases := "  *\"list \"*\"--columns=ns\"*) n=$(cat " + cnt + "); n=$((n+1)); echo $n > " + cnt +
		"; if [ $n -eq 1 ] || [ $n -eq 3 ]; then echo \"c,Running\"; elif [ $n -eq 4 ]; then sleep 2; echo \"c,Stopped\"; else echo \"c,Stopped\"; fi ;;\n"
	fakeIncusCases(t, "c", "", "", cases)

	statePath, sockPath, _, _, err := agentRelayPaths("c", "default")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(statePath), 0o700); err != nil {
		t.Fatal(err)
	}
	st := agentRelayState{ContainerName: "c", AgentSocket: agentA}
	if err := writeAgentRelayState(statePath, st); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- runAgentRelay(statePath) }()

	if tag := relayProbe(t, sockPath, 2*time.Second); tag != 'A' {
		t.Fatalf("first serve: agent %q, want A", tag)
	}
	// Wait until the confirm query (poll 3) has happened: only after it can
	// a relay that failed to re-listen be told from one that is still on its
	// first serve.
	deadline := time.Now().Add(3 * time.Second)
	for {
		n := 0
		if b, err := os.ReadFile(cnt); err == nil {
			n, _ = strconv.Atoi(strings.TrimSpace(string(b)))
		}
		if n >= 3 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the relay never reached the confirm query (counter at %d)", n)
		}
		time.Sleep(10 * time.Millisecond)
	}
	st.AgentSocket = agentB
	if err := writeAgentRelayState(statePath, st); err != nil {
		t.Fatal(err)
	}
	// The confirm (poll 3) found the container back and the relay re-listened;
	// the connection after it must reach the agent the state names now, not
	// the one from start-up.
	if tag := relayProbe(t, sockPath, 1500*time.Millisecond); tag != 'B' {
		t.Fatalf("serve after the container came back: agent %q, want B", tag)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("runAgentRelay: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("relay did not exit after the container stayed gone")
	}
	if _, err := os.Stat(sockPath); !os.IsNotExist(err) {
		t.Error("the relay socket survived")
	}
}

// The same container name in two Incus projects gets two relays: the paths
// must not collide, or one relay supervises the wrong container.
func TestAgentRelayPaths_ProjectInKey(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	s1, k1, l1, g1, err := agentRelayPaths("c", "p1")
	if err != nil {
		t.Fatal(err)
	}
	s2, k2, l2, g2, err := agentRelayPaths("c", "p2")
	if err != nil {
		t.Fatal(err)
	}
	if s1 == s2 || k1 == k2 || l1 == l2 || g1 == g2 {
		t.Errorf("paths for the same name in two projects collide: %q vs %q", s1, s2)
	}
}
