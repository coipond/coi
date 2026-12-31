package cli

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coipond/coi/internal/config"
)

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
