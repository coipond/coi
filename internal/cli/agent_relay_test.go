package cli

import (
	"net"
	"os"
	"path/filepath"
	"strings"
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
	statePath, sockPath, _, _, err := agentRelayPaths("c")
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

	statePath, sockPath, _, logPath, err := agentRelayPaths("c")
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
	statePath, sockPath, lockPath, _, err := agentRelayPaths("c")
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
