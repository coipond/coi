package container

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	forklxcErr = "Error: Failed to run: forklxc: exit status 1"
	addressErr = `Error: Failed to start device "eth0": No available IP could not be found`
)

// fakeStartIncus puts an `incus` on PATH whose `start` always fails with
// startErr, whose `list` reports the container RUNNING, and whose
// `exec ... true` exits with execRC. It returns the file the calls are
// logged to.
func fakeStartIncus(t *testing.T, execRC, startErr string) (logPath string) {
	t.Helper()
	dir := t.TempDir()
	logPath = filepath.Join(dir, "calls")
	script := `#!/bin/sh
echo "$*" >> ` + logPath + `
case "$*" in
  *" start c1"*) echo '` + startErr + `' >&2; exit 1 ;;
  *" list ^c1"*) echo "c1,RUNNING" ;;
  *" exec c1 -- true"*) exit ` + execRC + ` ;;
esac
`
	if err := os.WriteFile(filepath.Join(dir, "incus"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))

	timeout, interval := startSettleTimeout, startSettleInterval
	startSettleTimeout, startSettleInterval = 60*time.Millisecond, 10*time.Millisecond
	t.Cleanup(func() { startSettleTimeout, startSettleInterval = timeout, interval })
	return logPath
}

func countCalls(t *testing.T, logPath, substr string) int {
	t.Helper()
	b, _ := os.ReadFile(logPath)
	n := 0
	for _, line := range strings.Split(string(b), "\n") {
		if strings.Contains(line, substr) {
			n++
		}
	}
	return n
}

// A start that aborts (here: every start fails) can still show RUNNING for a
// moment while the dying container's monitor answers state queries. That must
// not count as "came up anyway": the container can't run a command, so the
// start error is returned instead of a stopped container being handed on.
func TestStartWithIdmapRecovery_AbortedStartIsNotRunning(t *testing.T) {
	logPath := fakeStartIncus(t, "1", forklxcErr)
	if err := startWithIdmapRecovery("c1"); err == nil {
		t.Fatal("an aborted start that only LOOKS running must return the start error")
	}
	if n := countCalls(t, logPath, " start c1"); n != 2 {
		t.Errorf("start attempts = %d, want 2 (first start + one unchanged retry)", n)
	}
}

func TestStartWithIsolationFallback_AbortedStartIsNotRunning(t *testing.T) {
	fakeStartIncus(t, "1", forklxcErr)
	if err := StartWithIsolationFallback("c1"); err == nil {
		t.Fatal("an aborted start that only LOOKS running must return an error")
	}
}

// The soft forkstart error the poll exists for (start exits non-zero although
// the container is up) still counts as started, without a retry.
func TestStartWithIdmapRecovery_SoftForkstartErrorIsRunning(t *testing.T) {
	logPath := fakeStartIncus(t, "0", forklxcErr)
	if err := startWithIdmapRecovery("c1"); err != nil {
		t.Fatalf("a container that is running and executes commands is up: %v", err)
	}
	if n := countCalls(t, logPath, " start c1"); n != 1 {
		t.Errorf("start attempts = %d, want 1", n)
	}
}

func TestIsNetworkDeviceStartFailure(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want bool
	}{
		{"nil", nil, false},
		{"device wrapper", errors.New(`Failed to start device "eth0": whatever`), true},
		{"parent device missing", errors.New(`Failed to start device "eth0": Parent device "incusbr0" doesn't exist`), true},
		{"dhcpalloc text", errors.New("Error: No available IP could not be found"), true},
		{"idmap text", errors.New(`Failed to setup device mount "workspace": idmapping abilities are required but aren't supported on system`), false},
		{"unrelated", errors.New("Failed to run: forklxc: exit status 1"), false},
	}
	for _, tt := range tests {
		if got := IsNetworkDeviceStartFailure(tt.err); got != tt.want {
			t.Errorf("%s: IsNetworkDeviceStartFailure = %v, want %v", tt.name, got, tt.want)
		}
	}
}

func TestIsAddressPoolExhausted(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want bool
	}{
		{"nil", nil, false},
		{"dhcpalloc text", errors.New(`Failed to start device "eth0": No available IP could not be found`), true},
		{"parent device missing", errors.New(`Failed to start device "eth0": Parent device "incusbr0" doesn't exist`), false},
		{"device wrapper", errors.New(`Failed to start device "eth0": whatever`), false},
		{"unrelated", errors.New("Failed to run: forklxc: exit status 1"), false},
	}
	for _, tt := range tests {
		if got := IsAddressPoolExhausted(tt.err); got != tt.want {
			t.Errorf("%s: IsAddressPoolExhausted = %v, want %v", tt.name, got, tt.want)
		}
	}
}

// An address failure returns from startWithIdmapRecovery at once: one start
// call, no settle poll.
func TestStartWithIdmapRecovery_AddressFailureReturnsAtOnce(t *testing.T) {
	logPath := fakeStartIncus(t, "1", addressErr)
	err := startWithIdmapRecovery("c1")
	if err == nil || !strings.Contains(err.Error(), "No available IP") {
		t.Fatalf("want the incus address error, got %v", err)
	}
	if n := countCalls(t, logPath, " start c1"); n != 1 {
		t.Errorf("start attempts = %d, want 1", n)
	}
	if n := countCalls(t, logPath, " exec c1 -- true"); n != 0 {
		t.Errorf("settle poll ran %d times, want 0", n)
	}
}

// On an address failure the isolation fallback leaves
// security.idmap.isolated untouched and returns the raw incus error.
func TestStartWithIsolationFallback_AddressFailureKeepsIsolation(t *testing.T) {
	logPath := fakeStartIncus(t, "1", addressErr)
	err := StartWithIsolationFallback("c1")
	if err == nil || !strings.Contains(err.Error(), "No available IP") {
		t.Fatalf("want the incus address error, got %v", err)
	}
	if n := countCalls(t, logPath, " start c1"); n != 1 {
		t.Errorf("start attempts = %d, want 1", n)
	}
	if n := countCalls(t, logPath, "security.idmap.isolated"); n != 0 {
		t.Errorf("isolation config touched %d times, want 0", n)
	}
}

// fakeRestartIncus answers `restart c1 --force` with restartErr (empty:
// success), `list` with status, and the came-up probe exec with execRC.
func fakeRestartIncus(t *testing.T, restartErr, status, execRC string) (logPath string) {
	t.Helper()
	dir := t.TempDir()
	logPath = filepath.Join(dir, "calls")
	script := `#!/bin/sh
echo "$*" >> ` + logPath + `
case "$*" in
  *" restart c1 --force"*)`
	if restartErr != "" {
		script += ` echo '` + restartErr + `' >&2; exit 1 ;;`
	} else {
		script += ` exit 0 ;;`
	}
	script += `
  *" list ^c1"*) [ -n "` + status + `" ] && echo "c1,` + status + `" ;;
  *" exec c1 -- true"*) exit ` + execRC + ` ;;
esac
`
	if err := os.WriteFile(filepath.Join(dir, "incus"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	timeout, interval := startSettleTimeout, startSettleInterval
	startSettleTimeout, startSettleInterval = 60*time.Millisecond, 10*time.Millisecond
	t.Cleanup(func() { startSettleTimeout, startSettleInterval = timeout, interval })
	return logPath
}

// A restart that reports a soft error while the container came up anyway (the
// same quirk a failed start shows) succeeds after the poll, like a start.
func TestRestartContainer_SoftErrorCameUpAnyway(t *testing.T) {
	fakeRestartIncus(t, forklxcErr, "RUNNING", "0")
	if err := RestartContainer("c1"); err != nil {
		t.Fatalf("a restart whose container came up anyway must succeed: %v", err)
	}
}

// A restart that failed and left the container stopped returns the error
// after the poll, and a network-device failure returns at once.
func TestRestartContainer_FailedRestartReturnsError(t *testing.T) {
	logPath := fakeRestartIncus(t, "Error: Failed to run: forklxc: exit status 1", "STOPPED", "1")
	if err := RestartContainer("c1"); err == nil {
		t.Fatal("a restart that left the container stopped must return the error")
	}
	if n := countCalls(t, logPath, " restart c1 --force"); n != 1 {
		t.Errorf("restarts = %d, want 1", n)
	}
	fakeRestartIncus(t, addressErr, "STOPPED", "1")
	if err := RestartContainer("c1"); err == nil || !IsNetworkDeviceStartFailure(err) {
		t.Fatalf("the network-device error must come back unchanged: %v", err)
	}
}
