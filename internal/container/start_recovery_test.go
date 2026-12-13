package container

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// fakeStartIncus puts an `incus` on PATH whose `start` always fails, whose
// `list` reports the container RUNNING, and whose `exec ... true` exits with
// execRC. It returns the file the calls are logged to.
func fakeStartIncus(t *testing.T, execRC string) (logPath string) {
	t.Helper()
	dir := t.TempDir()
	logPath = filepath.Join(dir, "calls")
	script := `#!/bin/sh
echo "$*" >> ` + logPath + `
case "$*" in
  *" start c1"*) echo "Error: Failed to run: forklxc: exit status 1" >&2; exit 1 ;;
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
	logPath := fakeStartIncus(t, "1")
	if err := startWithIdmapRecovery("c1"); err == nil {
		t.Fatal("an aborted start that only LOOKS running must return the start error")
	}
	if n := countCalls(t, logPath, " start c1"); n != 2 {
		t.Errorf("start attempts = %d, want 2 (first start + one unchanged retry)", n)
	}
}

func TestStartWithIsolationFallback_AbortedStartIsNotRunning(t *testing.T) {
	fakeStartIncus(t, "1")
	if err := StartWithIsolationFallback("c1"); err == nil {
		t.Fatal("an aborted start that only LOOKS running must return an error")
	}
}

// The soft forkstart error the poll exists for (start exits non-zero although
// the container is up) still counts as started, without a retry.
func TestStartWithIdmapRecovery_SoftForkstartErrorIsRunning(t *testing.T) {
	logPath := fakeStartIncus(t, "0")
	if err := startWithIdmapRecovery("c1"); err != nil {
		t.Fatalf("a container that is running and executes commands is up: %v", err)
	}
	if n := countCalls(t, logPath, " start c1"); n != 1 {
		t.Errorf("start attempts = %d, want 1", n)
	}
}

// fakeAddressIncus puts an `incus` on PATH whose `start` always fails with
// the "no free address" error and logs every call.
func fakeAddressIncus(t *testing.T) (logPath string) {
	t.Helper()
	dir := t.TempDir()
	logPath = filepath.Join(dir, "calls")
	script := `#!/bin/sh
echo "$*" >> ` + logPath + `
case "$*" in
  *" start c1"*) echo 'Error: Failed to start device "eth0": No available IP could not be found' >&2; exit 1 ;;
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

func TestIsAddressAllocationFailure(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want bool
	}{
		{"nil", nil, false},
		{"device wrapper", errors.New(`Failed to start device "eth0": whatever`), true},
		{"dhcpalloc text", errors.New("Error: No available IP could not be found"), true},
		{"idmap text", errors.New(`Failed to setup device mount "workspace": idmapping abilities are required but aren't supported on system`), false},
		{"unrelated", errors.New("Failed to run: forklxc: exit status 1"), false},
	}
	for _, tt := range tests {
		if got := IsAddressAllocationFailure(tt.err); got != tt.want {
			t.Errorf("%s: IsAddressAllocationFailure = %v, want %v", tt.name, got, tt.want)
		}
	}
}

// The address failure is not a soft forkstart error and no config change
// fixes it: startWithIdmapRecovery must return at once, without the settle
// poll or its own retry — the caller's address-retry loop owns the retries.
func TestStartWithIdmapRecovery_AddressFailureReturnsAtOnce(t *testing.T) {
	logPath := fakeAddressIncus(t)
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

// Unsetting isolation cannot free an address: the fallback must not print the
// misleading warning, must not touch security.idmap.isolated, and must hand
// the raw incus error to the address-retry caller.
func TestStartWithIsolationFallback_AddressFailureKeepsIsolation(t *testing.T) {
	logPath := fakeAddressIncus(t)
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
