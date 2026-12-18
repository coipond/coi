package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/coipond/coi/internal/container"
)

// coi container start retries a start that fails with the address error and
// boots the container on the retry. The wait between attempts is the real
// one (10 s) — the retry seam is package-private to the session package.
func TestContainerStart_AddressRetry(t *testing.T) {
	setupProfilesHome(t, nil, "[network]\nmode = \"open\"\nuse_sudo = false\nblock_metadata_endpoint = false\n")
	marker := filepath.Join(t.TempDir(), "started")
	cases := `  *" start coi-abc12345-9"*) [ -f ` + marker + ` ] || { touch ` + marker + `; echo 'Error: Failed to start device "eth0": No available IP could not be found' >&2; exit 1; } ;;
`
	logPath := fakeIncusCases(t, "coi-abc12345-9", "config: {}\ndevices: {}\n", "STOPPED", cases)
	_ = captureOutput(t, &os.Stderr, func() {
		if err := executeArgs(t, "container", "start", "coi-abc12345-9"); err != nil {
			t.Errorf("the retried start must succeed: %v", err)
		}
	})
	b, _ := os.ReadFile(logPath)
	if n := strings.Count(string(b), "start coi-abc12345-9"); n != 2 {
		t.Errorf("start calls = %d, want 2 (failed start + retry)", n)
	}
}

// A start that never gets an address exits 6: the command's wrap must keep the
// exhausted sentinel for the exit-code mapping. The seam stands in for the
// real attempts — their waits are real seconds and the wait seam is
// package-private to the session package.
func TestContainerStart_AddressPoolExhausted(t *testing.T) {
	setupProfilesHome(t, nil, "[network]\nmode = \"open\"\nuse_sudo = false\nblock_metadata_endpoint = false\n")
	fakeIncusCases(t, "coi-abc12345-9", "config: {}\ndevices: {}\n", "STOPPED", "")
	orig := startWithAddressRetry
	startWithAddressRetry = func(context.Context, string, func(string) error, func(string)) error {
		return fmt.Errorf("%w after 5 start attempts: %w", container.ErrAddressPoolExhausted,
			errors.New(`Error: Failed to start device "eth0": No available IP could not be found`))
	}
	t.Cleanup(func() { startWithAddressRetry = orig })
	var err error
	captureOutput(t, &os.Stderr, func() { err = executeArgs(t, "container", "start", "coi-abc12345-9") })
	if err == nil || ExitCodeFor(err) != 6 {
		t.Fatalf("coi container start with an exhausted pool = %v, want exit code 6", err)
	}
}

// coi container launch retries a start that fails with the address error and
// boots the container on the retry. The wait between attempts is the real
// one (10 s) — the retry seam is package-private to the session package.
func TestContainerLaunch_AddressRetry(t *testing.T) {
	setupProfilesHome(t, nil, "[network]\nmode = \"open\"\nuse_sudo = false\nblock_metadata_endpoint = false\n")
	marker := filepath.Join(t.TempDir(), "started")
	cases := `  *" start coi-abc12345-9"*) [ -f ` + marker + ` ] || { touch ` + marker + `; echo 'Error: Failed to start device "eth0": No available IP could not be found' >&2; exit 1; } ;;
`
	logPath := fakeIncusCases(t, "coi-abc12345-9", "config: {}\ndevices: {}\n", "RUNNING", cases)
	_ = captureOutput(t, &os.Stderr, func() {
		if err := executeArgs(t, "container", "launch", "coi-default", "coi-abc12345-9"); err != nil {
			t.Errorf("the retried launch must start the container: %v", err)
		}
	})
	b, _ := os.ReadFile(logPath)
	if n := strings.Count(string(b), "start coi-abc12345-9"); n != 2 {
		t.Errorf("start calls = %d, want 2 (failed start + retry)", n)
	}
}

// A launch that never gets an address exits 6: the command's wrap must keep
// the exhausted sentinel for the exit-code mapping. The seam stands in for
// the real attempts — their waits are real seconds and the wait seam is
// package-private to the session package.
func TestContainerLaunch_AddressPoolExhausted(t *testing.T) {
	setupProfilesHome(t, nil, "[network]\nmode = \"open\"\nuse_sudo = false\nblock_metadata_endpoint = false\n")
	fakeIncusCases(t, "coi-abc12345-9", "config: {}\ndevices: {}\n", "RUNNING", "")
	orig := startWithAddressRetry
	startWithAddressRetry = func(context.Context, string, func(string) error, func(string)) error {
		return fmt.Errorf("%w after 5 start attempts: %w", container.ErrAddressPoolExhausted,
			errors.New(`Error: Failed to start device "eth0": No available IP could not be found`))
	}
	t.Cleanup(func() { startWithAddressRetry = orig })
	var err error
	captureOutput(t, &os.Stderr, func() { err = executeArgs(t, "container", "launch", "coi-default", "coi-abc12345-9") })
	if err == nil || ExitCodeFor(err) != 6 {
		t.Fatalf("coi container launch with an exhausted pool = %v, want exit code 6", err)
	}
}

// A launch whose start fails with "Instance not found" exits 4, like the other
// container commands: the command's wrap keeps the sentinel for the mapping.
func TestContainerLaunch_StartNotFoundExits4(t *testing.T) {
	setupProfilesHome(t, nil, "[network]\nmode = \"open\"\nuse_sudo = false\nblock_metadata_endpoint = false\n")
	cases := `  *" start coi-abc12345-9"*) echo 'Error: Instance not found' >&2; exit 1 ;;
`
	fakeIncusCases(t, "coi-abc12345-9", "config: {}\ndevices: {}\n", "STOPPED", cases)
	var err error
	captureOutput(t, &os.Stderr, func() { err = executeArgs(t, "container", "launch", "coi-default", "coi-abc12345-9") })
	if err == nil || ExitCodeFor(err) != 4 {
		t.Fatalf("coi container launch with a not-found start = %v, want exit code 4", err)
	}
}

// An ephemeral launch whose first start fails with a non-network error runs
// its own fallback (isolation unset + retry) inside the first attempt: the
// address retry sees success, so no retry wait runs.
func TestContainerLaunch_EphemeralNonNetworkStartErrorRunsFallback(t *testing.T) {
	setupProfilesHome(t, nil, "[network]\nmode = \"open\"\nuse_sudo = false\nblock_metadata_endpoint = false\n")
	marker := filepath.Join(t.TempDir(), "started")
	cases := `  *" start coi-abc12345-9"*) [ -f ` + marker + ` ] || { touch ` + marker + `; echo 'Error: Failed to run: newuidmap: write to uid_map failed: Operation not permitted' >&2; exit 1; } ;;
`
	logPath := fakeIncusCases(t, "coi-abc12345-9", "config: {}\ndevices: {}\n", "STOPPED", cases)
	_ = captureOutput(t, &os.Stderr, func() {
		if err := executeArgs(t, "container", "launch", "--ephemeral", "coi-default", "coi-abc12345-9"); err != nil {
			t.Errorf("the fallback start must succeed: %v", err)
		}
	})
	b, _ := os.ReadFile(logPath)
	if n := strings.Count(string(b), "start coi-abc12345-9"); n != 2 {
		t.Errorf("start calls = %d, want 2 (failed start + fallback retry)", n)
	}
	if n := strings.Count(string(b), "config unset coi-abc12345-9 security.idmap.isolated"); n != 1 {
		t.Errorf("isolation unset = %d, want 1 (the fallback ran inside the first attempt)", n)
	}
}
