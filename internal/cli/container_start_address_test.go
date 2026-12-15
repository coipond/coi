package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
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
