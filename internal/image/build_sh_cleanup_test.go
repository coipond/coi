package image

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// runBuildCleanup sources the REAL cleanup from build.sh and runs it in bash
// with log, su, rm, apt-get and unset_build_apt_mirror stubbed to append their
// arguments to $CALLS, so nothing touches the host.
func runBuildCleanup(t *testing.T) (calls, out string, err error) {
	t.Helper()
	if _, lookErr := exec.LookPath("bash"); lookErr != nil {
		t.Skip("bash not available")
	}
	callsFile := filepath.Join(t.TempDir(), "calls.log")
	driver := `set -euo pipefail
CODE_USER=code
log() { echo "LOG: $*"; }
su() { echo "su $*" >> "$CALLS"; }
rm() { echo "rm $*" >> "$CALLS"; }
apt-get() { echo "apt-get $*" >> "$CALLS"; }
unset_build_apt_mirror() { echo "unset_build_apt_mirror" >> "$CALLS"; }
source <(sed -n "/^cleanup()/,/^}/p" "$1")
cleanup
`
	cmd := exec.Command("bash", "-c", driver, "bash", writeBuildScript(t))
	cmd.Env = append(os.Environ(), "CALLS="+callsFile)
	b, err := cmd.CombinedOutput()
	c, _ := os.ReadFile(callsFile)
	return string(c), string(b), err
}

// cleanup clears the mise download cache as the code user: every mise install
// of the build (mise tools, agents, opencode2) leaves its downloads in
// ~/.cache/mise, and the image must not keep them.
func TestCleanup_ClearsMiseDownloadCache(t *testing.T) {
	calls, out, err := runBuildCleanup(t)
	if err != nil {
		t.Fatalf("cleanup failed: %v\n%s", err, out)
	}
	if !strings.Contains(calls, "su - code -c mise cache clear") {
		t.Errorf("cleanup should clear the mise download cache as the code user, calls:\n%s", calls)
	}
}
