//go:build integration

package callerenv

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

// An env file owned by another user is refused and left alone. Only a
// process that can open such a file reaches the check, so this binary runs as
// root on a file of the current user; its init does the restore.
func TestRestoreReexecEnv_RejectsForeignOwner(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("needs a non-root user to own the file")
	}
	if exec.Command("sudo", "-n", "env", "true").Run() != nil {
		t.Skip("passwordless sudo not available")
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	path := writeEnvFile(t, "COI_T_PLAIN=x")

	out, err := exec.Command("sudo", "-n", "env", ReexecGuard+"=1", ReexecEnvFile+"="+path,
		exe, "-test.run=^$").CombinedOutput()
	if err != nil {
		t.Fatalf("child failed: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "not owned by the current user") {
		t.Errorf("missing warning, got %q", out)
	}
	if _, err := os.Stat(path); err != nil {
		t.Errorf("the file must be left alone: %v", err)
	}
}
