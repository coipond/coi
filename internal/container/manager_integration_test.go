//go:build integration

package container

import (
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"testing"

	"github.com/coipond/coi/internal/testutil"
)

// The two group hints must be the errors the branches actually return:
// not-a-member right after groupadd, and not-active after the user is added
// (the running process cannot have picked up the new group).
func TestIncusNotAvailableError_GroupHints(t *testing.T) {
	dir := t.TempDir()
	stub := filepath.Join(dir, "incus")
	if err := os.WriteFile(stub, []byte("#!/bin/bash\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))

	u, err := user.Current()
	if err != nil {
		t.Skipf("current user: %v", err)
	}
	testutil.WithIncusAdminGroup(t, func() {
		if err := IncusNotAvailableError(); err == nil || err.Error() != incusGroupNotMemberMsg {
			t.Errorf("not-a-member branch: err = %v, want incusGroupNotMemberMsg", err)
		}
		if out, err := exec.Command("sudo", "-n", "usermod", "-aG", "incus-admin", u.Username).CombinedOutput(); err != nil {
			t.Skipf("usermod failed: %s", out)
		}
		if err := IncusNotAvailableError(); err == nil || err.Error() != incusGroupNotActiveMsg {
			t.Errorf("not-active branch: err = %v, want incusGroupNotActiveMsg", err)
		}
	})
}
