//go:build integration

package container

import (
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"syscall"
	"testing"
)

// withIncusAdminGroup creates the incus-admin group (absent at test start, so
// it cannot be active in this process), runs fn, and removes the group again.
// A flock on a fixed path serializes it with the health package's test of the
// same wording: `go test -tags integration ./...` runs packages in parallel
// and groupadd is system-wide. The groupdel defer runs before the flock
// unlock defer (LIFO), so the group never changes while another test holds it.
func withIncusAdminGroup(t *testing.T, fn func()) {
	t.Helper()
	if _, err := exec.LookPath("sudo"); err != nil {
		t.Skip("sudo not available")
	}
	lock, err := os.OpenFile("/tmp/coi-incus-admin-group.lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		t.Skipf("cannot open the group lock: %v", err)
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		t.Skipf("cannot lock the group lock: %v", err)
	}
	defer syscall.Flock(int(lock.Fd()), syscall.LOCK_UN)
	if err := exec.Command("getent", "group", "incus-admin").Run(); err == nil {
		t.Skip("the incus-admin group already exists")
	}
	if out, err := exec.Command("sudo", "-n", "groupadd", "incus-admin").CombinedOutput(); err != nil {
		t.Skipf("groupadd failed: %s", out)
	}
	defer exec.Command("sudo", "-n", "groupdel", "incus-admin").Run()
	fn()
}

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
	withIncusAdminGroup(t, func() {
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
