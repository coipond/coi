//go:build integration

// Package testutil holds helpers shared by the integration-tagged tests of
// several packages. Every file is integration-tagged, so the package is empty
// (and skipped by ./... patterns) in unit builds.
package testutil

import (
	"os"
	"os/exec"
	"syscall"
	"testing"
)

// WithIncusAdminGroup creates the incus-admin group (absent at test start, so
// it cannot be active in this process), runs fn, and removes the group again.
// A flock on a fixed path serializes it across packages: `go test -tags
// integration ./...` runs packages in parallel and groupadd is system-wide.
// The groupdel defer runs before the flock unlock defer (LIFO), so the group
// never changes while another test holds the lock.
func WithIncusAdminGroup(t *testing.T, fn func()) {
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
