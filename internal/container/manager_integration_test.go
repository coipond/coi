//go:build integration

package container

import (
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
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

// The daemon hint must be the error the daemon-issue branch actually returns:
// the group is active in the process but the incus call failed. The running
// test process cannot have the group usermod just added, so the test re-runs
// this binary as the same user (sudo re-reads the group database, making the
// group active) with an incus stub on PATH; the child asserts through the
// COI_TEST_DAEMON_HINT branch below.
func TestIncusNotAvailableError_DaemonHintBranch(t *testing.T) {
	if os.Getenv("COI_TEST_DAEMON_HINT") == "1" {
		if err := IncusNotAvailableError(); err == nil || err.Error() != incusDaemonNotRunningMsg {
			t.Errorf("daemon branch: err = %v, want incusDaemonNotRunningMsg", err)
		}
		return
	}
	dir := t.TempDir()
	stub := filepath.Join(dir, "incus")
	if err := os.WriteFile(stub, []byte("#!/bin/bash\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	u, err := user.Current()
	if err != nil {
		t.Skipf("current user: %v", err)
	}
	testutil.WithIncusAdminGroup(t, func() {
		if out, err := exec.Command("sudo", "-n", "usermod", "-aG", "incus-admin", u.Username).CombinedOutput(); err != nil {
			t.Skipf("usermod failed: %s", out)
		}
		child := exec.Command("sudo", "-n", "-u", u.Username, "env",
			"PATH="+dir+":"+os.Getenv("PATH"), "COI_TEST_DAEMON_HINT=1",
			os.Args[0], "-test.run", "^TestIncusNotAvailableError_DaemonHintBranch$")
		out, err := child.CombinedOutput()
		if err != nil && strings.Contains(string(out), "sudo:") {
			t.Skipf("sudo -u failed: %s", out)
		}
		if err != nil {
			t.Errorf("daemon-hint child run failed: %v\n%s", err, out)
		}
	})
}
