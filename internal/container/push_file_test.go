package container

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Incus 7.5+ makes a pushed file root-owned unless the push names the owner,
// so PushFile passes the source's UID, GID and mode.
func TestPushFile_PassesSourceOwnerAndMode(t *testing.T) {
	log := fakeIncusScript(t, "exit 0")
	src := filepath.Join(t.TempDir(), "script.sh")
	if err := os.WriteFile(src, []byte("#!/bin/sh\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(src, 0o775); err != nil {
		t.Fatal(err)
	}

	if err := NewManager("c1").PushFile(src, "opt/script.sh"); err != nil {
		t.Fatalf("PushFile() error = %v", err)
	}
	logged := calls(t, log)
	want := fmt.Sprintf("--project %s file push --uid %d --gid %d --mode 0775 %s c1/opt/script.sh",
		IncusProject, os.Getuid(), os.Getgid(), src)
	if len(logged) != 1 || logged[0] != want {
		t.Errorf("incus calls = %q, want [%q]", logged, want)
	}
}

// A missing source is left to incus to report.
func TestPushFile_MissingSourcePushesPlain(t *testing.T) {
	log := fakeIncusScript(t, "exit 0")
	src := filepath.Join(t.TempDir(), "missing")

	if err := NewManager("c1").PushFile(src, "/opt/x"); err != nil {
		t.Fatalf("PushFile() error = %v", err)
	}
	logged := calls(t, log)
	want := "--project " + IncusProject + " file push " + src + " c1/opt/x"
	if len(logged) != 1 || logged[0] != want {
		t.Errorf("incus calls = %q, want [%q]", logged, want)
	}
}

// An empty destination is the container root.
func TestPushFile_EmptyDestination(t *testing.T) {
	log := fakeIncusScript(t, "exit 0")
	src := filepath.Join(t.TempDir(), "missing")

	if err := NewManager("c1").PushFile(src, ""); err != nil {
		t.Fatalf("PushFile() error = %v", err)
	}
	if err := NewManager("c1").PushFileWithOwner(src, "", 0, 0, "0644"); err != nil {
		t.Fatalf("PushFileWithOwner() error = %v", err)
	}
	logged := calls(t, log)
	if len(logged) != 2 || !strings.HasSuffix(logged[0], " c1/") || !strings.HasSuffix(logged[1], " c1/") {
		t.Errorf("incus calls = %q, want two pushes to c1/", logged)
	}
}

// CreateFile pushes as root, never as the host user running coi.
func TestCreateFile_RootOwned(t *testing.T) {
	log := fakeIncusScript(t, "exit 0")
	if err := NewManager("c1").CreateFile("/etc/x", "y"); err != nil {
		t.Fatalf("CreateFile() error = %v", err)
	}
	logged := calls(t, log)
	if len(logged) != 1 || !strings.HasPrefix(logged[0], "--project "+IncusProject+" file push --uid 0 --gid 0 --mode 0600 ") ||
		!strings.HasSuffix(logged[0], " c1/etc/x") {
		t.Errorf("incus calls = %q, want a root-owned 0600 push to c1/etc/x", logged)
	}
}

// A failed push classifies a recognized Incus failure with a sentinel while
// the error keeps its bare text, so `coi file push` exits 3 or 4 unchanged.
func TestPushFile_ClassifiesIncusFailure(t *testing.T) {
	fakeIncusScript(t, `echo "Error: Not found: Instance not found" >&2; exit 1`)
	src := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(src, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	err := NewManager("c1").PushFile(src, "/x")
	if !errors.Is(err, ErrContainerNotFound) {
		t.Errorf("want ErrContainerNotFound, got %v", err)
	}
	if err.Error() != "exit status 1" {
		t.Errorf("error text = %q, want the bare exit status", err)
	}
}
