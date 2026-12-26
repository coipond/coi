package container

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestPullFileRefusesDirectoryDestination verifies PullFile's fail-fast guard:
// an existing directory at the destination is refused before anything is
// transferred. The manager points at a container that does not exist, so a
// passing test also proves incus is never contacted.
func TestPullFileRefusesDirectoryDestination(t *testing.T) {
	mgr := NewManager("coi-test-no-such-container")
	dest := t.TempDir()

	err := mgr.PullFile("/tmp/anything.txt", dest)
	if err == nil {
		t.Fatal("expected error for existing directory destination, got nil")
	}
	if !strings.Contains(err.Error(), "existing directory") {
		t.Fatalf("expected 'existing directory' error, got: %v", err)
	}
}

// TestPullDirectoryRefusesExistingDestination verifies PullDirectory's
// fail-fast guard: any existing destination (directory or file) is refused
// before anything is transferred, and nothing is deleted. This is the
// regression guard for the data-wipe bug where an existing destination was
// recursively cleared with os.RemoveAll. The nonexistent container proves
// incus is never contacted.
func TestPullDirectoryRefusesExistingDestination(t *testing.T) {
	mgr := NewManager("coi-test-no-such-container")
	dest := t.TempDir()
	sentinel := filepath.Join(dest, "sentinel.txt")
	if err := os.WriteFile(sentinel, []byte("keep me"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Existing directory destination.
	err := mgr.PullDirectory("/root/.claude", dest)
	if err == nil {
		t.Fatal("expected error for existing directory destination, got nil")
	}
	if !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("expected 'already exists' error, got: %v", err)
	}
	if _, err := os.Stat(sentinel); err != nil {
		t.Fatalf("sentinel file was lost: %v", err)
	}

	// Existing file destination.
	err = mgr.PullDirectory("/root/.claude", sentinel)
	if err == nil {
		t.Fatal("expected error for existing file destination, got nil")
	}
	if !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("expected 'already exists' error, got: %v", err)
	}
}

// TestPullFileDirectoryGuardKeepsContents verifies the guard leaves the
// destination directory and its contents untouched.
func TestPullFileDirectoryGuardKeepsContents(t *testing.T) {
	mgr := NewManager("coi-test-no-such-container")
	dest := t.TempDir()
	sentinel := filepath.Join(dest, "sentinel.txt")
	if err := os.WriteFile(sentinel, []byte("keep me"), 0o644); err != nil {
		t.Fatal(err)
	}

	if err := mgr.PullFile("/tmp/anything.txt", dest); err == nil {
		t.Fatal("expected error for existing directory destination, got nil")
	}

	data, err := os.ReadFile(sentinel)
	if err != nil {
		t.Fatalf("sentinel file was lost: %v", err)
	}
	if string(data) != "keep me" {
		t.Fatalf("sentinel content changed: %q", data)
	}
}

// A daemon-down text that mentions a directory must classify as unavailable,
// not as "use -r": classification runs before the directory sniff.
func TestPullFile_ClassifiesDaemonDownBeforeDirectorySniff(t *testing.T) {
	fakeIncusScript(t, `echo "Error: The incus daemon doesn't appear to be started (socket path: /var/lib/incus/unix.socket): no such file or directory" >&2; exit 1`)
	err := NewManager("c1").PullFile("/x", filepath.Join(t.TempDir(), "x"))
	if !errors.Is(err, ErrIncusUnavailable) {
		t.Errorf("want ErrIncusUnavailable, got %v", err)
	}
	if errors.Is(err, ErrRemoteIsDirectory) {
		t.Errorf("must not suggest -r for a daemon failure: %v", err)
	}
	if !strings.Contains(err.Error(), "doesn't appear to be started") {
		t.Errorf("error text = %q, want the incus message kept", err)
	}
}

// A real directory still surfaces the typed -r hint.
func TestPullFile_RealDirectoryStillSuggestsRecursive(t *testing.T) {
	fakeIncusScript(t, `echo "Error: /x is a directory" >&2; exit 1`)
	err := NewManager("c1").PullFile("/x", filepath.Join(t.TempDir(), "x"))
	if !errors.Is(err, ErrRemoteIsDirectory) {
		t.Errorf("want ErrRemoteIsDirectory, got %v", err)
	}
	if errors.Is(err, ErrIncusUnavailable) {
		t.Errorf("a directory is not an unavailable daemon: %v", err)
	}
}
