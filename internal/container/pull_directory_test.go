package container

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"
)

// A relative container path must address the named instance, as in PullFile:
// "c1" + "workspace/x" must not become instance "c1workspace".
func TestPullDirectory_RelativePathKeepsInstance(t *testing.T) {
	log := fakeIncusScript(t, `for a; do d=$a; done; mkdir -p "$d/x"`)
	dest := filepath.Join(t.TempDir(), "out")

	if err := NewManager("c1").PullDirectory("workspace/x", dest); err != nil {
		t.Fatalf("PullDirectory() error = %v", err)
	}
	got := strings.Join(calls(t, log), "\n")
	if !strings.Contains(got, " c1/workspace/x ") {
		t.Fatalf("incus calls = %q, want source c1/workspace/x", got)
	}
}

// A failed recursive pull classifies a recognized Incus failure with a
// sentinel while keeping the stderr-prefixed error text.
func TestPullDirectory_ClassifiesIncusFailure(t *testing.T) {
	fakeIncusScript(t, `echo "Error: The incus daemon doesn't appear to be started (socket path: /x)" >&2; exit 1`)
	err := NewManager("c1").PullDirectory("/d", filepath.Join(t.TempDir(), "out"))
	if !errors.Is(err, ErrIncusUnavailable) {
		t.Errorf("want ErrIncusUnavailable, got %v", err)
	}
	if !strings.Contains(err.Error(), "doesn't appear to be started") {
		t.Errorf("error text = %q, want the incus message kept", err)
	}
}
