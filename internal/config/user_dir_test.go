package config

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// setTmpBaseDir points the per-user runtime directory fallback at a temp dir
// for the test and returns it.
func setTmpBaseDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	old := tmpBaseDir
	tmpBaseDir = dir
	t.Cleanup(func() { tmpBaseDir = old })
	return dir
}

// assertPrivateDir fails unless dir is a directory with mode 0700.
func assertPrivateDir(t *testing.T, dir string) {
	t.Helper()
	info, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !info.IsDir() || info.Mode().Perm() != 0o700 {
		t.Errorf("%s: mode %v, want a directory with mode 0700", dir, info.Mode())
	}
}

// mkdirMode creates dir with exactly mode perm.
func mkdirMode(t *testing.T, dir string, perm os.FileMode) {
	t.Helper()
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, perm); err != nil {
		t.Fatal(err)
	}
}

// With $HOME set the user directory is ~/.coi.
func TestUserDir_Home(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	tmp := setTmpBaseDir(t)

	dir, err := UserDir()
	if err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join(home, ".coi"); dir != want {
		t.Errorf("UserDir() = %q, want %q", dir, want)
	}
	if entries, _ := os.ReadDir(tmp); len(entries) != 0 {
		t.Errorf("%s has %d entries, want none", tmp, len(entries))
	}
}

// Without $HOME the user directory is $XDG_RUNTIME_DIR/coi.
func TestUserDir_XDGRuntimeDir(t *testing.T) {
	xdg := t.TempDir()
	t.Setenv("HOME", "")
	t.Setenv("XDG_RUNTIME_DIR", xdg)
	tmp := setTmpBaseDir(t)

	dir, err := UserDir()
	if err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join(xdg, "coi"); dir != want {
		t.Errorf("UserDir() = %q, want %q", dir, want)
	}
	assertPrivateDir(t, dir)
	if entries, _ := os.ReadDir(tmp); len(entries) != 0 {
		t.Errorf("%s has %d entries, want none", tmp, len(entries))
	}
}

// Without $HOME and an absolute $XDG_RUNTIME_DIR the user directory is
// /tmp/coi-<uid>.
func TestUserDir_TmpFallback(t *testing.T) {
	for _, xdg := range []string{"", "relative/dir"} {
		t.Run("XDG_RUNTIME_DIR="+xdg, func(t *testing.T) {
			t.Setenv("HOME", "")
			t.Setenv("XDG_RUNTIME_DIR", xdg)
			tmp := setTmpBaseDir(t)

			dir, err := UserDir()
			if err != nil {
				t.Fatal(err)
			}
			if want := filepath.Join(tmp, "coi-"+strconv.Itoa(os.Getuid())); dir != want {
				t.Errorf("UserDir() = %q, want %q", dir, want)
			}
			assertPrivateDir(t, dir)

			// An existing private directory is reused.
			if _, err := UserDir(); err != nil {
				t.Errorf("reuse: %v", err)
			}
		})
	}
}

// An existing runtime directory that is not private to the user is refused.
func TestUserDir_RefusesUnsafeDir(t *testing.T) {
	tests := []struct {
		name  string
		setup func(t *testing.T, dir string)
		want  string
	}{
		{
			name: "other owner",
			setup: func(t *testing.T, dir string) {
				mkdirMode(t, dir, 0o700)
				uid := os.Getuid()
				old := currentUID
				currentUID = func() int { return uid + 1 }
				t.Cleanup(func() { currentUID = old })
			},
			want: "not to the current user",
		},
		{
			name:  "group writable",
			setup: func(t *testing.T, dir string) { mkdirMode(t, dir, 0o770) },
			want:  "group or world writable (mode 0770)",
		},
		{
			name:  "world writable",
			setup: func(t *testing.T, dir string) { mkdirMode(t, dir, 0o707) },
			want:  "group or world writable (mode 0707)",
		},
		{
			name: "symlink",
			setup: func(t *testing.T, dir string) {
				target := t.TempDir()
				if err := os.Chmod(target, 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(target, dir); err != nil {
					t.Fatal(err)
				}
			},
			want: "is not a directory",
		},
	}
	assertRefused := func(t *testing.T, want string) {
		t.Helper()
		if _, err := UserDir(); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("UserDir() error %v, want one containing %q", err, want)
		}
	}
	for _, tt := range tests {
		t.Run(tt.name+" under /tmp", func(t *testing.T) {
			t.Setenv("HOME", "")
			t.Setenv("XDG_RUNTIME_DIR", "")
			tmp := setTmpBaseDir(t)
			tt.setup(t, filepath.Join(tmp, "coi-"+strconv.Itoa(os.Getuid())))
			assertRefused(t, tt.want)
		})
		t.Run(tt.name+" under $XDG_RUNTIME_DIR", func(t *testing.T) {
			xdg := t.TempDir()
			t.Setenv("HOME", "")
			t.Setenv("XDG_RUNTIME_DIR", xdg)
			setTmpBaseDir(t)
			tt.setup(t, filepath.Join(xdg, "coi"))
			assertRefused(t, tt.want)
		})
	}
}
