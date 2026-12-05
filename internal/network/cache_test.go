package network

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/logger"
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

// With $HOME set the cache stays under ~/.coi.
func TestDefaultCacheManager_Home(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	c := defaultCacheManager()
	if c.dirErr != nil {
		t.Fatal(c.dirErr)
	}
	if want := filepath.Join(home, ".coi", "network-cache"); c.cacheDir != want {
		t.Errorf("cache dir %q, want %q", c.cacheDir, want)
	}
}

// Without $HOME the cache lives under $XDG_RUNTIME_DIR/coi.
func TestDefaultCacheManager_XDGRuntimeDir(t *testing.T) {
	xdg := t.TempDir()
	t.Setenv("HOME", "")
	t.Setenv("XDG_RUNTIME_DIR", xdg)
	tmp := setTmpBaseDir(t)

	c := defaultCacheManager()
	if c.dirErr != nil {
		t.Fatal(c.dirErr)
	}
	if want := filepath.Join(xdg, "coi", "network-cache"); c.cacheDir != want {
		t.Errorf("cache dir %q, want %q", c.cacheDir, want)
	}
	assertPrivateDir(t, filepath.Join(xdg, "coi"))
	if entries, _ := os.ReadDir(tmp); len(entries) != 0 {
		t.Errorf("%s has %d entries, want none", tmp, len(entries))
	}
}

// Without $HOME and $XDG_RUNTIME_DIR the cache lives under /tmp/coi-<uid>.
func TestDefaultCacheManager_TmpFallback(t *testing.T) {
	for _, xdg := range []string{"", "relative/dir"} {
		t.Run("XDG_RUNTIME_DIR="+xdg, func(t *testing.T) {
			t.Setenv("HOME", "")
			t.Setenv("XDG_RUNTIME_DIR", xdg)
			tmp := setTmpBaseDir(t)

			c := defaultCacheManager()
			if c.dirErr != nil {
				t.Fatal(c.dirErr)
			}
			base := filepath.Join(tmp, "coi-"+strconv.Itoa(os.Getuid()))
			if want := filepath.Join(base, "network-cache"); c.cacheDir != want {
				t.Errorf("cache dir %q, want %q", c.cacheDir, want)
			}
			assertPrivateDir(t, base)

			// An existing private directory is reused.
			if c := defaultCacheManager(); c.dirErr != nil {
				t.Errorf("reuse: %v", c.dirErr)
			}
		})
	}
}

// An existing runtime directory that is not private to the user is refused:
// every cache operation and the network setup fail with the reason.
func TestDefaultCacheManager_RefusesUnsafeDir(t *testing.T) {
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
	for _, tt := range tests {
		t.Run(tt.name+" under /tmp", func(t *testing.T) {
			t.Setenv("HOME", "")
			t.Setenv("XDG_RUNTIME_DIR", "")
			tmp := setTmpBaseDir(t)
			tt.setup(t, filepath.Join(tmp, "coi-"+strconv.Itoa(os.Getuid())))
			assertCacheRefused(t, tt.want)
		})
		t.Run(tt.name+" under $XDG_RUNTIME_DIR", func(t *testing.T) {
			xdg := t.TempDir()
			t.Setenv("HOME", "")
			t.Setenv("XDG_RUNTIME_DIR", xdg)
			setTmpBaseDir(t)
			tt.setup(t, filepath.Join(xdg, "coi"))
			assertCacheRefused(t, tt.want)
		})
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

// assertCacheRefused checks that the default cache manager, its callers and the
// network setup all fail with an error containing want.
func assertCacheRefused(t *testing.T, want string) {
	t.Helper()
	fakeIncus(t)
	c := "coi-cache-refused"
	check := func(what string, err error) {
		t.Helper()
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: error %v, want one containing %q", what, err, want)
		}
	}
	cache := defaultCacheManager()
	check("dirErr", cache.dirErr)
	_, err := cache.Load(c)
	check("Load", err)
	check("Save", cache.Save(c, &IPCache{}))
	check("Delete", cache.Delete(c))
	_, err = cache.LoadHostPorts(c)
	check("LoadHostPorts", err)
	check("SaveHostPorts", cache.SaveHostPorts(c, nil))
	check("DeleteHostPorts", cache.DeleteHostPorts(c))
	_, err = loadNameAddresses(c)
	check("loadNameAddresses", err)
	_, err = readRuntimeHostPorts(c)
	check("readRuntimeHostPorts", err)
	check("recordRuntimeHostPorts", recordRuntimeHostPorts(c, config.HostEntry{IP: "192.168.1.50", Ports: []int{8080}}))

	useSudo := false
	m := NewManager(&config.NetworkConfig{Mode: config.NetworkModeOpen, UseSudo: &useSudo}, logger.NewDiscard())
	check("SetupForContainer", m.SetupForContainer(context.Background(), c))
}
