package network

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/logger"
)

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

	c := defaultCacheManager()
	if c.dirErr != nil {
		t.Fatal(c.dirErr)
	}
	if want := filepath.Join(xdg, "coi", "network-cache"); c.cacheDir != want {
		t.Errorf("cache dir %q, want %q", c.cacheDir, want)
	}
}

// An unusable runtime directory fails every cache operation and the network
// setup with the reason.
func TestDefaultCacheManager_RefusesUnsafeDir(t *testing.T) {
	xdg := t.TempDir()
	t.Setenv("HOME", "")
	t.Setenv("XDG_RUNTIME_DIR", xdg)
	dir := filepath.Join(xdg, "coi")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o707); err != nil {
		t.Fatal(err)
	}
	assertCacheRefused(t, "group or world writable (mode 0707)")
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
