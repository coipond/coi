package sysbin

import (
	"os"
	"path/filepath"
	"testing"
)

func writeFile(t *testing.T, path string, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"), mode); err != nil {
		t.Fatal(err)
	}
}

func useSbinDirs(t *testing.T, dirs ...string) {
	t.Helper()
	old := sbinDirs
	sbinDirs = dirs
	t.Cleanup(func() { sbinDirs = old })
}

// #1370: on Debian a regular user's PATH has no sbin directory, yet nft is
// installed in /usr/sbin and `sudo nft` works.
func TestLookPath_FallsBackToSbinWhenPathLacksIt(t *testing.T) {
	sbin := t.TempDir()
	writeFile(t, filepath.Join(sbin, "nft"), 0o755)
	useSbinDirs(t, sbin)
	t.Setenv("PATH", t.TempDir())

	got, err := LookPath("nft")
	if err != nil {
		t.Fatalf("LookPath(nft) = error %v, want %s", err, filepath.Join(sbin, "nft"))
	}
	if want := filepath.Join(sbin, "nft"); got != want {
		t.Fatalf("LookPath(nft) = %q, want %q", got, want)
	}
	if !Installed("nft") {
		t.Fatal("Installed(nft) = false, want true")
	}
}

func TestLookPath_PrefersPath(t *testing.T) {
	sbin, bin := t.TempDir(), t.TempDir()
	writeFile(t, filepath.Join(sbin, "nft"), 0o755)
	writeFile(t, filepath.Join(bin, "nft"), 0o755)
	useSbinDirs(t, sbin)
	t.Setenv("PATH", bin)

	got, err := LookPath("nft")
	if err != nil || got != filepath.Join(bin, "nft") {
		t.Fatalf("LookPath(nft) = %q, %v; want %q", got, err, filepath.Join(bin, "nft"))
	}
}

func TestLookPath_Missing(t *testing.T) {
	sbin := t.TempDir()
	writeFile(t, filepath.Join(sbin, "notexec"), 0o644)
	if err := os.Mkdir(filepath.Join(sbin, "adir"), 0o755); err != nil {
		t.Fatal(err)
	}
	useSbinDirs(t, sbin)
	t.Setenv("PATH", t.TempDir())

	for _, name := range []string{"nft", "notexec", "adir", "../nft"} {
		if p, err := LookPath(name); err == nil {
			t.Errorf("LookPath(%q) = %q, want an error", name, p)
		}
		if Installed(name) {
			t.Errorf("Installed(%q) = true, want false", name)
		}
	}
}
