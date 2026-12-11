package image

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/coipond/coi/internal/container"
	"github.com/coipond/coi/internal/network"
)

// A build from a marked base image publishes a filesystem that may carry a
// managed /etc/hosts block: createImage must record the output alias AND the
// launch alias (updateAlias re-points AliasName at the versioned image, and
// containers launch from AliasName), or every container launched from the
// built image is recorded clean while it carries the block.
func TestCreateImage_MarksAliasForMarkedBase(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	fakeIncus(t, "custom-20261211-150000")
	if err := network.MarkImageWithHosts("myimg"); err != nil {
		t.Fatal(err)
	}
	// The build container itself recorded clean: only the base mark tells.
	if err := os.WriteFile(filepath.Join(home, ".coi", "network-cache", "coi-build.hosts-clean"), []byte("1\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	b := NewBuilder(BuildOptions{BaseImage: "myimg", AliasName: "custom", Logger: func(string) {}})
	if _, err := b.createImage("custom-20261211-150000"); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(home, ".coi", "network-cache", "images-with-hosts"))
	if err != nil {
		t.Fatalf("building from a marked base must record the aliases: %v", err)
	}
	for _, want := range []string{"custom-20261211-150000", "custom"} {
		if !strings.Contains(string(data)+"\n", want+"\n") {
			t.Errorf("alias %q not recorded, list:\n%s", want, data)
		}
	}
	// The reviewer's repro: a container launched from the launch alias must
	// not be recorded clean.
	container.OnContainerCreated("c3", "custom")
	if _, err := os.Stat(filepath.Join(home, ".coi", "network-cache", "c3.hosts-clean")); !os.IsNotExist(err) {
		t.Errorf("a container from the launch alias must stay unknown, not recorded clean (stat err = %v)", err)
	}
}

// The build container's own state (unknown: a marked base left it so, or it
// never went through the creation hook) marks the output alias on its own.
func TestCreateImage_MarksAliasForUnknownBuildContainer(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	fakeIncus(t, "v1")

	b := NewBuilder(BuildOptions{BaseImage: "myimg", AliasName: "custom", Logger: func(string) {}})
	if _, err := b.createImage("v1"); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(home, ".coi", "network-cache", "images-with-hosts"))
	if err != nil || !strings.Contains(string(data)+"\n", "custom\n") {
		t.Errorf("an unknown-state build container must mark the launch alias, got %q err=%v", data, err)
	}
}

// A build container recorded clean (the hook ran for an unmarked base) leaves
// the output alias unrecorded: its image cannot carry a block.
func TestCreateImage_CleanBuildContainerDoesNotMark(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	if err := os.MkdirAll(filepath.Join(home, ".coi", "network-cache"), 0o700); err != nil {
		t.Fatal(err)
	}
	fakeIncus(t, "v1")
	if err := os.WriteFile(filepath.Join(home, ".coi", "network-cache", "coi-build.hosts-clean"), []byte("1\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	b := NewBuilder(BuildOptions{BaseImage: "myimg", Logger: func(string) {}})
	if _, err := b.createImage("v1"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(home, ".coi", "network-cache", "images-with-hosts")); !os.IsNotExist(err) {
		t.Errorf("a clean build container must not record the alias (stat err = %v)", err)
	}
}
