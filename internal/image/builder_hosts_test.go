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
	if err := network.NewCacheManager(home).MarkHostsClean("coi-build"); err != nil {
		t.Fatal(err)
	}

	b := NewBuilder(BuildOptions{BaseImage: "myimg", AliasName: "custom", Logger: func(string) {}})
	if _, _, err := b.createImage("custom-20261211-150000"); err != nil {
		t.Fatal(err)
	}
	cache := network.NewCacheManager(home)
	for _, want := range []string{"custom-20261211-150000", "custom"} {
		if has, err := cache.HasImageWithHosts(want); err != nil || !has {
			t.Errorf("building from a marked base must record alias %q (has=%v err=%v)", want, has, err)
		}
	}
	// A container launched from the launch alias must not be recorded clean.
	container.OnContainerCreated("c3", "custom")
	if clean, err := cache.HasHostsClean("c3"); err != nil || clean {
		t.Errorf("a container from the launch alias must stay unknown, not recorded clean (clean=%v err=%v)", clean, err)
	}
}

// The build container's own state (unknown: a marked base left it so, or it
// never went through the creation hook) marks the output alias on its own.
func TestCreateImage_MarksAliasForUnknownBuildContainer(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	fakeIncus(t, "v1")

	b := NewBuilder(BuildOptions{BaseImage: "myimg", AliasName: "custom", Logger: func(string) {}})
	if _, _, err := b.createImage("v1"); err != nil {
		t.Fatal(err)
	}
	if has, err := network.NewCacheManager(home).HasImageWithHosts("custom"); err != nil || !has {
		t.Errorf("an unknown-state build container must mark the launch alias (has=%v err=%v)", has, err)
	}
}

// A build container recorded clean (the hook ran for an unmarked base) leaves
// the output alias unrecorded: its image cannot carry a block.
func TestCreateImage_CleanBuildContainerDoesNotMark(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	fakeIncus(t, "v1")
	if err := network.NewCacheManager(home).MarkHostsClean("coi-build"); err != nil {
		t.Fatal(err)
	}

	b := NewBuilder(BuildOptions{BaseImage: "myimg", Logger: func(string) {}})
	if _, _, err := b.createImage("v1"); err != nil {
		t.Fatal(err)
	}
	if has, err := network.NewCacheManager(home).HasImageWithHosts("v1"); err != nil || has {
		t.Errorf("a clean build container must not record the alias (has=%v err=%v)", has, err)
	}
}

// A clean rebuild of an alias that an earlier publish or build had marked:
// createImage removes the mark on the versioned alias it just created, but
// leaves the launch alias's mark in place until updateAlias has re-pointed
// it (until then the alias still names the previous, possibly tainted image).
func TestCreateImage_CleanBuildDeletesVersionedAliasMark(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	fakeIncus(t, "v1")
	if err := network.MarkImageWithHosts("v1"); err != nil {
		t.Fatal(err)
	}
	if err := network.MarkImageWithHosts("custom"); err != nil {
		t.Fatal(err)
	}
	if err := network.NewCacheManager(home).MarkHostsClean("coi-build"); err != nil {
		t.Fatal(err)
	}

	b := NewBuilder(BuildOptions{BaseImage: "myimg", AliasName: "custom", Logger: func(string) {}})
	if _, _, err := b.createImage("v1"); err != nil {
		t.Fatal(err)
	}
	cache := network.NewCacheManager(home)
	if has, err := cache.HasImageWithHosts("v1"); err != nil || has {
		t.Errorf("a clean build must remove the versioned alias's mark (has=%v err=%v)", has, err)
	}
	if has, err := cache.HasImageWithHosts("custom"); err != nil || !has {
		t.Errorf("the launch alias's mark must survive until updateAlias succeeds (has=%v err=%v)", has, err)
	}
}

// Once updateAlias has re-pointed the launch alias at the clean built image,
// its earlier mark is removed: containers launched from the reused alias are
// recorded clean again instead of paying the clear exec forever. A build
// whose image may carry a block keeps (and refreshes) the mark. Drives the
// createImage → deleteLaunchAliasMark sequence Build runs after updateAlias.
func TestDeleteLaunchAliasMark(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	fakeIncus(t, "v1")
	if err := network.NewCacheManager(home).MarkHostsClean("coi-build"); err != nil {
		t.Fatal(err)
	}
	if err := network.MarkImageWithHosts("custom"); err != nil {
		t.Fatal(err)
	}

	b := NewBuilder(BuildOptions{BaseImage: "myimg", AliasName: "custom", Logger: func(string) {}})
	_, marked, err := b.createImage("v1")
	if err != nil {
		t.Fatal(err)
	}
	if err := b.deleteLaunchAliasMark(marked); err != nil {
		t.Fatal(err)
	}
	if has, err := network.HasImageWithHosts("custom"); err != nil || has {
		t.Errorf("a clean build must remove the launch alias's mark (has=%v err=%v)", has, err)
	}

	// A build from a marked base may carry a block: the mark stays.
	if err := network.MarkImageWithHosts("myimg"); err != nil {
		t.Fatal(err)
	}
	_, marked, err = b.createImage("v1")
	if err != nil {
		t.Fatal(err)
	}
	if err := b.deleteLaunchAliasMark(marked); err != nil {
		t.Fatal(err)
	}
	if has, err := network.HasImageWithHosts("custom"); err != nil || !has {
		t.Errorf("a build whose image may carry a block must keep the mark (has=%v err=%v)", has, err)
	}
}

// Same invariant as the publish path: a failed mark write must fail
// createImage before `incus publish` runs, never leave an image that exists
// but is unrecorded.
func TestCreateImage_MarkFailureStopsPublish(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	logPath := fakeIncus(t, "v1")
	if err := network.MarkImageWithHosts("myimg"); err != nil {
		t.Fatal(err)
	}
	cacheDir := filepath.Join(home, ".coi", "network-cache")
	if err := os.Chmod(cacheDir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(cacheDir, 0o700) })

	b := NewBuilder(BuildOptions{BaseImage: "myimg", AliasName: "custom", Logger: func(string) {}})
	if _, _, err := b.createImage("v1"); err == nil {
		t.Fatal("a failed mark write must report an error")
	}
	calls, _ := os.ReadFile(logPath)
	if strings.Contains(string(calls), "publish "+BuildContainer) {
		t.Errorf("a failed mark write must stop the publish, incus calls:\n%s", calls)
	}
}
