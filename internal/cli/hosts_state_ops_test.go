package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/network"
	"github.com/spf13/cobra"
)

// `coi snapshot restore` replaces the container's filesystem with the
// snapshot's, which may carry a managed /etc/hosts block: the restore must
// put the block back to unknown state (both records gone) so the next setup
// reconciles it.
func TestSnapshotRestoreDeletesHostsState(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	cache := network.NewCacheManager(home)
	if err := cache.MarkHostsClean("c1"); err != nil {
		t.Fatal(err)
	}
	fakeIncusCases(t, "c1", "", "STOPPED",
		"  *\"snapshot list c1 --format=json\"*) echo '[{\"name\":\"snap1\"}]' ;;\n")
	t.Setenv("COI_CONTAINER", "c1")

	prevApp, prevForce, prevContainer := app, snapshotForce, snapshotContainer
	app, snapshotForce, snapshotContainer = &App{cfg: &config.Config{}}, true, ""
	t.Cleanup(func() { app, snapshotForce, snapshotContainer = prevApp, prevForce, prevContainer })

	if err := snapshotRestoreCommand(&cobra.Command{}, []string{"snap1"}); err != nil {
		t.Fatal(err)
	}
	if clean, err := cache.HasHostsClean("c1"); err != nil || clean {
		t.Errorf("restore must remove the clean record (the snapshot may carry a block), clean=%v err=%v", clean, err)
	}
}

// `coi image publish` bakes the container's managed /etc/hosts block into
// the image when it has one: the publish must record the alias so containers
// launched from that image are not recorded clean (their first setup clears
// the block once instead).
func TestImagePublishMarksImageWithHosts(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	if err := network.NewCacheManager(home).MarkHostsDirty("c1"); err != nil {
		t.Fatal(err)
	}
	fakeIncusCases(t, "c1", "", "STOPPED",
		"  *\"publish c1 --alias my-img\"*) echo 'fingerprint: abc123def456' ;;\n")

	if err := imagePublishCmd.RunE(imagePublishCmd, []string{"c1", "my-img"}); err != nil {
		t.Fatal(err)
	}
	has, err := network.NewCacheManager(home).HasImageWithHosts("my-img")
	if err != nil || !has {
		t.Errorf("publishing a container whose block may hold entries must record the alias, has=%v err=%v", has, err)
	}
}

// A container recorded clean has no block: publishing it must not taint the
// image alias.
func TestImagePublishCleanContainerDoesNotMarkImage(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	if err := network.NewCacheManager(home).MarkHostsClean("c1"); err != nil {
		t.Fatal(err)
	}
	fakeIncusCases(t, "c1", "", "STOPPED",
		"  *\"publish c1 --alias my-img\"*) echo 'fingerprint: abc123def456' ;;\n")

	if err := imagePublishCmd.RunE(imagePublishCmd, []string{"c1", "my-img"}); err != nil {
		t.Fatal(err)
	}
	if has, err := network.NewCacheManager(home).HasImageWithHosts("my-img"); err != nil || has {
		t.Errorf("publishing a clean container must not record the alias (has=%v err=%v)", has, err)
	}
}

// Republishing the same alias from a container recorded clean proves the new
// image carries no block: the publish must remove an earlier mark on the
// alias, or every container launched from it pays the clear exec forever.
func TestImagePublishCleanContainerDeletesAliasMark(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	if err := network.NewCacheManager(home).MarkHostsClean("c1"); err != nil {
		t.Fatal(err)
	}
	if err := network.MarkImageWithHosts("my-img"); err != nil {
		t.Fatal(err)
	}
	if err := network.MarkImageWithHosts("other-img"); err != nil {
		t.Fatal(err)
	}
	fakeIncusCases(t, "c1", "", "STOPPED",
		"  *\"publish c1 --alias my-img\"*) echo 'fingerprint: abc123def456' ;;\n")

	if err := imagePublishCmd.RunE(imagePublishCmd, []string{"c1", "my-img"}); err != nil {
		t.Fatal(err)
	}
	cache := network.NewCacheManager(home)
	if has, err := cache.HasImageWithHosts("my-img"); err != nil || has {
		t.Errorf("publishing a clean container must remove the alias mark (has=%v err=%v)", has, err)
	}
	if has, err := cache.HasImageWithHosts("other-img"); err != nil || !has {
		t.Errorf("removing one alias mark must not drop the others (has=%v err=%v)", has, err)
	}
}

// A failed publish leaves the alias pointing at the previous image: the
// records must stay as they were, marked or not.
func TestImagePublishFailureKeepsImageMark(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	if err := network.NewCacheManager(home).MarkHostsClean("c1"); err != nil {
		t.Fatal(err)
	}
	if err := network.MarkImageWithHosts("my-img"); err != nil {
		t.Fatal(err)
	}
	fakeIncusCases(t, "c1", "", "STOPPED",
		"  *\"publish c1\"*) echo 'boom' >&2; exit 1 ;;\n")

	if err := imagePublishCmd.RunE(imagePublishCmd, []string{"c1", "my-img"}); err == nil {
		t.Fatal("a failing publish must report an error")
	}
	if has, err := network.NewCacheManager(home).HasImageWithHosts("my-img"); err != nil || !has {
		t.Errorf("a failed publish must leave the alias mark alone (has=%v err=%v)", has, err)
	}
}

// The record must exist before the image does: a failed mark write must stop
// the publish, never leave an image that exists but is unrecorded (a stale
// mark only costs one later clear).
func TestImagePublishMarkFailureStopsPublish(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	if err := network.NewCacheManager(home).MarkHostsDirty("c1"); err != nil {
		t.Fatal(err)
	}
	logPath := fakeIncusCases(t, "c1", "", "STOPPED",
		"  *\"publish c1 --alias my-img\"*) echo 'fingerprint: abc123def456' ;;\n")
	cacheDir := filepath.Join(home, ".coi", "network-cache")
	if err := os.Chmod(cacheDir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(cacheDir, 0o700) })

	if err := imagePublishCmd.RunE(imagePublishCmd, []string{"c1", "my-img"}); err == nil {
		t.Fatal("a failed mark write must report an error")
	}
	calls, _ := os.ReadFile(logPath)
	if strings.Contains(string(calls), "publish c1") {
		t.Errorf("a failed mark write must stop the publish, incus calls:\n%s", calls)
	}
}
