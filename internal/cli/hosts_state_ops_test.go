package cli

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/coipond/coi/internal/config"
	"github.com/spf13/cobra"
)

// `coi snapshot restore` replaces the container's filesystem with the
// snapshot's, which may carry a managed /etc/hosts block: the restore must
// put the block back to unknown state (both records gone) so the next setup
// reconciles it.
func TestSnapshotRestoreForgetsHostsState(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	cacheDir := filepath.Join(home, ".coi", "network-cache")
	if err := os.MkdirAll(cacheDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cacheDir, "c1.hosts-clean"), []byte("1\n"), 0o600); err != nil {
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
	if _, err := os.Stat(filepath.Join(cacheDir, "c1.hosts-clean")); !os.IsNotExist(err) {
		t.Errorf("restore must remove the clean record (the snapshot may carry a block), stat err = %v", err)
	}
}

// `coi image publish` bakes the container's managed /etc/hosts block into
// the image when it has one: the publish must record the alias so containers
// launched from that image are not recorded clean (their first setup clears
// the block once instead).
func TestImagePublishMarksImageWithHosts(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	cacheDir := filepath.Join(home, ".coi", "network-cache")
	if err := os.MkdirAll(cacheDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cacheDir, "c1.hosts-dirty"), []byte("1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	fakeIncusCases(t, "c1", "", "STOPPED",
		"  *\"publish c1 --alias my-img\"*) echo 'fingerprint: abc123def456' ;;\n")

	if err := imagePublishCmd.RunE(imagePublishCmd, []string{"c1", "my-img"}); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(cacheDir, "images-with-hosts"))
	if err != nil || string(data) != "my-img\n" {
		t.Errorf("publishing a container whose block may hold entries must record the alias, got %q err=%v", data, err)
	}
}

// A container recorded clean has no block: publishing it must not taint the
// image alias.
func TestImagePublishCleanContainerDoesNotMarkImage(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	cacheDir := filepath.Join(home, ".coi", "network-cache")
	if err := os.MkdirAll(cacheDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cacheDir, "c1.hosts-clean"), []byte("1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	fakeIncusCases(t, "c1", "", "STOPPED",
		"  *\"publish c1 --alias my-img\"*) echo 'fingerprint: abc123def456' ;;\n")

	if err := imagePublishCmd.RunE(imagePublishCmd, []string{"c1", "my-img"}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(cacheDir, "images-with-hosts")); !os.IsNotExist(err) {
		t.Errorf("publishing a clean container must not record the alias (stat err = %v)", err)
	}
}
