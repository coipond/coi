package cleanup

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/coipond/coi/internal/container"
)

// The firewall rules of a container that is frozen only for a moment are not
// orphaned.
func TestGetRunningContainerIPs_ShortFreeze(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	container.LockFreeze(t.Context(), "c1")() // leaves the lock file
	dir := t.TempDir()
	script := `#!/bin/sh
case "$*" in
  *--format=json) echo '[{"name":"c1","state":{"status":"Frozen","network":{"eth0":{"addresses":[{"family":"inet","address":"10.0.0.5"}]}}}}]' ;;
  *) [ -f ` + dir + `/fail ] && exit 1; echo c1,RUNNING ;;
esac
`
	if err := os.WriteFile(filepath.Join(dir, "incus"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	if ips, err := getRunningContainerIPs(); err != nil || len(ips) != 1 || ips[0] != "10.0.0.5" {
		t.Errorf("ips = %v, %v, want 10.0.0.5", ips, err)
	}
	if err := os.WriteFile(filepath.Join(dir, "fail"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if ips, err := getRunningContainerIPs(); err == nil {
		t.Errorf("ips = %v without an error, although the status is unknown", ips)
	}
}
