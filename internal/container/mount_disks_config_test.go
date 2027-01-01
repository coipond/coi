package container

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakePatchIncus answers the instance GET with getJSON, saves each PATCH
// body, and logs every call: the fixture for MountDisksWithConfig.
func fakePatchIncus(t *testing.T, getJSON string) (logPath, bodyDir string) {
	t.Helper()
	dir := t.TempDir()
	logPath = filepath.Join(dir, "calls")
	bodyDir = t.TempDir()
	script := `#!/bin/sh
case "$3" in
  GET) echo "GET $4" >> ` + logPath + `; echo '` + getJSON + `' ;;
  PATCH) n=$(ls ` + bodyDir + ` | wc -l); printf '%s' "$5" > ` + bodyDir + `/$n.json; echo "PATCH" >> ` + logPath + ` ;;
  *) echo "$*" >> ` + logPath + ` ;;
esac
`
	if err := os.WriteFile(filepath.Join(dir, "incus"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return logPath, bodyDir
}

const foldGetJSON = `{"description":"d","config":{"user.coi.x":"1"},` +
	`"expanded_config":{"environment.FROM_PROFILE":"p"},` +
	`"devices":{"root":{"type":"disk","path":"/"}},` +
	`"expanded_devices":{"root":{"type":"disk","path":"/"},"eth0":{"type":"nic","network":"coi"}}}`

// The decide callback reads the GET's state, its config rides in the PATCH
// body next to the devices, and the read cache is seeded with the result:
// the reconciler's reads after the start cost no Incus call.
func TestMountDisksWithConfig_FoldsConfigAndSeedsCache(t *testing.T) {
	logPath, bodyDir := fakePatchIncus(t, foldGetJSON)
	m := &Manager{ContainerName: "fold"}

	var seen *PatchConfigInfo
	err := m.MountDisksWithConfig(diskMounts(2, ""), func(info *PatchConfigInfo) map[string]string {
		seen = info
		return map[string]string{"environment.GIT_CONFIG_COUNT": "2"}
	})
	if err != nil {
		t.Fatal(err)
	}
	if seen == nil || seen.Config["user.coi.x"] != "1" ||
		seen.ExpandedConfig["environment.FROM_PROFILE"] != "p" ||
		seen.Devices["root"]["path"] != "/" {
		t.Fatalf("decide did not see the GET's state: %+v", seen)
	}

	b, err := os.ReadFile(filepath.Join(bodyDir, "0.json"))
	if err != nil {
		t.Fatal(err)
	}
	var body struct {
		Config  map[string]string            `json:"config"`
		Devices map[string]map[string]string `json:"devices"`
	}
	if err := json.Unmarshal(b, &body); err != nil {
		t.Fatal(err)
	}
	if body.Config["environment.GIT_CONFIG_COUNT"] != "2" {
		t.Errorf("PATCH body carries no folded config: %s", b)
	}
	if len(body.Devices) != 2 || body.Devices["protect-0"]["path"] != "/workspace/0" {
		t.Errorf("devices missing from the same PATCH: %v", body.Devices)
	}
	if got := len(calls(t, logPath)); got != 2 {
		t.Fatalf("want one GET and one PATCH, got %d calls", got)
	}

	ctx := context.Background()
	if v, err := ConfigGet(ctx, "fold", "user.coi.x"); err != nil || v != "1" {
		t.Errorf("seeded config lost the old key: %q %v", v, err)
	}
	if v, err := ConfigGetExpanded(ctx, "fold", "environment.GIT_CONFIG_COUNT"); err != nil || v != "2" {
		t.Errorf("expanded config missing the folded key: %q %v", v, err)
	}
	disks, err := m.DiskDevices()
	if err != nil || len(disks) != 3 || disks["root"].Path != "/" || disks["protect-1"].Source != "/host/1" {
		t.Errorf("seeded devices wrong: %v %v", disks, err)
	}
	// The expanded entry must carry the profile's devices too: a seed of
	// the instance's own devices there answers NIC and root-pool reads
	// wrong (a profile eth0 would be "has no eth0 device").
	expCfg, expDevs, err := expandedConfigAndDevices("fold")
	if err != nil || expCfg["environment.FROM_PROFILE"] != "p" ||
		expDevs["eth0"]["type"] != "nic" || expDevs["root"]["path"] != "/" ||
		expDevs["protect-0"]["path"] != "/workspace/0" {
		t.Errorf("seeded expanded state wrong: %v %v %v", expCfg, expDevs, err)
	}
	if got := len(calls(t, logPath)); got != 2 {
		t.Errorf("seeded reads reached Incus (%d calls): %v", got, calls(t, logPath))
	}
}

// A GET that reports no expanded_devices seeds only the local entry: the
// expanded reads must go to Incus rather than answer from local devices.
func TestMountDisksWithConfig_NoExpandedDevicesNoExpandedSeed(t *testing.T) {
	logPath, _ := fakePatchIncus(t, `{"description":"d","config":{},"devices":{}}`)
	m := &Manager{ContainerName: "fold3"}
	if err := m.MountDisksWithConfig(diskMounts(1, ""), func(*PatchConfigInfo) map[string]string {
		return map[string]string{"user.coi.y": "2"}
	}); err != nil {
		t.Fatal(err)
	}
	if v, err := ConfigGet(context.Background(), "fold3", "user.coi.y"); err != nil || v != "2" {
		t.Errorf("local seed lost the folded key: %q %v", v, err)
	}
	before := len(calls(t, logPath))
	_, _, _ = expandedConfigAndDevices("fold3")
	if len(calls(t, logPath)) == before {
		t.Error("the expanded entry was seeded from a GET that reported no expanded_devices")
	}
}

// A decide that sends nothing keeps MountDisks's exact behavior: no config
// in the body, no cache seed.
func TestMountDisksWithConfig_EmptyDecideNoConfig(t *testing.T) {
	logPath, bodyDir := fakePatchIncus(t, foldGetJSON)
	m := &Manager{ContainerName: "fold2"}

	if err := m.MountDisksWithConfig(diskMounts(1, ""), func(*PatchConfigInfo) map[string]string { return nil }); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(bodyDir, "0.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), `"config"`) {
		t.Errorf("empty decide sent config: %s", b)
	}
	if _, err := ConfigGet(context.Background(), "fold2", "user.coi.x"); err != nil {
		t.Fatal(err)
	}
	if got := len(calls(t, logPath)); got <= 2 {
		t.Errorf("unseeded read did not reach Incus: %d calls", got)
	}
}
