package cleanup

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/coipond/coi/internal/container"
)

// fakeTapHost sets up a host whose recorded NICs are tap-orphan, tap-held (an
// instance's volatile host_name), tap-runs (in a running instance's state),
// veth-orphan and foreign0 (a recorded name Incus never gives a NIC). None has
// a master bridge.
func fakeTapHost(t *testing.T) {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	recordsDir := filepath.Join(home, ".coi", "veths")
	if err := os.MkdirAll(recordsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	netDir := t.TempDir()
	for _, name := range []string{"tap-orphan", "tap-held", "tap-runs", "veth-orphan", "foreign0"} {
		if err := os.WriteFile(filepath.Join(recordsDir, name), nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(filepath.Join(netDir, name), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	old := netClassDir
	netClassDir = netDir
	t.Cleanup(func() { netClassDir = old })

	binDir := t.TempDir()
	script := `#!/bin/sh
printf '%s\n' '[{"name":"vm-held","expanded_config":{"volatile.eth0.host_name":"tap-held"},"state":null},{"name":"vm-runs","expanded_config":{},"state":{"network":{"enp5s0":{"host_name":"tap-runs"},"lo":{"host_name":""}}}}]'
`
	if err := os.WriteFile(filepath.Join(binDir, "incus"), []byte(script), 0o755); err != nil { //nolint:gosec // test fake must be executable
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	oldProject := container.IncusProject
	container.IncusProject = "coi"
	t.Cleanup(func() { container.IncusProject = oldProject })
}

// A VM's recorded tap with no master bridge and no instance is an orphan, as a
// container's veth is; a recorded name Incus never gives a NIC, or a tap an
// instance still holds (running or stopped), is kept.
func TestDetectOrphanedVeths_TapPerKind(t *testing.T) {
	fakeTapHost(t)
	got, err := DetectOrphanedVeths()
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"tap-orphan", "veth-orphan"}; !reflect.DeepEqual(got, want) {
		t.Errorf("DetectOrphanedVeths() = %v, want %v", got, want)
	}
}

func TestInstanceHostVeths_VMConfigAndState(t *testing.T) {
	fakeTapHost(t)
	got, err := instanceHostVeths()
	if err != nil {
		t.Fatal(err)
	}
	if want := map[string]bool{"tap-held": true, "tap-runs": true}; !reflect.DeepEqual(got, want) {
		t.Errorf("instanceHostVeths() = %v, want %v", got, want)
	}
}
