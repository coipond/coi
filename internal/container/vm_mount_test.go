package container

import (
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/coipond/coi/internal/instance"
)

// uid and gid are mapped on separate lines: the host gid need not equal the
// host uid.
func TestVMRawIdmap_MapsUIDAndGIDSeparately(t *testing.T) {
	want := fmt.Sprintf("uid 1234 %d\ngid 5678 %d", CodeUID, CodeGID())
	if got := vmRawIdmap(1234, 5678); got != want {
		t.Errorf("vmRawIdmap(1234, 5678) = %q, want %q", got, want)
	}
	if got, want := VMRawIdmap(), vmRawIdmap(os.Getuid(), os.Getgid()); got != want {
		t.Errorf("VMRawIdmap = %q, want %q", got, want)
	}
}

// An exec as the code user always names the code group: gid 0 is unmapped in a
// VM's virtiofs share.
func TestAppendExecOpts_CodeUserGetsCodeGroup(t *testing.T) {
	uid := CodeUID
	got := strings.Join(appendExecOpts(nil, ExecCommandOptions{User: &uid}), " ")
	if want := fmt.Sprintf("--user %d --group %d", CodeUID, CodeGID()); got != want {
		t.Errorf("argv = %q, want %q", got, want)
	}
	other, grp := 4242, 77
	got = strings.Join(appendExecOpts(nil, ExecCommandOptions{User: &other, Group: &grp}), " ")
	if got != "--user 4242 --group 77" {
		t.Errorf("argv = %q", got)
	}
}

// A VM's directory disk device is a virtiofs share: it never carries shift,
// even when the caller asks for it; a container's still does.
func TestManagerMountDisk_ShiftNeverOnVM(t *testing.T) {
	for _, tc := range []struct {
		name      string
		inst      instance.Type
		wantShift bool
	}{{"vm", instance.VM(), false}, {"container", instance.Container(), true}} {
		t.Run(tc.name, func(t *testing.T) {
			logPath := fakeIncusScript(t, "exit 0")
			m := NewManager("md-" + tc.name)
			m.Instance = tc.inst
			if err := m.MountDisk("workspace", "/src", "/workspace", true, false); err != nil {
				t.Fatal(err)
			}
			b, _ := os.ReadFile(logPath)
			if got := strings.Contains(string(b), "shift=true"); got != tc.wantShift {
				t.Errorf("shift=true present = %v, want %v:\n%s", got, tc.wantShift, b)
			}
		})
	}
}

func TestManagerMountDisks_ShiftNeverOnVM(t *testing.T) {
	for _, tc := range []struct {
		name      string
		inst      instance.Type
		wantShift bool
	}{{"vm", instance.VM(), false}, {"container", instance.Container(), true}} {
		t.Run(tc.name, func(t *testing.T) {
			logPath := fakeIncusScript(t, `case "$*" in *"-X GET"*) echo '{"description":""}' ;; esac`)
			m := NewManager("mds-" + tc.name)
			m.Instance = tc.inst
			if err := m.MountDisks([]DiskMount{{Name: "workspace", Source: "/src", Path: "/workspace", Shift: true}}); err != nil {
				t.Fatal(err)
			}
			b, _ := os.ReadFile(logPath)
			if got := strings.Contains(string(b), `"shift":"true"`); got != tc.wantShift {
				t.Errorf("shift present = %v, want %v:\n%s", got, tc.wantShift, b)
			}
		})
	}
}

// Every directory share of a VM is pinned to virtiofs (no 9p fallback); a
// container's devices carry no io.bus.
func TestManagerMountDisk_VMSharesPinnedToVirtiofs(t *testing.T) {
	for _, tc := range []struct {
		name string
		inst instance.Type
		want bool
	}{{"vm", instance.VM(), true}, {"container", instance.Container(), false}} {
		t.Run(tc.name, func(t *testing.T) {
			logPath := fakeIncusScript(t, `case "$*" in *"-X GET"*) echo '{"description":""}' ;; esac`)
			m := NewManager("bus-" + tc.name)
			m.Instance = tc.inst
			if err := m.MountDisk("workspace", "/src", "/workspace", false, false); err != nil {
				t.Fatal(err)
			}
			if err := m.MountDisks([]DiskMount{{Name: "extra", Source: "/x", Path: "/extra"}}); err != nil {
				t.Fatal(err)
			}
			b, _ := os.ReadFile(logPath)
			log := string(b)
			single := strings.Contains(log, "path=/workspace io.bus=virtiofs")
			batch := strings.Contains(log, `"io.bus":"virtiofs"`)
			if single != tc.want || batch != tc.want {
				t.Errorf("io.bus=virtiofs on MountDisk=%v, on MountDisks=%v, want both %v:\n%s", single, batch, tc.want, log)
			}
			if !tc.want && strings.Contains(log, "io.bus") {
				t.Errorf("a container device carries io.bus:\n%s", log)
			}
		})
	}
}
