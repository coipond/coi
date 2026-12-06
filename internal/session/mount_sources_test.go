package session

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/coipond/coi/internal/container"
)

// mountSourcesFixture builds ws/data -> a with a and b as real dirs, fakes
// incus for name with ws/data attached as device mount-0, and records the
// mount sources the way a fresh launch does. It returns the link, b and the
// fake's call log.
func mountSourcesFixture(t *testing.T, name string) (link, other, logPath string) {
	t.Helper()
	base := t.TempDir()
	for _, d := range []string{"a", "b", "ws"} {
		if err := os.Mkdir(filepath.Join(base, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	link = filepath.Join(base, "ws", "data")
	if err := os.Symlink(filepath.Join(base, "a"), link); err != nil {
		t.Fatal(err)
	}
	logPath = fakeLimitsIncusCases(t, name, "", "",
		`  *"config device show "*`+name+`) cat "$d/devices.yaml" ;;
`)
	dir := filepath.Dir(logPath)
	devices := "mount-0:\n  type: disk\n  source: " + link + "\n  path: /data\nworkspace:\n  type: disk\n  source: " + filepath.Join(base, "ws") + "\n  path: /workspace\n"
	if err := os.WriteFile(filepath.Join(dir, "devices.yaml"), []byte(devices), 0o644); err != nil {
		t.Fatal(err)
	}

	if err := RecordMountSources(name, []MountEntry{{DeviceName: "mount-0", HostPath: link, ContainerPath: "/data"}}); err != nil {
		t.Fatal(err)
	}
	prefix := "config set " + name + " " + container.MountSourcesConfigKey + "="
	var value string
	for _, w := range limitWrites(t, logPath) {
		if v, ok := strings.CutPrefix(w, prefix); ok {
			value = v
		}
	}
	if !strings.Contains(value, filepath.Join(base, "a")) {
		t.Fatalf("recorded %q, want the resolved source %s", value, filepath.Join(base, "a"))
	}
	if err := os.MkdirAll(filepath.Join(dir, "keys"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "keys", container.MountSourcesConfigKey), []byte(value), 0o644); err != nil {
		t.Fatal(err)
	}
	return link, filepath.Join(base, "b"), logPath
}

func TestRefuseMovedMountSources_SymlinkRetargetRefused(t *testing.T) {
	link, other, _ := mountSourcesFixture(t, "ms-retarget")
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(other, link); err != nil {
		t.Fatal(err)
	}

	err := RefuseMovedMountSources("ms-retarget", MountSourcesRemedy("ms-retarget", false))
	if err == nil {
		t.Fatal("want a refusal for a mount source that now resolves elsewhere")
	}
	for _, want := range []string{"device mount-0", "resolves to " + other, "coi kill ms-retarget"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not contain %q", err, want)
		}
	}
	if strings.Contains(err.Error(), "device workspace") {
		t.Errorf("error %q names an unrecorded device", err)
	}
}

func TestRefuseMovedMountSources_UnchangedStarts(t *testing.T) {
	mountSourcesFixture(t, "ms-unchanged")

	if err := RefuseMovedMountSources("ms-unchanged", MountSourcesRemedy("ms-unchanged", false)); err != nil {
		t.Fatalf("unchanged mount source refused: %v", err)
	}
}

func TestRefuseMovedMountSources_NoRecordNotChecked(t *testing.T) {
	logPath := fakeLimitsIncus(t, "ms-legacy", "")

	if err := RefuseMovedMountSources("ms-legacy", MountSourcesRemedy("ms-legacy", false)); err != nil {
		t.Fatalf("container without a record refused: %v", err)
	}
	if b, _ := os.ReadFile(logPath); strings.Contains(string(b), "device show") {
		t.Errorf("devices read without a record:\n%s", b)
	}
}

func TestRecordMountSources_NoMountsNoWrite(t *testing.T) {
	logPath := fakeLimitsIncus(t, "ms-none", "")

	if err := RecordMountSources("ms-none", nil); err != nil {
		t.Fatal(err)
	}
	if got := limitWrites(t, logPath); len(got) != 0 {
		t.Errorf("writes without mounts: %v", got)
	}
}

func TestMountSourcesRemedy_Explicit(t *testing.T) {
	if got := MountSourcesRemedy("c1", true); !strings.Contains(got, "incus config device remove c1 <device>") {
		t.Errorf("explicit remedy = %q", got)
	}
}

// The shell reuse path refuses a moved mount source before it touches the
// container.
func TestRestartStoppedContainer_MovedMountSourceRefused(t *testing.T) {
	name := "ms-restart"
	link, other, logPath := mountSourcesFixture(t, name)
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(other, link); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(logPath)

	result := &SetupResult{ContainerName: name, Manager: container.NewManager(name)}
	err := restartStoppedContainer(result, &SetupOptions{Logger: func(string) {}}, name)
	if err == nil || !strings.Contains(err.Error(), "device mount-0") {
		t.Fatalf("want a moved mount source refusal, got %v", err)
	}
	after, _ := os.ReadFile(logPath)
	for _, call := range strings.Split(strings.TrimSpace(string(after[len(before):])), "\n") {
		if !strings.Contains(call, "config get ") && !strings.Contains(call, "config show ") && !strings.Contains(call, "config device show ") {
			t.Errorf("want only reads before the refusal, got %q", call)
		}
	}
}
