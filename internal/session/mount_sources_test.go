package session

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/coipond/coi/internal/container"
)

// mountSourcesFixture builds ws/data -> a with a and b as real dirs, fakes
// incus for name with ws/data attached as device mount-0 and the mount sources
// recorded the way a fresh launch does. It returns the link, b and the fake's
// call log.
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
	kv := MountSourcesInitConfig(&MountConfig{Mounts: []MountEntry{{DeviceName: "mount-0", HostPath: link, ContainerPath: "/data"}}})
	value, ok := strings.CutPrefix(kv, container.MountSourcesConfigKey+"=")
	if !ok || !strings.Contains(value, filepath.Join(base, "a")) {
		t.Fatalf("recorded %q, want the resolved source %s", kv, filepath.Join(base, "a"))
	}
	configYAML := "config:\n  " + container.MountSourcesConfigKey + ": '" + value + "'\n" +
		"devices:\n  mount-0:\n    type: disk\n    source: " + link + "\n    path: /data\n" +
		"  workspace:\n    type: disk\n    source: " + filepath.Join(base, "ws") + "\n    path: /workspace\n"
	logPath = fakeLimitsIncus(t, name, configYAML)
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
	ws := t.TempDir()
	fakeLimitsIncus(t, "ms-legacy", "config: {}\ndevices:\n  workspace:\n    type: disk\n    source: "+ws+"\n    path: /workspace\n")

	if err := RefuseMovedMountSources("ms-legacy", MountSourcesRemedy("ms-legacy", false)); err != nil {
		t.Fatalf("container without a record refused: %v", err)
	}
}

// The record is taken before the mount source dir exists (init runs before
// the mounts are prepared), and must equal the path once it is created.
func TestMountSourcesInitConfig_SourceCreatedLater(t *testing.T) {
	base := t.TempDir()
	if err := os.Mkdir(filepath.Join(base, "real"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(base, "real"), filepath.Join(base, "link")); err != nil {
		t.Fatal(err)
	}
	src := filepath.Join(base, "link", "sub", "dir")
	kv := MountSourcesInitConfig(&MountConfig{Mounts: []MountEntry{{DeviceName: "mount-0", HostPath: src}}})
	if err := os.MkdirAll(src, 0o755); err != nil {
		t.Fatal(err)
	}
	want := container.MountSourcesConfigKey + `={"mount-0":"` + realPath(src) + `"}`
	if kv != want {
		t.Errorf("got %q, want %q", kv, want)
	}
}

func TestMountSourcesInitConfig_NoMounts(t *testing.T) {
	if got := MountSourcesInitConfig(nil); got != "" {
		t.Errorf("nil config: %q", got)
	}
	if got := MountSourcesInitConfig(&MountConfig{}); got != "" {
		t.Errorf("no mounts: %q", got)
	}
}

// A fresh shell launch records the mount sources on `incus init`.
func TestContainerInitArgs_RecordsMountSources(t *testing.T) {
	mc := &MountConfig{Mounts: []MountEntry{{DeviceName: "mount-0", HostPath: t.TempDir()}}}
	args := containerInitArgs("img", "c1", &SetupOptions{MountConfig: mc})
	want := MountSourcesInitConfig(mc)
	for i, a := range args {
		if a == want && i > 0 && args[i-1] == "-c" {
			return
		}
	}
	t.Errorf("init args %q lack -c %q", args, want)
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
		if !strings.Contains(call, "config get ") && !strings.Contains(call, "config show ") {
			t.Errorf("want only reads before the refusal, got %q", call)
		}
	}
}
