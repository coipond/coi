package session

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/container"
)

// mountSourcesFixture builds ws/data -> a with a and b as real dirs, fakes
// incus for name with ws/data attached as device mount-0 and the mount sources
// recorded the way a fresh launch does. It returns the link, b and the fake's
// call log.
func mountSourcesFixture(t *testing.T, name string) (link, other, logPath string) {
	t.Helper()
	return mountSourcesFixtureStatus(t, name, "")
}

// mountSourcesFixtureStatus is mountSourcesFixture whose fake reports the
// container with status (STOPPED, RUNNING) when set.
func mountSourcesFixtureStatus(t *testing.T, name, status string) (link, other, logPath string) {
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
	logPath = fakeLimitsIncusStatus(t, name, configYAML, status)
	return link, filepath.Join(base, "b"), logPath
}

func TestRefuseMovedMountSources_SymlinkRetargetRefused(t *testing.T) {
	link, other, _ := mountSourcesFixture(t, "ms-retarget")
	retargetLink(t, link, other)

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

// A fresh shell launch records the mount sources on `incus init`, before the
// hardening-policy tail.
func TestCreateAndStartContainer_RecordsMountSources(t *testing.T) {
	mc := &MountConfig{Mounts: []MountEntry{{DeviceName: "mount-0", HostPath: t.TempDir()}}}
	ctr := "ms-init"
	logPath := fakeLimitsIncusCases(t, ctr, "", "", failInitCase)
	opts := &SetupOptions{MountConfig: mc, Logger: func(string) {}}
	opts.Network.Config = &config.NetworkConfig{Mode: config.NetworkModeOpen}
	result := &SetupResult{ContainerName: ctr, Manager: container.NewManager(ctr)}
	if err := createAndStartContainer(context.Background(), result, opts, "img", ctr); err == nil {
		t.Fatal("want the failed init to fail the create")
	}
	b, _ := os.ReadFile(logPath)
	line := strings.TrimPrefix(strings.TrimSpace(string(b)), "--project default ")
	kv := strings.Index(line, "-c "+MountSourcesInitConfig(mc))
	tail := strings.Index(line, strings.Join(container.InitConfigArgs(hardeningPolicyFrom(opts)), " "))
	if kv < 0 || tail < 0 || kv > tail {
		t.Errorf("init call %q must carry -c %s before the policy tail", line, MountSourcesInitConfig(mc))
	}
}

func TestMountSourcesRemedy_Explicit(t *testing.T) {
	if got := MountSourcesRemedy("c1", true); !strings.Contains(got, "incus config device remove c1 <device>") {
		t.Errorf("explicit remedy = %q", got)
	}
}

// retargetLink points link at other.
func retargetLink(t *testing.T, link, other string) {
	t.Helper()
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(other, link); err != nil {
		t.Fatal(err)
	}
}

// The shell reuse path refuses a moved mount source before it touches the
// container, with the remedy for a normal or an explicit --container launch.
func TestRestartStoppedContainer_MovedMountSourceRefused(t *testing.T) {
	for _, explicit := range []bool{false, true} {
		t.Run(fmt.Sprintf("explicit=%v", explicit), func(t *testing.T) {
			name := fmt.Sprintf("ms-restart-%v", explicit)
			link, other, logPath := mountSourcesFixture(t, name)
			retargetLink(t, link, other)
			before, _ := os.ReadFile(logPath)

			opts := &SetupOptions{Logger: func(string) {}}
			if explicit {
				opts.ContainerName = name
			}
			result := &SetupResult{ContainerName: name, Manager: container.NewManager(name)}
			err := restartStoppedContainer(context.Background(), result, opts, name)
			if err == nil || !strings.Contains(err.Error(), "device mount-0") {
				t.Fatalf("want a moved mount source refusal, got %v", err)
			}
			if want := MountSourcesRemedy(name, explicit); !strings.Contains(err.Error(), want) {
				t.Errorf("error %q lacks the remedy %q", err, want)
			}
			after, _ := os.ReadFile(logPath)
			for _, call := range strings.Split(strings.TrimSpace(string(after[len(before):])), "\n") {
				if !strings.Contains(call, "config get ") && !strings.Contains(call, "config show ") {
					t.Errorf("want only reads before the refusal, got %q", call)
				}
			}
		})
	}
}

// Attaching to a running container (Incus may have started it itself) refuses
// a moved mount source too; an unchanged one is reused.
func TestPhaseReconcileExisting_RunningMovedMountSource(t *testing.T) {
	for _, tc := range []struct {
		explicit, moved bool
	}{{false, true}, {true, true}, {false, false}} {
		t.Run(fmt.Sprintf("explicit=%v,moved=%v", tc.explicit, tc.moved), func(t *testing.T) {
			name := fmt.Sprintf("ms-running-%v-%v", tc.explicit, tc.moved)
			link, other, _ := mountSourcesFixtureStatus(t, name, "RUNNING")
			if tc.moved {
				retargetLink(t, link, other)
			}
			opts := SetupOptions{Persistent: true, WorkspacePath: filepath.Dir(link), Logger: func(string) {}}
			if tc.explicit {
				opts.ContainerName = name
			}
			st := &setupState{opts: opts, result: &SetupResult{Manager: container.NewManager(name), ContainerName: name}}
			_, err := st.phaseReconcileExisting(context.Background())
			if !tc.moved {
				if err != nil {
					t.Fatalf("unchanged mount source refused: %v", err)
				}
				if !st.skipLaunch {
					t.Error("want the running container reused")
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), "device mount-0") {
				t.Fatalf("want a moved mount source refusal, got %v", err)
			}
			if want := runningMountSourcesRemedy(name, tc.explicit); !strings.Contains(err.Error(), want) {
				t.Errorf("error %q lacks the remedy %q", err, want)
			}
		})
	}
}
