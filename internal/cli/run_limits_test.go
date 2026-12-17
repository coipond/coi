package cli

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/container"
)

// fakeStoppedIncus puts an `incus` on PATH that logs its calls and reports
// name as an existing, stopped container whose own config is configYAML.
func fakeStoppedIncus(t *testing.T, name, configYAML string) (logPath string) {
	t.Helper()
	return fakeIncusCases(t, name, configYAML, "STOPPED", "")
}

// refuseNICCase is a fakeIncusCases line that refuses the eth0 security keys,
// both as an `incus init -d eth0,...` override and set on their own.
const refuseNICCase = `  *"init "*"-d eth0,"*) echo "Error: refused" >&2; exit 1 ;;
  *"eth0 security"*) echo "Error: refused" >&2; exit 1 ;;
`

// fakeIncusCases is fakeStoppedIncus with the container's status (none when
// empty) and extra shell `case` lines tried first. It answers the instance
// GET of a batched device add.
func fakeIncusCases(t *testing.T, name, configYAML, status, cases string) (logPath string) {
	t.Helper()
	dir := t.TempDir()
	logPath = filepath.Join(dir, "calls")
	if err := os.WriteFile(filepath.Join(dir, "config.yaml"), []byte(configYAML), 0o644); err != nil {
		t.Fatal(err)
	}
	script := `#!/bin/sh
echo "$*" >> ` + logPath + `
case "$*" in
` + cases + `  *"config show "*` + name + `) cat ` + filepath.Join(dir, "config.yaml") + ` ;;
  *"list "*"--columns=ns"*) [ -n "` + status + `" ] && echo "` + name + `,` + status + `" ;;
  *"list "*"--columns=n"*) [ -n "` + status + `" ] && echo "` + name + `" ;;
  *"query -X GET /1.0/instances/"*) echo '{"description":""}' ;;
  *"query /1.0/instances/"*"?project="*) echo '{"type":"'${FAKE_INSTANCE_TYPE:-container}'"}' ;;
esac
exit 0
`
	if err := os.WriteFile(filepath.Join(dir, "incus"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return logPath
}

func TestLaunchContainerRunPhase_RestartAppliesLimitsBeforeStart(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	ws := t.TempDir()
	logPath := fakeStoppedIncus(t, "run-limits",
		"config:\n  limits.cpu: \"2\"\n  limits.processes: \"500\"\ndevices:\n  workspace:\n    path: /workspace\n    source: "+ws+"\n    type: disk\n")
	cfg := config.GetDefaultConfig()
	cfg.Network.Mode = config.NetworkModeOpen
	cfg.Security.DisableProtection = true
	cfg.Limits = config.LimitsConfig{}
	cfg.Limits.CPU.Count = "4"
	a := &App{cfg: cfg, persistent: true}
	s := &runState{absWorkspace: ws, containerName: "run-limits", img: "coi-default", slot: 1}

	if _, err := a.launchContainerRunPhase(s).Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !s.wasRestarted {
		t.Fatal("wasRestarted not set")
	}
	b, _ := os.ReadFile(logPath)
	log := string(b)
	set := strings.Index(log, "config set run-limits limits.cpu=4")
	unset := strings.Index(log, "config unset run-limits limits.processes")
	start := strings.Index(log, "start run-limits")
	if set < 0 || unset < 0 || start < 0 || set > start || unset > start {
		t.Errorf("want limits.cpu set and limits.processes unset before the start; calls:\n%s", log)
	}
}

// tmpfsManager is a container that records the /tmp sizing calls.
type tmpfsManager struct {
	container.ContainerManager
	size    string
	removed bool
	cleanup string // tmp_max_size passed to SetTmpCleanup
}

func (m *tmpfsManager) SetTmpCleanup(maxSize, _ string) error {
	m.cleanup = maxSize
	return nil
}

func (m *tmpfsManager) SetTmpfsSize(size string) error {
	m.size = size
	return nil
}

func (m *tmpfsManager) RemoveTmpfsSize() (bool, error) {
	m.removed = true
	return true, nil
}

func TestSizeTmpfsAndRemapUser(t *testing.T) {
	sized := &config.LimitsConfig{}
	sized.Disk.TmpfsSize = "1GiB"
	sized.Disk.TmpMaxSize = "2GiB"
	for _, tc := range []struct {
		name         string
		cfg          *config.LimitsConfig
		wasRestarted bool
		wantSize     string
		wantRemoved  bool
	}{
		{"fresh launch", sized, false, "1GiB", false},
		{"restart re-sizes", sized, true, "1GiB", false},
		{"restart after tmpfs_size was removed", &config.LimitsConfig{}, true, "", true},
		{"fresh launch without tmpfs_size", &config.LimitsConfig{}, false, "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mgr := &tmpfsManager{}
			if err := sizeTmpfsAndRemapUser(mgr, tc.cfg, tc.wasRestarted, func(string) {}); err != nil {
				t.Fatal(err)
			}
			if mgr.size != tc.wantSize || mgr.removed != tc.wantRemoved {
				t.Errorf("SetTmpfsSize(%q) removed=%v, want %q removed=%v", mgr.size, mgr.removed, tc.wantSize, tc.wantRemoved)
			}
			if mgr.cleanup != tc.cfg.Disk.TmpMaxSize {
				t.Errorf("SetTmpCleanup(%q), want %q", mgr.cleanup, tc.cfg.Disk.TmpMaxSize)
			}
		})
	}
}

// A reused container whose eth0 anti-spoofing keys cannot be set does not
// start in restricted mode.
func TestLaunchContainerRunPhase_RestartNICSecurityFailsClosed(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	ws := t.TempDir()
	logPath := fakeIncusCases(t, "run-nic",
		"config: {}\ndevices:\n  eth0:\n    type: nic\n  workspace:\n    path: /workspace\n    source: "+ws+"\n    type: disk\n", "STOPPED", refuseNICCase)
	cfg := config.GetDefaultConfig()
	cfg.Network.Mode = config.NetworkModeRestricted
	cfg.Security.DisableProtection = true
	a := &App{cfg: cfg, persistent: true}
	s := &runState{absWorkspace: ws, containerName: "run-nic", img: "coi-default", slot: 1}

	_, err := a.launchContainerRunPhase(s).Run(context.Background())
	if err == nil || !strings.Contains(err.Error(), "restricted mode") {
		t.Fatalf("want a fail-closed error, got %v", err)
	}
	if b, _ := os.ReadFile(logPath); strings.Contains(string(b), "start run-nic") {
		t.Errorf("want no start; calls:\n%s", b)
	}
}

// A fresh container whose eth0 anti-spoofing keys cannot be set does not
// start in restricted/allowlist mode; open mode warns and starts it.
func TestLaunchContainerRunPhase_CreateNICSecurity(t *testing.T) {
	for _, mode := range []config.NetworkMode{config.NetworkModeRestricted, config.NetworkModeAllowlist, config.NetworkModeOpen} {
		t.Run(string(mode), func(t *testing.T) {
			t.Setenv("HOME", t.TempDir())
			logPath := fakeIncusCases(t, "run-nic-create", "", "", refuseNICCase)
			a := runWorkspaceKeyApp(false)
			a.cfg.Network.Mode = mode
			s := &runState{absWorkspace: t.TempDir(), containerName: "run-nic-create", img: "coi-default", slot: 1}

			var err error
			stderr := captureOutput(t, &os.Stderr, func() {
				_, err = a.launchContainerRunPhase(s).Run(context.Background())
			})
			b, _ := os.ReadFile(logPath)
			started := strings.Contains(string(b), "start run-nic-create")
			if mode == config.NetworkModeOpen {
				if err != nil || !started || !strings.Contains(stderr, "Warning: NIC security hardening not applied") {
					t.Errorf("want a warning and a start, got err %v, stderr %q, calls:\n%s", err, stderr, b)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), string(mode)+" mode") {
				t.Fatalf("want a fail-closed error, got %v", err)
			}
			if started {
				t.Errorf("want no start, calls:\n%s", b)
			}
		})
	}
}

// In restricted and allowlist mode a fresh container gets the eth0
// anti-spoofing keys and the IPv6 sysctls on `incus init`, and no separate
// call sets them; open mode sets neither.
func TestLaunchContainerRunPhase_CreatePreBootKeysAtInit(t *testing.T) {
	for _, mode := range []config.NetworkMode{config.NetworkModeRestricted, config.NetworkModeAllowlist, config.NetworkModeOpen} {
		t.Run(string(mode), func(t *testing.T) {
			t.Setenv("HOME", t.TempDir())
			logPath := fakeIncusCases(t, "run-preboot", "", "", "")
			a := runWorkspaceKeyApp(false)
			a.cfg.Network.Mode = mode
			s := &runState{absWorkspace: t.TempDir(), containerName: "run-preboot", img: "coi-default", slot: 1}

			// Restricted/allowlist then stop at the boot network block, which
			// needs a real veth; the calls before it are what this checks.
			_, err := a.launchContainerRunPhase(s).Run(context.Background())
			if mode == config.NetworkModeOpen && err != nil {
				t.Fatal(err)
			}
			b, _ := os.ReadFile(logPath)
			var inits []string
			for _, l := range strings.Split(string(b), "\n") {
				if strings.Contains(l, "init coi-default run-preboot") {
					inits = append(inits, l)
				}
			}
			if len(inits) != 1 {
				t.Fatalf("want one init, got %q", inits)
			}
			preBoot := strings.Join(container.PreBootInitArgs(), " ")
			separate := strings.Contains(string(b), "eth0 security") || strings.Contains(string(b), "config set run-preboot linux.sysctl.net.ipv6")
			if mode == config.NetworkModeOpen {
				if strings.Contains(inits[0], "-d eth0,") || strings.Contains(inits[0], "disable_ipv6") {
					t.Errorf("open mode init carries pre-boot keys: %q", inits[0])
				}
				return
			}
			if !strings.HasSuffix(inits[0], preBoot) {
				t.Errorf("init lacks the pre-boot keys %q: %q", preBoot, inits[0])
			}
			if separate {
				t.Errorf("want no separate eth0 or IPv6 calls after init; calls:\n%s", b)
			}
		})
	}
}

// A fresh container gets the instance limits on `incus init`; no
// `config set` writes them afterwards.
func TestLaunchContainerRunPhase_CreateSetsLimitsAtInit(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	logPath := fakeIncusCases(t, "run-limits-create", "", "", "")
	a := runWorkspaceKeyApp(false)
	a.cfg.Limits = config.GetDefaultConfig().Limits
	s := &runState{absWorkspace: t.TempDir(), containerName: "run-limits-create", img: "coi-default", slot: 1}

	if _, err := a.launchContainerRunPhase(s).Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(logPath)
	var initLine string
	for _, l := range strings.Split(string(b), "\n") {
		if strings.Contains(l, "init coi-default run-limits-create") {
			initLine = l
		}
	}
	for _, kv := range []string{"limits.cpu.allowance=50%", "limits.memory=80%", "limits.memory.enforce=soft", "limits.processes=10000"} {
		if !strings.Contains(initLine, "-c "+kv) {
			t.Errorf("init lacks %s: %q", kv, initLine)
		}
	}
	if strings.Contains(string(b), "config set run-limits-create limits.") {
		t.Errorf("want no limits config set after init; calls:\n%s", b)
	}
}
