package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const (
	nicBareConfig     = "config: {}\ndevices:\n  eth0:\n    type: nic\n    network: incusbr0\n"
	nicHardenedConfig = "config: {}\ndevices:\n  eth0:\n    type: nic\n    network: incusbr0\n    security.ipv4_filtering: \"true\"\n    security.mac_filtering: \"true\"\n    security.port_isolation: \"true\"\n"
	nicOverrideCall   = "config device override coi-abc12345-1 eth0 security.ipv4_filtering=true security.mac_filtering=true security.port_isolation=true"
)

// nicDeviceCases are fakeIncusCases cases where `config show` serves eth0
// without the anti-spoofing keys until a `config device` write sets them, or,
// with fail, where every such write fails.
func nicDeviceCases(t *testing.T, fail bool) string {
	t.Helper()
	dir := t.TempDir()
	bare, hardened, set := filepath.Join(dir, "bare"), filepath.Join(dir, "hardened"), filepath.Join(dir, "set")
	if err := os.WriteFile(bare, []byte(nicBareConfig), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(hardened, []byte(nicHardenedConfig), 0o644); err != nil {
		t.Fatal(err)
	}
	write := "touch " + set
	if fail {
		write = "exit 1"
	}
	return `  *"config device override "*|*"config device set "*) ` + write + ` ;;
  *"config show "*) if [ -f ` + set + ` ]; then cat ` + hardened + `; else cat ` + bare + `; fi ;;
`
}

// callIndex is the index of call in the fake incus log, -1 when absent.
func callIndex(log, call string) int {
	return strings.Index(log, call+"\n")
}

// coi container launch sets the eth0 anti-spoofing keys on a coi container
// before the first boot in every mode, and refuses to boot without them in
// restricted/allowlist mode; open mode warns and boots. A non-coi container is
// left as it is.
func TestContainerLaunch_NICSecurityBeforeBoot(t *testing.T) {
	for _, tc := range []struct {
		name, mode string
		container  string
		fail       bool
		wantErr    string
		wantStart  bool
	}{
		{name: "not a coi container", mode: "restricted", container: "web-1", wantStart: true},
		{name: "open", mode: "open", wantStart: true},
		{name: "restricted", mode: "restricted", wantStart: true},
		{name: "allowlist", mode: "allowlist", wantStart: true},
		{name: "restricted keys fail", mode: "restricted", fail: true, wantErr: "NIC anti-spoofing"},
		{name: "allowlist keys fail", mode: "allowlist", fail: true, wantErr: "NIC anti-spoofing"},
		{name: "open keys fail", mode: "open", fail: true, wantStart: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setupProfilesHome(t, nil, "[network]\nmode = \""+tc.mode+"\"\nuse_sudo = false\nblock_metadata_endpoint = false\n")
			name := "coi-abc12345-1"
			if tc.container != "" {
				name = tc.container
			}
			logPath := fakeIncusCases(t, name, nicBareConfig, "RUNNING", nicDeviceCases(t, tc.fail))

			var err error
			stderr := captureOutput(t, &os.Stderr, func() {
				err = executeArgs(t, "container", "launch", "coi-default", name)
			})
			b, _ := os.ReadFile(logPath)
			log := string(b)
			if tc.container != "" {
				if err != nil || strings.Contains(log, "config device override ") || callIndex(log, "start "+name) < 0 {
					t.Fatalf("err = %v; want a start and no eth0 override; calls:\n%s", err, log)
				}
				return
			}
			override, start := callIndex(log, nicOverrideCall), callIndex(log, "start coi-abc12345-1")
			if override < 0 {
				t.Fatalf("want the eth0 keys set; calls:\n%s", log)
			}
			if tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)) {
				t.Errorf("err = %v, want %q", err, tc.wantErr)
			}
			if tc.wantStart != (start >= 0) || start >= 0 && start < override {
				t.Errorf("want start=%v after the keys; calls:\n%s", tc.wantStart, log)
			}
			if tc.mode == "open" && tc.fail && !strings.Contains(stderr, "Warning: NIC security hardening not applied") {
				t.Errorf("stderr = %q, want the open-mode warning", stderr)
			}
		})
	}
}

// coi container start sets the eth0 anti-spoofing keys a stopped coi
// container lacks before it boots it in restricted/allowlist mode, and refuses
// to start it when they cannot be set. A running or frozen one (Incus turns
// the start into an unfreeze) is refused without the keys and not changed.
// Open mode and a non-coi container are left as they are.
func TestContainerStart_NICSecurityBeforeStart(t *testing.T) {
	for _, tc := range []struct {
		name, mode, container, status string
		fail                          bool
		wantSet                       bool
		listFails                     bool
		hardened                      bool
		wantErr                       string
	}{
		{name: "restricted frozen", mode: "restricted", container: "coi-abc12345-1", status: "FROZEN", wantErr: "no NIC anti-spoofing on eth0"},
		{name: "allowlist frozen", mode: "allowlist", container: "coi-abc12345-1", status: "FROZEN", wantErr: "no NIC anti-spoofing on eth0"},
		{name: "restricted frozen hardened", mode: "restricted", container: "coi-abc12345-3", status: "FROZEN", hardened: true},
		{name: "restricted running hardened", mode: "restricted", container: "coi-abc12345-4", status: "RUNNING", hardened: true},
		{name: "restricted not listed", mode: "restricted", container: "coi-abc12345-5", status: ""},
		{name: "open frozen", mode: "open", container: "coi-abc12345-1", status: "FROZEN"},
		{name: "restricted status unreadable", mode: "restricted", container: "coi-abc12345-1", status: "STOPPED", listFails: true, wantErr: "exit status 1"},
		{name: "restricted stopped", mode: "restricted", container: "coi-abc12345-1", status: "STOPPED", wantSet: true},
		{name: "allowlist stopped", mode: "allowlist", container: "coi-abc12345-1", status: "STOPPED", wantSet: true},
		{name: "restricted keys fail", mode: "restricted", container: "coi-abc12345-1", status: "STOPPED", fail: true, wantErr: "NIC anti-spoofing"},
		{name: "restricted running", mode: "restricted", container: "coi-abc12345-1", status: "RUNNING", wantErr: "coi container stop coi-abc12345-1"},
		{name: "open stopped", mode: "open", container: "coi-abc12345-1", status: "STOPPED"},
		{name: "not a coi container", mode: "restricted", container: "web-1", status: "STOPPED"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setupProfilesHome(t, nil, "[network]\nmode = \""+tc.mode+"\"\nuse_sudo = false\nblock_metadata_endpoint = false\n")
			cases := nicDeviceCases(t, tc.fail)
			if tc.listFails {
				cases = `  *"list "*"--columns=ns"*) exit 1 ;;
` + cases
			}
			cfg := nicBareConfig
			if tc.hardened {
				cfg, cases = nicHardenedConfig, ""
			}
			logPath := fakeIncusCases(t, tc.container, cfg, tc.status, cases)

			var err error
			_ = captureOutput(t, &os.Stderr, func() {
				err = executeArgs(t, "container", "start", tc.container)
			})
			b, _ := os.ReadFile(logPath)
			log := string(b)
			write, start := strings.Index(log, "config device override "), callIndex(log, "start "+tc.container)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) || start >= 0 {
					t.Fatalf("err = %v, want %q and no start; calls:\n%s", err, tc.wantErr, log)
				}
				return
			}
			if tc.wantSet != (write >= 0) || start < 0 || write > start {
				t.Errorf("err = %v; want keys set=%v before the start; calls:\n%s", err, tc.wantSet, log)
			}
			if lists := strings.Count(log[:max(start, 0)], "--columns=ns"); lists != 1 {
				t.Errorf("want one status read before the start, got %d; calls:\n%s", lists, log)
			}
		})
	}
}

// coi container start reads the container's status once and skips the UID
// mapping heal of a running container, or one whose status it cannot read.
func TestContainerStart_UIDHealUsesStatusRead(t *testing.T) {
	for _, tc := range []struct {
		name, status string
		listFails    bool
		wantHeal     bool
	}{
		{name: "stopped", status: "STOPPED", wantHeal: true},
		{name: "running", status: "RUNNING"},
		{name: "status unreadable", status: "STOPPED", listFails: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setupProfilesHome(t, nil, "[network]\nmode = \"open\"\nuse_sudo = false\nblock_metadata_endpoint = false\n")
			cfg := "config: {}\ndevices:\n  workspace:\n    type: disk\n    source: " + t.TempDir() + "\n    path: /workspace\n    shift: \"true\"\n"
			cases := ""
			if tc.listFails {
				cases = `  *"list "*"--columns=ns"*) exit 1 ;;
`
			}
			logPath := fakeIncusCases(t, "coi-abc12345-2", cfg, tc.status, cases)

			_ = captureOutput(t, &os.Stderr, func() {
				_ = executeArgs(t, "container", "start", "coi-abc12345-2")
			})
			b, _ := os.ReadFile(logPath)
			log := string(b)
			start := callIndex(log, "start coi-abc12345-2")
			if start < 0 {
				t.Fatalf("want a start; calls:\n%s", log)
			}
			if heal := strings.Contains(log[:start], "config device show coi-abc12345-2"); heal != tc.wantHeal {
				t.Errorf("heal = %v, want %v; calls:\n%s", heal, tc.wantHeal, log)
			}
			if lists := strings.Count(log[:start], "--columns=ns"); lists != 1 {
				t.Errorf("want one status read before the start, got %d; calls:\n%s", lists, log)
			}
		})
	}
}
