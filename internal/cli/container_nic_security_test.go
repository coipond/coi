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

// coi container launch sets the eth0 anti-spoofing keys before the first boot
// in restricted/allowlist mode, and refuses to boot without them; open mode
// warns and boots.
func TestContainerLaunch_NICSecurityBeforeBoot(t *testing.T) {
	for _, tc := range []struct {
		name, mode string
		fail       bool
		wantErr    string
		wantStart  bool
	}{
		{name: "restricted", mode: "restricted", wantStart: true},
		{name: "allowlist", mode: "allowlist", wantStart: true},
		{name: "restricted keys fail", mode: "restricted", fail: true, wantErr: "NIC anti-spoofing"},
		{name: "allowlist keys fail", mode: "allowlist", fail: true, wantErr: "NIC anti-spoofing"},
		{name: "open keys fail", mode: "open", fail: true, wantStart: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setupProfilesHome(t, nil, "[network]\nmode = \""+tc.mode+"\"\nuse_sudo = false\nblock_metadata_endpoint = false\n")
			logPath := fakeIncusCases(t, "coi-abc12345-1", nicBareConfig, "RUNNING", nicDeviceCases(t, tc.fail))

			var err error
			stderr := captureOutput(t, &os.Stderr, func() {
				err = executeArgs(t, "container", "launch", "coi-default", "coi-abc12345-1")
			})
			b, _ := os.ReadFile(logPath)
			log := string(b)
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
			if tc.mode == "open" && !strings.Contains(stderr, "Warning: NIC security hardening not applied") {
				t.Errorf("stderr = %q, want the open-mode warning", stderr)
			}
		})
	}
}

// coi container start sets the eth0 anti-spoofing keys a stopped coi
// container lacks before it boots it in restricted/allowlist mode, and refuses
// to start it when they cannot be set. Open mode, a running container and a
// non-coi container are left as they are.
func TestContainerStart_NICSecurityBeforeStart(t *testing.T) {
	for _, tc := range []struct {
		name, mode, container, status string
		fail                          bool
		wantSet                       bool
		wantErr                       string
	}{
		{name: "restricted stopped", mode: "restricted", container: "coi-abc12345-1", status: "STOPPED", wantSet: true},
		{name: "allowlist stopped", mode: "allowlist", container: "coi-abc12345-1", status: "STOPPED", wantSet: true},
		{name: "restricted keys fail", mode: "restricted", container: "coi-abc12345-1", status: "STOPPED", fail: true, wantErr: "NIC anti-spoofing"},
		{name: "restricted running", mode: "restricted", container: "coi-abc12345-1", status: "RUNNING"},
		{name: "open stopped", mode: "open", container: "coi-abc12345-1", status: "STOPPED"},
		{name: "not a coi container", mode: "restricted", container: "web-1", status: "STOPPED"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setupProfilesHome(t, nil, "[network]\nmode = \""+tc.mode+"\"\nuse_sudo = false\nblock_metadata_endpoint = false\n")
			logPath := fakeIncusCases(t, tc.container, nicBareConfig, tc.status, nicDeviceCases(t, tc.fail))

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
				t.Errorf("want keys set=%v before the start; calls:\n%s", tc.wantSet, log)
			}
			if lists := strings.Count(log[:max(start, 0)], "--columns=ns"); tc.mode == "open" && lists != 1 {
				t.Errorf("open mode: want only the start's status read before the start, got %d; calls:\n%s", lists, log)
			}
		})
	}
}
