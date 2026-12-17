package session

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/coipond/coi/internal/instance"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/container"
)

const nicMissingYAML = "config: {}\ndevices:\n  eth0:\n    type: nic\n"

const nicKeysYAML = "    security.ipv4_filtering: \"true\"\n    security.mac_filtering: \"true\"\n    security.port_isolation: \"true\"\n"

// Extra fake incus cases (fakeLimitsIncusCases): refuse the eth0 security
// keys, write them on `config device override`, fail `config show`.
const (
	refuseNICCase = `  *"eth0 security"*|*"eth0,security"*) echo "Error: refused" >&2; exit 1 ;;
`
	failShowCase = `  *"config show "*) echo "Error: refused" >&2; exit 1 ;;
`
)

var overrideNICCase = `  *"config device override "*) printf '` + strings.ReplaceAll(nicMissingYAML+nicKeysYAML, "\n", "\\n") + `' > "$d/config.yaml" ;;
`

// Restricted/allowlist reuse of a container without the keys sets them and
// says so.
func TestReconcileNICSecurity_SetsMissingKeys(t *testing.T) {
	for _, mode := range []config.NetworkMode{config.NetworkModeRestricted, config.NetworkModeAllowlist} {
		t.Run(string(mode), func(t *testing.T) {
			name := "nic-reuse-" + string(mode)
			logPath := fakeLimitsIncusCases(t, name, nicMissingYAML, "", overrideNICCase)
			var logs []string
			if err := ReconcileNICSecurity(name, mode, func(s string) { logs = append(logs, s) }); err != nil {
				t.Fatal(err)
			}
			b, _ := os.ReadFile(logPath)
			if !strings.Contains(string(b), "config device override "+name+" eth0 security.ipv4_filtering=true security.mac_filtering=true security.port_isolation=true") {
				t.Fatalf("want the keys written, calls:\n%s", b)
			}
			if len(logs) != 1 || !strings.Contains(logs[0], "anti-spoofing") {
				t.Errorf("want one log line, got %q", logs)
			}
		})
	}
}

// Keys that cannot be set fail the restricted reuse.
func TestReconcileNICSecurity_FailsClosed(t *testing.T) {
	name := "nic-refused"
	fakeLimitsIncusCases(t, name, nicMissingYAML, "", refuseNICCase)
	err := ReconcileNICSecurity(name, config.NetworkModeRestricted, func(string) {})
	if err == nil || !strings.Contains(err.Error(), "restricted mode") {
		t.Fatalf("want a fail-closed error naming the mode, got %v", err)
	}
}

func TestReconcileNICSecurity_AlreadyProtectedUntouched(t *testing.T) {
	name := "nic-protected"
	logPath := fakeLimitsIncus(t, name, nicMissingYAML+nicKeysYAML)
	var logs []string
	if err := ReconcileNICSecurity(name, config.NetworkModeRestricted, func(s string) { logs = append(logs, s) }); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(logPath)
	if strings.Contains(string(b), "config device") {
		t.Errorf("want no device write, calls:\n%s", b)
	}
	if len(logs) != 0 {
		t.Errorf("want no log line, got %q", logs)
	}
}

func TestReconcileNICSecurity_OpenModeUnchanged(t *testing.T) {
	logPath := fakeLimitsIncus(t, "nic-open", nicMissingYAML)
	if err := ReconcileNICSecurity("nic-open", config.NetworkModeOpen, func(string) {}); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(logPath); len(b) != 0 {
		t.Errorf("want no incus call in open mode, calls:\n%s", b)
	}
}

func TestNICSecurityError(t *testing.T) {
	cause := errors.New("refused")
	for _, mode := range []config.NetworkMode{config.NetworkModeRestricted, config.NetworkModeAllowlist} {
		if err := NICSecurityError(mode, cause); !errors.Is(err, cause) {
			t.Errorf("%s: got %v, want an error wrapping the cause", mode, err)
		}
	}
	for _, mode := range []config.NetworkMode{config.NetworkModeOpen, ""} {
		if err := NICSecurityError(mode, cause); err != nil {
			t.Errorf("%q: got %v, want nil (warn only)", mode, err)
		}
	}
}

// The shell reuse path runs the reconcile before the start and aborts on it.
func TestRestartStoppedContainer_NICSecurityFailsClosed(t *testing.T) {
	name := "nic-restart"
	logPath := fakeLimitsIncusCases(t, name, nicMissingYAML, "", refuseNICCase)
	result := &SetupResult{ContainerName: name, Manager: container.NewManager(name)}
	opts := &SetupOptions{Instance: instance.Container(), Logger: func(string) {}}
	opts.Network.Config = &config.NetworkConfig{Mode: config.NetworkModeAllowlist}
	err := restartStoppedContainer(context.Background(), result, opts, name)
	if err == nil || !strings.Contains(err.Error(), "allowlist mode") {
		t.Fatalf("want a fail-closed error, got %v", err)
	}
	if b, _ := os.ReadFile(logPath); strings.Contains(string(b), " start ") {
		t.Errorf("want no start, calls:\n%s", b)
	}
}

// nicReuseYAML is a container config with eth0 (keys are its extra lines) and
// the workspace mounted from ws.
func nicReuseYAML(ws, keys string) string {
	return "config: {}\ndevices:\n  eth0:\n    type: nic\n" + keys +
		"  workspace:\n    path: /workspace\n    source: " + ws + "\n    type: disk\n"
}

// A container coi does not reconcile (running, or named with --container) is
// refused in restricted/allowlist mode while eth0 lacks the keys; with the keys,
// or in open mode, it is reused.
func TestPhaseReconcileExisting_NICSecurityRefusal(t *testing.T) {
	tests := []struct {
		name, status string
		explicit     bool
		mode         config.NetworkMode
		keys         string
		wantErr      string
	}{
		{"running persistent", "RUNNING", false, config.NetworkModeRestricted, "", "coi container stop"},
		{"running persistent allowlist", "RUNNING", false, config.NetworkModeAllowlist, "", "coi container stop"},
		{"running --container", "RUNNING", true, config.NetworkModeRestricted, "", "without --container"},
		{"stopped --container", "STOPPED", true, config.NetworkModeRestricted, "", "without --container"},
		{"running with keys", "RUNNING", false, config.NetworkModeRestricted, nicKeysYAML, ""},
		{"stopped --container with keys", "STOPPED", true, config.NetworkModeAllowlist, nicKeysYAML, ""},
		{"running open mode", "RUNNING", false, config.NetworkModeOpen, "", ""},
		{"stopped --container open mode", "STOPPED", true, config.NetworkModeOpen, "", ""},
	}
	for i, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ws := t.TempDir()
			name := fmt.Sprintf("nic-refuse-%d", i)
			logPath := fakeLimitsIncusStatus(t, name, nicReuseYAML(ws, tc.keys), tc.status)
			opts := SetupOptions{Instance: instance.Container(), Persistent: true, WorkspacePath: ws, Logger: func(string) {}}
			if tc.explicit {
				opts.ContainerName = name
			}
			opts.Network.Config = &config.NetworkConfig{Mode: tc.mode}
			st := &setupState{opts: opts, result: &SetupResult{Manager: container.NewManager(name), ContainerName: name}}
			_, err := st.phaseReconcileExisting(context.Background())
			b, _ := os.ReadFile(logPath)
			if tc.wantErr == "" {
				// A stopped container then fails later, at the fake's boot
				// network block; it got past the check if it was started.
				if err != nil && (tc.status == "RUNNING" || !strings.Contains(string(b), "start "+name)) {
					t.Fatalf("want reuse, got %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), "security.ipv4_filtering") || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("want a refusal naming the keys and %q, got %v", tc.wantErr, err)
			}
			if strings.Contains(string(b), "start "+name) || strings.Contains(string(b), "config device") {
				t.Errorf("want no start and no device write, calls:\n%s", b)
			}
		})
	}
}

// A running container whose config cannot be read is refused in
// restricted/allowlist mode: the anti-spoofing check fails closed.
func TestPhaseReconcileExisting_NICSecurityReadError(t *testing.T) {
	for _, explicit := range []bool{false, true} {
		t.Run(fmt.Sprintf("explicit=%v", explicit), func(t *testing.T) {
			name := fmt.Sprintf("nic-read-%v", explicit)
			logPath := fakeLimitsIncusCases(t, name, "", "RUNNING", failShowCase)
			opts := SetupOptions{Instance: instance.Container(), Persistent: true, WorkspacePath: t.TempDir(), Logger: func(string) {}}
			if explicit {
				opts.ContainerName = name
			}
			opts.Network.Config = &config.NetworkConfig{Mode: config.NetworkModeRestricted}
			st := &setupState{opts: opts, result: &SetupResult{Manager: container.NewManager(name), ContainerName: name}}
			_, err := st.phaseReconcileExisting(context.Background())
			if err == nil || !strings.Contains(err.Error(), "could not check the NIC anti-spoofing") {
				t.Fatalf("want a fail-closed read error, got %v", err)
			}
			b, _ := os.ReadFile(logPath)
			if strings.Contains(string(b), "start "+name) || strings.Contains(string(b), "config device override") ||
				strings.Contains(string(b), "config device set") {
				t.Errorf("want no start and no device write, calls:\n%s", b)
			}
		})
	}
}

// A fresh container whose eth0 keys cannot be set is not started in
// restricted/allowlist mode; open mode warns and starts it.
func TestCreateAndStartContainer_NICSecurity(t *testing.T) {
	for _, mode := range []config.NetworkMode{config.NetworkModeRestricted, config.NetworkModeAllowlist, config.NetworkModeOpen} {
		t.Run(string(mode), func(t *testing.T) {
			logPath := fakeLimitsIncusCases(t, "nic-create", "", "", refuseNICCase)
			var logs []string
			result := &SetupResult{ContainerName: "nic-create", Manager: container.NewManager("nic-create")}
			opts := &SetupOptions{Instance: instance.Container(), WorkspacePath: t.TempDir(), Logger: func(s string) { logs = append(logs, s) }}
			opts.Network.Config = &config.NetworkConfig{Mode: mode}
			err := createAndStartContainer(context.Background(), result, opts, "img", "nic-create")
			b, _ := os.ReadFile(logPath)
			started := strings.Contains(string(b), "start nic-create")
			if mode == config.NetworkModeOpen {
				if !started || !strings.Contains(strings.Join(logs, "\n"), "Warning: NIC security hardening not applied") {
					t.Errorf("want a warning and a start (err %v), logs %q, calls:\n%s", err, logs, b)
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

// Restricted/allowlist: the eth0 anti-spoofing keys and the IPv6 sysctls ride
// on `incus init`, so no separate call sets them before the start. Open mode
// creates the container without them and hardens eth0 with its own call.
func TestCreateAndStartContainer_PreBootKeysAtInit(t *testing.T) {
	for _, mode := range []config.NetworkMode{config.NetworkModeRestricted, config.NetworkModeAllowlist, config.NetworkModeOpen} {
		t.Run(string(mode), func(t *testing.T) {
			logPath := fakeLimitsIncusCases(t, "nic-init", "", "", "")
			result := &SetupResult{ContainerName: "nic-init", Manager: container.NewManager("nic-init")}
			opts := &SetupOptions{Instance: instance.Container(), WorkspacePath: t.TempDir(), Logger: func(string) {}}
			opts.Network.Config = &config.NetworkConfig{Mode: mode}
			_ = createAndStartContainer(context.Background(), result, opts, "img", "nic-init")
			b, _ := os.ReadFile(logPath)
			calls := string(b)

			var inits []string
			for _, line := range strings.Split(calls, "\n") {
				if strings.Contains(line, " init img nic-init ") || strings.HasPrefix(line, "init img nic-init ") {
					inits = append(inits, line)
				}
			}
			if len(inits) != 1 {
				t.Fatalf("want one init, calls:\n%s", calls)
			}
			atInit := strings.Contains(inits[0], " -d eth0,security.ipv4_filtering=true -d eth0,security.mac_filtering=true -d eth0,security.port_isolation=true") &&
				strings.Contains(inits[0], " -c linux.sysctl.net.ipv6.conf.all.disable_ipv6=1 -c linux.sysctl.net.ipv6.conf.default.disable_ipv6=1")
			separate := strings.Contains(calls, "config device override nic-init eth0")
			if wantAtInit := mode != config.NetworkModeOpen; atInit != wantAtInit || separate == wantAtInit {
				t.Errorf("keys at init = %v, separate eth0 override = %v; want at init %v, calls:\n%s", atInit, separate, wantAtInit, calls)
			}
			if strings.Contains(calls, "disable_ipv6=1\n") && strings.Contains(calls, "config set nic-init linux.sysctl") {
				t.Errorf("IPv6 sysctls set twice, calls:\n%s", calls)
			}
			if !strings.Contains(calls, "start nic-init") {
				t.Errorf("want a start, calls:\n%s", calls)
			}
		})
	}
}

// An init that refuses the pre-boot keys is retried without them, and the
// keys are set one by one, so the IPv6 sysctls still land before the start.
func TestCreateAndStartContainer_PreBootKeysRefusedAtInit(t *testing.T) {
	refuseInitKeys := `  *" init "*"eth0,security"*) echo "Error: refused" >&2; exit 1 ;;
`
	logPath := fakeLimitsIncusCases(t, "nic-retry", "", "", refuseInitKeys)
	result := &SetupResult{ContainerName: "nic-retry", Manager: container.NewManager("nic-retry")}
	opts := &SetupOptions{Instance: instance.Container(), WorkspacePath: t.TempDir(), Logger: func(string) {}}
	opts.Network.Config = &config.NetworkConfig{Mode: config.NetworkModeRestricted}
	_ = createAndStartContainer(context.Background(), result, opts, "img", "nic-retry")
	b, _ := os.ReadFile(logPath)
	calls := string(b)
	order := []string{
		"init img nic-retry -c",
		"config device override nic-retry eth0 security.ipv4_filtering=true",
		"config set nic-retry linux.sysctl.net.ipv6.conf.all.disable_ipv6=1",
		"start nic-retry",
	}
	last := -1
	for _, want := range order {
		i := strings.Index(calls, want)
		if i <= last {
			t.Fatalf("want %q after the calls before it, calls:\n%s", want, calls)
		}
		last = i
	}
}
