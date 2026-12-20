package session

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/container"
	"github.com/coipond/coi/internal/network"
)

func TestConfigureOptions_ContainerNameRequired(t *testing.T) {
	opts := ConfigureOptions{}
	_, err := ConfigureContainer(context.Background(), opts)
	if err == nil {
		t.Fatal("expected error when container name is empty")
	}
	if err.Error() != "container name is required" {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestConfigureResultJSON(t *testing.T) {
	result := &ConfigureResult{
		SSHAgentSocketPath: "/tmp/ssh-agent.sock",
		Timezone:           "Europe/Warsaw",
		NetworkApplied:     "restricted",
		HomeDir:            "/home/code",
	}

	jsonStr, err := ConfigureResultJSON(result)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// Verify it's valid JSON and round-trips correctly
	var parsed ConfigureResult
	if err := json.Unmarshal([]byte(jsonStr), &parsed); err != nil {
		t.Fatalf("failed to parse JSON: %v", err)
	}

	if parsed.SSHAgentSocketPath != result.SSHAgentSocketPath {
		t.Errorf("SSHAgentSocketPath: got %q, want %q", parsed.SSHAgentSocketPath, result.SSHAgentSocketPath)
	}
	if parsed.Timezone != result.Timezone {
		t.Errorf("Timezone: got %q, want %q", parsed.Timezone, result.Timezone)
	}
	if parsed.NetworkApplied != result.NetworkApplied {
		t.Errorf("NetworkApplied: got %q, want %q", parsed.NetworkApplied, result.NetworkApplied)
	}
	if parsed.HomeDir != result.HomeDir {
		t.Errorf("HomeDir: got %q, want %q", parsed.HomeDir, result.HomeDir)
	}
}

func TestConfigureResultJSON_OmitsEmpty(t *testing.T) {
	result := &ConfigureResult{
		HomeDir: "/home/code",
	}

	jsonStr, err := ConfigureResultJSON(result)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// Verify empty fields with omitempty are not present
	var raw map[string]interface{}
	if err := json.Unmarshal([]byte(jsonStr), &raw); err != nil {
		t.Fatalf("failed to parse JSON: %v", err)
	}

	if _, ok := raw["ssh_agent_socket_path"]; ok {
		t.Error("expected ssh_agent_socket_path to be omitted when empty")
	}
	if _, ok := raw["timezone"]; ok {
		t.Error("expected timezone to be omitted when empty")
	}
	if _, ok := raw["network_applied"]; ok {
		t.Error("expected network_applied to be omitted when empty")
	}
	if _, ok := raw["home_dir"]; !ok {
		t.Error("expected home_dir to always be present")
	}
}

func TestConfigureOptions_DefaultLogger(t *testing.T) {
	// Verify that a nil logger doesn't cause a panic
	opts := ConfigureOptions{
		ContainerName: "nonexistent-container-for-test",
	}

	// This will fail because the container doesn't exist, but it should
	// not panic due to nil logger
	_, err := ConfigureContainer(context.Background(), opts)
	if err == nil {
		t.Fatal("expected error for nonexistent container")
	}
}

// Open mode also goes through SetupForContainer, before any exec into the
// container, and the caller gets the network manager to tear it down.
func TestConfigureContainer_NetworkFirstInEveryMode(t *testing.T) {
	network.SetSudoAllowed(false)
	t.Cleanup(func() { network.SetSudoAllowed(true) })
	const name = "cfg-net-first"
	// The code-user probe (`id -u`) must answer: a failed probe stops configure.
	logPath := fakeLimitsIncusCases(t, name, "config: {}\ndevices: {}\n", "RUNNING", "  *\" id -u \"*) echo 1000 ;;\n")

	result, err := ConfigureContainer(context.Background(), ConfigureOptions{
		ContainerName: name,
		NetworkConfig: &config.NetworkConfig{Mode: config.NetworkModeOpen},
		Logger:        func(string) {},
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.NetworkApplied != string(config.NetworkModeOpen) || result.NetworkManager == nil {
		t.Errorf("NetworkApplied = %q, NetworkManager = %v; want open and a manager", result.NetworkApplied, result.NetworkManager)
	}

	b, _ := os.ReadFile(logPath)
	calls := strings.Split(strings.TrimSpace(string(b)), "\n")
	firstNet, firstExec := -1, -1
	for i, c := range calls {
		if firstNet == -1 && strings.Contains(c, "query /1.0/instances/"+name) {
			firstNet = i
		}
		if firstExec == -1 && strings.Contains(c, "exec ") {
			firstExec = i
		}
	}
	if firstNet == -1 || firstExec == -1 || firstNet > firstExec {
		t.Errorf("network lookup (call %d) must come before the first exec (call %d):\n%s", firstNet, firstExec, b)
	}
}

// A caller-run container whose eth0 lacks the anti-spoofing keys, or whose
// keys cannot be read, is refused in restricted/allowlist mode before any
// network rule or exec; with the keys the network policy is applied.
func TestConfigureContainer_NICSecurity(t *testing.T) {
	network.SetSudoAllowed(false)
	t.Cleanup(func() { network.SetSudoAllowed(true) })
	tests := []struct {
		name, configYAML, cases string
		mode                    config.NetworkMode
		wantErr                 string
	}{
		{"restricted missing", nicMissingYAML, "", config.NetworkModeRestricted, "no NIC anti-spoofing"},
		{"allowlist missing", nicMissingYAML, "", config.NetworkModeAllowlist, "no NIC anti-spoofing"},
		{"partial keys", nicMissingYAML + "    security.ipv4_filtering: \"true\"\n", "", config.NetworkModeRestricted, "security.mac_filtering, security.port_isolation not set"},
		{"no eth0", "config: {}\ndevices: {}\n", "", config.NetworkModeRestricted, "could not check"},
		{"unreadable", nicMissingYAML + nicKeysYAML, failShowCase, config.NetworkModeAllowlist, "could not check"},
		{"keys set", nicMissingYAML + nicKeysYAML, "", config.NetworkModeRestricted, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			name := "cfg-nic-" + strings.ReplaceAll(tt.name, " ", "-")
			logPath := fakeLimitsIncusCases(t, name, tt.configYAML, "RUNNING", tt.cases)

			_, err := ConfigureContainer(context.Background(), ConfigureOptions{
				ContainerName: name,
				NetworkConfig: &config.NetworkConfig{Mode: tt.mode},
				Logger:        func(string) {},
			})
			b, _ := os.ReadFile(logPath)
			reachedNetwork := strings.Contains(string(b), "query /1.0/instances/"+name)
			if tt.wantErr == "" {
				if err != nil && strings.Contains(err.Error(), "anti-spoofing") {
					t.Fatalf("want no NIC refusal, got %v", err)
				}
				if !reachedNetwork {
					t.Errorf("want the network policy applied, calls:\n%s", b)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) || !strings.Contains(err.Error(), string(tt.mode)) {
				t.Fatalf("want an error with %q naming %s mode, got %v", tt.wantErr, tt.mode, err)
			}
			if strings.Contains(err.Error(), "not set") && !strings.Contains(err.Error(), "set "+name+" eth0 <key>=true) before it starts") {
				t.Errorf("want the caller remedy, got %v", err)
			}
			if reachedNetwork || strings.Contains(string(b), "exec ") {
				t.Errorf("want no network setup or exec after the refusal, calls:\n%s", b)
			}
		})
	}
}

// The code-user probe (`id -u`) decides the home dir and who runs the session:
// an incus-level failure stops configure with the probe error, only a genuine
// "no such user" runs as root.
func TestConfigureContainer_CodeUserProbe(t *testing.T) {
	const (
		notRunning = "  *\" id -u \"*) echo 'Error: The instance is not running' >&2; exit 1 ;;\n"
		noSuchUser = "  *\" id -u \"*) echo \"id: 'code': no such user\" >&2; exit 1 ;;\n"
		uidOK      = "  *\" id -u \"*) echo 1000 ;;\n"
	)
	tests := []struct {
		name, idCase string
		wantErr      string
		wantHome     string
	}{
		{"probe fails", notRunning, "Error: The instance is not running", ""},
		{"no such user", noSuchUser, "", "/root"},
		{"user exists", uidOK, "", "/home/" + container.CodeUser},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			name := "cfg-probe-" + strings.ReplaceAll(tt.name, " ", "-")
			fakeLimitsIncusCases(t, name, "config: {}\ndevices: {}\n", "RUNNING", tt.idCase)

			result, err := ConfigureContainer(context.Background(), ConfigureOptions{
				ContainerName: name,
				Logger:        func(string) {},
			})
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), "probe container for "+container.CodeUser+" user") ||
					!strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("err = %v, want the probe error %q", err, tt.wantErr)
				}
				if result != nil {
					t.Errorf("result = %+v, want none after a failed probe", result)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if result.HomeDir != tt.wantHome {
				t.Errorf("HomeDir = %q, want %q", result.HomeDir, tt.wantHome)
			}
		})
	}
}

// A caller that passes [limits.network] egress gets a running instance whose
// cap is missing or different refused before any exec or network setup; a
// matching cap continues. No rate passed: no check, a coi-set cap included.
func TestConfigureContainer_EgressCap(t *testing.T) {
	network.SetSudoAllowed(false)
	t.Cleanup(func() { network.SetSudoAllowed(true) })
	tests := []struct {
		name, yaml, rate string
		wantErr          bool
	}{
		{"missing", nicNoEgressYAML, "10Mbit", true},
		{"different", nicEgressYAML("20Mbit"), "10Mbit", true},
		{"matching", nicEgressYAML("10Mbit"), "10Mbit", false},
		{"invalid", nicNoEgressYAML, "63kbit", true},
		{"invalid, already on eth0", nicEgressYAML("63kbit"), "63kbit", true},
		{"no rate, coi cap", nicOwnedEgressYAML("10Mbit"), "", false},
		{"no rate, operator cap", nicEgressYAML("5Mbit"), "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			name := "cfg-egress-" + strings.ReplaceAll(tt.name, " ", "-")
			name = strings.ReplaceAll(name, ",", "")
			logPath := fakeLimitsIncusCases(t, name, tt.yaml, "RUNNING", "  *\" id -u \"*) echo 1000 ;;\n")
			opts := ConfigureOptions{ContainerName: name, Logger: func(string) {}}
			if tt.rate != "" || tt.name == "no rate, coi cap" {
				opts.LimitsConfig = &config.LimitsConfig{}
				opts.LimitsConfig.Network.Egress = tt.rate
			}
			_, err := ConfigureContainer(context.Background(), opts)
			b, _ := os.ReadFile(logPath)
			if tt.wantErr {
				if err == nil || !strings.Contains(err.Error(), "limits.network.egress") {
					t.Fatalf("want a refusal naming limits.network.egress, got %v", err)
				}
				if strings.Contains(string(b), "exec ") || len(limitWrites(t, logPath)) != 0 {
					t.Errorf("nothing may be applied after the refusal, calls:\n%s", b)
				}
				return
			}
			if err != nil {
				t.Fatalf("want to continue, got %v", err)
			}
			if !strings.Contains(string(b), "exec ") {
				t.Errorf("want configure to continue to its execs, calls:\n%s", b)
			}
		})
	}
}
