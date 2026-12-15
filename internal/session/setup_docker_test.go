package session

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/coipond/coi/internal/container"
)

func TestDockerDaemonJSON_ValidJSON(t *testing.T) {
	var parsed map[string]interface{}
	if err := json.Unmarshal([]byte(dockerDaemonJSON), &parsed); err != nil {
		t.Fatalf("dockerDaemonJSON is not valid JSON: %v", err)
	}

	for _, key := range []string{"bip", "default-address-pools", "group"} {
		if _, ok := parsed[key]; !ok {
			t.Errorf("dockerDaemonJSON missing %q key", key)
		}
	}
}

func TestDockerDaemonJSON_PreservesGroupSetting(t *testing.T) {
	var parsed map[string]interface{}
	if err := json.Unmarshal([]byte(dockerDaemonJSON), &parsed); err != nil {
		t.Fatalf("dockerDaemonJSON is not valid JSON: %v", err)
	}

	// "group": "code" must be present so the non-root `code` user retains
	// access to /var/run/docker.sock after container reboot (base-image setting).
	group, ok := parsed["group"]
	if !ok {
		t.Fatal("dockerDaemonJSON missing 'group' key — non-root Docker access will break")
	}
	if group != "code" {
		t.Errorf("dockerDaemonJSON group = %q, want %q", group, "code")
	}
}

func TestDockerDaemonJSON_BridgeCIDR(t *testing.T) {
	var parsed struct {
		BIP                 string `json:"bip"`
		DefaultAddressPools []struct {
			Base string `json:"base"`
			Size int    `json:"size"`
		} `json:"default-address-pools"`
	}
	if err := json.Unmarshal([]byte(dockerDaemonJSON), &parsed); err != nil {
		t.Fatalf("failed to parse dockerDaemonJSON: %v", err)
	}

	if parsed.BIP == "" {
		t.Error("bip must not be empty")
	}
	if len(parsed.DefaultAddressPools) == 0 {
		t.Error("default-address-pools must have at least one entry")
	}
}

// daemonJSONExec runs ConfigureDockerDaemon's guest command on the host with
// /etc/ moved under root.
type daemonJSONExec struct {
	container.ContainerExecution
	t    *testing.T
	root string
}

func (d daemonJSONExec) ExecCommand(cmd string, _ container.ExecCommandOptions) (string, error) {
	cmd = strings.ReplaceAll(cmd, "/etc/", d.root+"/etc/")
	out, err := exec.Command("sh", "-c", cmd).CombinedOutput()
	if err != nil {
		d.t.Fatalf("guest command failed: %v\n%s", err, out)
	}
	return string(out), nil
}

// An image without daemon.json, or with one lacking the bridge CIDRs (built
// before build.sh wrote them), gets dockerDaemonJSON; a daemon.json that sets
// "bip" is the image's own and is kept.
func TestConfigureDockerDaemon_WritesOnlyWithoutBridgeCIDRs(t *testing.T) {
	const baked = `{"group": "alice", "bip": "172.30.0.1/24"}`
	for _, tc := range []struct {
		name, existing, want string
	}{
		{"no daemon.json", "", dockerDaemonJSON},
		{"group only", `{"group": "code"}`, dockerDaemonJSON},
		{"image ships bip", baked, baked},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			path := filepath.Join(root, "etc", "docker", "daemon.json")
			if tc.existing != "" {
				if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(tc.existing), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			if err := ConfigureDockerDaemon(daemonJSONExec{t: t, root: root}, func(string) {}); err != nil {
				t.Fatal(err)
			}
			got, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != tc.want {
				t.Errorf("daemon.json = %s, want %s", got, tc.want)
			}
		})
	}
}
