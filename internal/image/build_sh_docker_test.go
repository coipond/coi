package image

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// runInstallDocker runs the REAL install_docker from build.sh for codeUser,
// with /etc/ redirected into the returned root and systemctl calls recorded
// in root/systemctl.
func runInstallDocker(t *testing.T, codeUser, codeUID string) string {
	t.Helper()
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not available")
	}
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "etc", "apt", "sources.list.d"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "etc", "os-release"), []byte("VERSION_CODENAME=noble\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	driver := `set -euo pipefail
log() { :; }
curl() { :; }
gpg() { touch "${@: -1}"; }
dpkg() { echo amd64; }
apt_get() { :; }
usermod() { :; }
docker() { :; }
systemctl() { echo "$*" >> "$ROOT/systemctl"; }
CODE_USER=` + codeUser + `
CODE_UID=` + codeUID + `
# install_docker's heredocs hold a "}" line, so end at the first "}" outside one.
source <(awk '/^install_docker\(\)/{f=1} f{print; if(h){h=!/^EOF$/} else if(/<<.*EOF/){h=1} else if(/^}$/){exit}}' "$1" | sed "s#/etc/#$ROOT/etc/#g")
install_docker
`
	cmd := exec.Command("bash", "-c", driver, "bash", writeBuildScript(t))
	cmd.Env = append(os.Environ(), "ROOT="+root)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("install_docker failed: %v\n%s", err, out)
	}
	return root
}

// The Docker socket group follows CODE_USER, so a build script that renames
// the user does not leave the socket owned by a "code" group (#1271).
func TestInstallDocker_SocketGroupFollowsCodeUser(t *testing.T) {
	root := runInstallDocker(t, "alice", "1001")

	daemon, err := os.ReadFile(filepath.Join(root, "etc", "docker", "daemon.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(daemon), `"group": "alice"`) {
		t.Errorf("daemon.json = %q, want group alice", daemon)
	}
	socket, err := os.ReadFile(filepath.Join(root, "etc", "systemd", "system", "docker.socket.d", "override.conf"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(socket), "SocketGroup=alice\n") {
		t.Errorf("override.conf = %q, want SocketGroup=alice", socket)
	}
}

// The image ships the full daemon.json (bridge CIDRs included) and leaves
// dockerd and containerd to start on demand through docker.socket.
func TestInstallDocker_BridgeCIDRsAndDockerOnDemand(t *testing.T) {
	root := runInstallDocker(t, "code", "1000")

	raw, err := os.ReadFile(filepath.Join(root, "etc", "docker", "daemon.json"))
	if err != nil {
		t.Fatal(err)
	}
	var daemon struct {
		Group string `json:"group"`
		BIP   string `json:"bip"`
		Pools []struct {
			Base string `json:"base"`
			Size int    `json:"size"`
		} `json:"default-address-pools"`
	}
	if err := json.Unmarshal(raw, &daemon); err != nil {
		t.Fatalf("daemon.json is not valid JSON: %v\n%s", err, raw)
	}
	if daemon.Group != "code" || daemon.BIP != "172.30.0.1/24" || len(daemon.Pools) != 1 ||
		daemon.Pools[0].Base != "172.31.0.0/16" || daemon.Pools[0].Size != 24 {
		t.Errorf("daemon.json = %s, want group code, bip 172.30.0.1/24, pool 172.31.0.0/16 size 24", raw)
	}

	calls, _ := os.ReadFile(filepath.Join(root, "systemctl"))
	if string(calls) != "disable docker.service containerd.service\n" {
		t.Errorf("systemctl calls = %q, want docker.service and containerd.service disabled, docker.socket kept", calls)
	}
}
