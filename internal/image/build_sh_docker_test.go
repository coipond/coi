package image

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The Docker socket group follows CODE_USER, so a build script that renames
// the user does not leave the socket owned by a "code" group (#1271).
func TestInstallDocker_SocketGroupFollowsCodeUser(t *testing.T) {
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
CODE_USER=alice
CODE_UID=1001
# install_docker's heredocs hold a "}" line, so end at the first "}" outside one.
source <(awk '/^install_docker\(\)/{f=1} f{print; if(h){h=!/^EOF$/} else if(/<<.*EOF/){h=1} else if(/^}$/){exit}}' "$1" | sed "s#/etc/#$ROOT/etc/#g")
install_docker
`
	cmd := exec.Command("bash", "-c", driver, "bash", writeBuildScript(t))
	cmd.Env = append(os.Environ(), "ROOT="+root)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("install_docker failed: %v\n%s", err, out)
	}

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
