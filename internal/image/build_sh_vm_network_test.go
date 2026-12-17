package image

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/coipond/coi/internal/container"
)

// runConfigureVMNetwork runs the REAL configure_vm_network from build.sh with
// /etc redirected into a temp root.
func runConfigureVMNetwork(t *testing.T, root string) {
	t.Helper()
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not available")
	}
	driver := `set -euo pipefail
log() { echo "LOG: $*"; }
source <(sed -n "/^configure_vm_network()/,/^}/p" "$1" | sed "s#/etc/#$ROOT/etc/#g")
configure_vm_network
`
	cmd := exec.Command("bash", "-c", driver, "bash", writeBuildScript(t))
	cmd.Env = append(os.Environ(), "ROOT="+root)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("configure_vm_network failed: %v\n%s", err, out)
	}
}

// The VM image bakes the NIC name, the IPv4-only networkd config (byte for byte
// the text a container gets pushed) and IPv6 off.
func TestConfigureVMNetwork_BakesWhatAContainerGetsPushed(t *testing.T) {
	root := t.TempDir()
	runConfigureVMNetwork(t, root)

	link, err := os.ReadFile(filepath.Join(root, "etc/systemd/network/00-coi-eth0.link"))
	if err != nil || !strings.Contains(string(link), "Name=eth0") || !strings.Contains(string(link), "Driver=virtio_net") || strings.Contains(string(link), "Type=ether") {
		t.Errorf("eth0 .link missing or wrong: %q %v", link, err)
	}
	netd, err := os.ReadFile(filepath.Join(root, "etc/systemd/network/05-coi-ipv4-only.network"))
	if err != nil {
		t.Fatal(err)
	}
	if string(netd) != container.NetworkdIPv4OnlyConfig {
		t.Errorf("baked networkd config differs from container.NetworkdIPv4OnlyConfig:\n%s", netd)
	}
	sysctl, err := os.ReadFile(filepath.Join(root, "etc/sysctl.d/99-coi-no-ipv6.conf"))
	if err != nil || !strings.Contains(string(sysctl), "net.ipv6.conf.all.disable_ipv6 = 1") || !strings.Contains(string(sysctl), "net.ipv6.conf.default.disable_ipv6 = 1") {
		t.Errorf("sysctl.d IPv6-off missing or wrong: %q %v", sysctl, err)
	}
}

// main calls configure_vm_network only for COI_INSTANCE_TYPE=vm.
func TestBuildSh_VMNetworkOnlyForVM(t *testing.T) {
	b, err := os.ReadFile(writeBuildScript(t))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "if [[ \"${COI_INSTANCE_TYPE:-}\" == \"vm\" ]]; then\n        configure_vm_network\n    fi") {
		t.Error("main does not gate configure_vm_network on COI_INSTANCE_TYPE=vm")
	}
}
