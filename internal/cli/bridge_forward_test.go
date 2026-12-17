package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/network"
)

// fakeBridgeHost puts fake `incus`, `sudo` and `iptables` on PATH: running
// container c has an IPv4 address on network, the default profile is on
// incusbr0, the FORWARD policy is DROP and coi's rules are missing. Returns the
// sudo log.
func fakeBridgeHost(t *testing.T, c, net string) string {
	t.Helper()
	return fakeBridgeHostNft(t, c, net, 0)
}

// fakeBridgeHostNft is fakeBridgeHost whose `nft -f -` records its script in
// the sudo log and exits with scriptExit.
func fakeBridgeHostNft(t *testing.T, c, net string, scriptExit int) string {
	t.Helper()
	dir := t.TempDir()
	sudoLog := filepath.Join(dir, "sudo.log")
	scripts := map[string]string{
		"incus": fmt.Sprintf(`#!/bin/sh
case "$*" in
  *"query /1.0/instances/%[1]s?"*) echo '{"name":"%[1]s","type":"container","expanded_devices":{"eth0":{"type":"nic","network":"%[2]s"}},"state":{"network":{"eth0":{"host_name":"veth%[1]s","addresses":[{"family":"inet","address":"10.99.0.5"}]}}}}' ;;
  *"profile device show default"*) printf 'eth0:\n  network: incusbr0\n' ;;
  *"--columns=ns"*) echo '%[1]s,RUNNING' ;;
esac
exit 0
`, c, net),
		"sudo": fmt.Sprintf(`#!/bin/sh
shift
echo "$*" >> %[1]q
case "$*" in
  "iptables -S FORWARD") echo "-P FORWARD DROP" ;;
  "iptables -C"*) exit 1 ;;
  "nft -f -") cat >> %[1]q; exit %[2]d ;;
esac
exit 0
`, sudoLog, scriptExit),
		"iptables": "#!/bin/sh\necho 'iptables v1.8.10 (nf_tables)'\n",
	}
	for name, script := range scripts {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(script), 0o700); err != nil { //nolint:gosec // test fake must be executable
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("HOME", t.TempDir())
	prev := network.SudoEnabled()
	network.SetSudoAllowed(true)
	network.ResetBridgeForwardMemo()
	t.Cleanup(func() {
		network.SetSudoAllowed(prev)
		network.ResetBridgeForwardMemo()
	})
	return sudoLog
}

// assertBridgeRules fails unless both coi FORWARD rules went on bridge.
func assertBridgeRules(t *testing.T, sudoLog, bridge string) {
	t.Helper()
	data, _ := os.ReadFile(sudoLog)
	for _, dir := range []string{"-i", "-o"} {
		if !strings.Contains(string(data), "iptables -I FORWARD "+dir+" "+bridge+" ") {
			t.Errorf("no %s %s rule; sudo calls:\n%s", dir, bridge, data)
		}
	}
}

func restrictedApp() *App {
	cfg := config.GetDefaultConfig()
	cfg.Network.Mode = config.NetworkModeRestricted
	return &App{cfg: cfg}
}

// coi run adds the FORWARD rules for the network the container is on.
func TestApplyNetworkIsolation_ContainerBridge(t *testing.T) {
	sudoLog := fakeBridgeHost(t, "coi-br-3", "coinetrun")
	_, _ = restrictedApp().applyNetworkIsolation(t.Context(), "coi-br-3", false)
	assertBridgeRules(t, sudoLog, "coinetrun")
}

// coi container start/launch add them too.
func TestIsolateStartedContainer_ContainerBridge(t *testing.T) {
	sudoLog := fakeBridgeHost(t, "coi-br-4", "coinetstart")
	cmd := &cobra.Command{}
	cmd.SetContext(t.Context())
	_ = restrictedApp().isolateStartedContainer(cmd, "coi-br-4", false)
	assertBridgeRules(t, sudoLog, "coinetstart")
}

// coi run in open mode installs the metadata reject under
// block_metadata_endpoint and returns it for teardown; without the setting
// nothing is installed. When the reject cannot be installed, coi run fails
// and says why.
func TestApplyNetworkIsolation_OpenMetadataBlock(t *testing.T) {
	off := false
	for _, tc := range []struct {
		name     string
		block    bool
		useSudo  *bool
		nftFails bool
		reject   bool
		fail     string
	}{
		{name: "blocked", block: true, reject: true},
		{name: "not blocked", block: false},
		{name: "nft script fails", block: true, nftFails: true, fail: "could not add the nft rules"},
		{name: "no usable nft", block: true, useSudo: &off, fail: "nft is not usable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			scriptExit := 0
			if tc.nftFails {
				scriptExit = 1
			}
			sudoLog := fakeBridgeHostNft(t, "coi-open-run", "incusbr0", scriptExit)
			if tc.useSudo != nil && !*tc.useSudo {
				network.SetSudoAllowed(false)
			}

			cfg := config.GetDefaultConfig()
			cfg.Network.Mode = config.NetworkModeOpen
			cfg.Network.BlockMetadataEndpoint = &tc.block
			cfg.Network.UseSudo = tc.useSudo
			nm, err := (&App{cfg: cfg}).applyNetworkIsolation(t.Context(), "coi-open-run", false)
			if tc.fail != "" {
				if err == nil || nm != nil {
					t.Fatalf("err = %v, teardown = %v; want an error and no teardown", err, nm != nil)
				}
				for _, want := range []string{"cannot block the cloud metadata endpoint", tc.fail, "block_metadata_endpoint = false"} {
					if !strings.Contains(err.Error(), want) {
						t.Errorf("error missing %q:\n%v", want, err)
					}
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			data, _ := os.ReadFile(sudoLog)
			reject := strings.Contains(string(data), "ip saddr 10.99.0.5 ip daddr 169.254.0.0/16")
			if reject != tc.reject || (nm != nil) != tc.reject {
				t.Errorf("metadata reject = %v, teardown = %v, want %v; sudo calls:\n%s", reject, nm != nil, tc.reject, data)
			}
		})
	}
}

// Only a container in open mode short-circuits the network setup: a VM always
// goes through the network manager, whose open-mode setup lifts the boot block
// every VM launch installs (without it the guest has no network at all).
func TestOpenSkipsNetworkManager(t *testing.T) {
	for _, tc := range []struct {
		mode config.NetworkMode
		vm   bool
		want bool
	}{
		{config.NetworkModeOpen, false, true},
		{"", false, true},
		{config.NetworkModeOpen, true, false},
		{"", true, false},
		{config.NetworkModeRestricted, false, false},
		{config.NetworkModeRestricted, true, false},
		{config.NetworkModeAllowlist, false, false},
	} {
		if got := openSkipsNetworkManager(tc.mode, tc.vm); got != tc.want {
			t.Errorf("openSkipsNetworkManager(%q, vm=%v) = %v, want %v", tc.mode, tc.vm, got, tc.want)
		}
	}
}
