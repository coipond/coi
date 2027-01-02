package cli

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/network"
)

// coiForwardChain is an `nft -j list chain ip coi forward` listing with the
// restricted-mode private-range reject for the fake container's own address
// 10.99.0.5.
const coiForwardChain = `{"nftables": [{"chain": {"family": "ip", "table": "coi", "name": "forward", "handle": 1}}, {"rule": {"family": "ip", "table": "coi", "chain": "forward", "handle": 2, "comment": "coi-10.99.0.5", "expr": [{"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "saddr"}}, "right": "10.99.0.5"}}, {"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "daddr"}}, "right": {"prefix": {"addr": "10.0.0.0", "len": 8}}}}, {"reject": {"type": "icmp", "expr": "port-unreachable"}}]}}]}`

// fakeBridgeHost puts fake `incus`, `sudo` and `iptables` on PATH: running
// container c has an IPv4 address on network, the default profile is on
// incusbr0, the FORWARD policy is DROP and coi's rules are missing. Returns the
// sudo log.
func fakeBridgeHost(t *testing.T, c, net string) string {
	t.Helper()
	return fakeBridgeHostNft(t, c, net, 0)
}

// fakeBridgeHostNft is fakeBridgeHost whose `nft -f -` records its script in
// the sudo log and exits with scriptExit, and whose
// `nft -j list chain ip coi forward` answers coiForwardChain; the input chain
// is reported missing, so permit checks keep the forward verdict.
func fakeBridgeHostNft(t *testing.T, c, net string, scriptExit int) string {
	t.Helper()
	dir := t.TempDir()
	sudoLog := filepath.Join(dir, "sudo.log")
	scripts := map[string]string{
		"incus": fmt.Sprintf(`#!/bin/sh
case "$*" in
  *"query /1.0/instances/%[1]s?"*) echo '{"name":"%[1]s","expanded_devices":{"eth0":{"type":"nic","network":"%[2]s"}},"state":{"network":{"eth0":{"host_name":"veth%[1]s","addresses":[{"family":"inet","address":"10.99.0.5"}]}}}}' ;;
  *"profile device show default"*) printf 'eth0:\n  network: incusbr0\n' ;;
  *"network show"*) printf 'config:\n  ipv4.address: 10.99.0.1/24\n' ;;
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
  "nft -j list chain ip coi forward") echo '%[3]s' ;;
  "nft -j list chain ip coi input") echo "Error: No such file or directory (cannot find specified path)" >&2; exit 1 ;;
esac
exit 0
`, sudoLog, scriptExit, coiForwardChain),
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

// coi run's launch phase ensures the default profile's bridge before the
// container is launched: a fresh container gets its IP via DHCP there. The
// phase then fails on the fake's RUNNING container — the ensure runs first.
func TestLaunchContainerRunPhase_DefaultBridge(t *testing.T) {
	sudoLog := fakeBridgeHost(t, "coi-br-launch", "incusbr0")
	cfg := config.GetDefaultConfig()
	cfg.Network.Mode = config.NetworkModeOpen
	cfg.Security.DisableProtection = true
	cfg.Limits = config.LimitsConfig{}
	a := &App{cfg: cfg}
	s := &runState{absWorkspace: t.TempDir(), containerName: "coi-br-launch", img: "coi-default", slot: 1}
	stderr := captureOutput(t, &os.Stderr, func() {
		_, _ = a.launchContainerRunPhase(s).Run(context.Background())
	})
	const want = "Added iptables FORWARD rules for incusbr0 (was missing — containers could not get IPs)"
	notice, launch := strings.Index(stderr, want), strings.Index(stderr, "Launching container")
	if notice < 0 || launch < 0 || notice > launch {
		t.Errorf("the bridge notice must reach stderr before the container launch; stderr:\n%s", stderr)
	}
	assertBridgeRules(t, sudoLog, "incusbr0")
}

// coi run adds the FORWARD rules for the network the container is on and
// reports the notice on stderr.
func TestApplyNetworkIsolation_ContainerBridge(t *testing.T) {
	sudoLog := fakeBridgeHost(t, "coi-br-3", "coinetrun")
	stderr := captureOutput(t, &os.Stderr, func() {
		_, _ = restrictedApp().applyNetworkIsolation(t.Context(), "coi-br-3")
	})
	const want = "Added iptables FORWARD rules for coinetrun\n"
	if !strings.Contains(stderr, want) {
		t.Errorf("want the added-rules notice on stderr; stderr:\n%s", stderr)
	}
	assertBridgeRules(t, sudoLog, "coinetrun")
}

// coi container start/launch add them too.
func TestIsolateStartedContainer_ContainerBridge(t *testing.T) {
	sudoLog := fakeBridgeHost(t, "coi-br-4", "coinetstart")
	cmd := &cobra.Command{}
	cmd.SetContext(t.Context())
	stderr := captureOutput(t, &os.Stderr, func() {
		_ = restrictedApp().isolateStartedContainer(cmd, "coi-br-4", false)
	})
	const want = "Added iptables FORWARD rules for coinetstart\n"
	if !strings.Contains(stderr, want) {
		t.Errorf("want the added-rules notice on stderr; stderr:\n%s", stderr)
	}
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
			nm, err := (&App{cfg: cfg}).applyNetworkIsolation(t.Context(), "coi-open-run")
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
