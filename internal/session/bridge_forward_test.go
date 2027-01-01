package session

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/container"
	"github.com/coipond/coi/internal/logger"
	"github.com/coipond/coi/internal/network"
)

// fakeBridgeHost puts fake `incus`, `sudo` and `iptables` on PATH: container
// c has an IPv4 address on network and the eth0 anti-spoofing keys, the
// default profile is on incusbr0, the FORWARD policy is DROP and coi's rules
// are missing. Returns the sudo log.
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
  *"query /1.0/instances/%[1]s?"*) echo '{"name":"%[1]s","expanded_devices":{"eth0":{"type":"nic","network":"%[2]s"}},"state":{"network":{"eth0":{"host_name":"veth%[1]s","addresses":[{"family":"inet","address":"10.99.0.5"}]}}}}' ;;
  *"profile device show default"*) printf 'eth0:\n  network: incusbr0\n' ;;
  *"network show"*) printf 'config:\n  ipv4.address: 10.99.0.1/24\n' ;;
  *"config show --expanded %[1]s") printf 'devices:\n  eth0:\n    security.ipv4_filtering: "true"\n    security.mac_filtering: "true"\n    security.port_isolation: "true"\n' ;;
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

// coi shell's prepare phase ensures the default profile's bridge before any
// container starts: a fresh container gets its IP via DHCP there.
func TestPhaseEnsureBridge_DefaultBridge(t *testing.T) {
	sudoLog := fakeBridgeHost(t, "coi-br-prep", "incusbr0")
	var logged []string
	st := &setupState{opts: SetupOptions{Logger: func(msg string) { logged = append(logged, msg) }}}
	if _, err := st.phaseEnsureBridge(context.Background()); err != nil {
		t.Fatal(err)
	}
	const want = "Added iptables FORWARD rules for incusbr0 (was missing — containers could not get IPs)"
	if len(logged) != 1 || logged[0] != want {
		t.Errorf("want %q, logged %q", want, logged)
	}
	assertBridgeRules(t, sudoLog, "incusbr0")
}

// The bridge ensure must run before the container is created and started:
// without the FORWARD rules a fresh container never gets an IP.
func TestSetupPhases_BridgeBeforeContainer(t *testing.T) {
	st := &setupState{}
	pos := map[string]int{}
	for i, p := range st.phases() {
		pos[p.Name()] = i
	}
	bridge, ok := pos["ensure-bridge"]
	if !ok {
		t.Fatal("Setup must run the ensure-bridge phase")
	}
	if bridge > pos["create-container"] || bridge > pos["container-up"] {
		t.Error("ensure-bridge must run before create-container and container-up")
	}
}

// coi shell adds the FORWARD rules for the network a reused container is on
// and reports the notice through the setup logger.
func TestPhaseSetupNetwork_ContainerBridge(t *testing.T) {
	sudoLog := fakeBridgeHost(t, "coi-br-1", "coinetshell")
	var logged []string
	st := &setupState{
		opts: SetupOptions{
			Logger:  func(msg string) { logged = append(logged, msg) },
			Network: NetworkOptions{Config: &config.NetworkConfig{Mode: config.NetworkModeRestricted}},
		},
		result: &SetupResult{ContainerName: "coi-br-1", Logger: logger.NewDiscard()},
	}
	_, _ = st.phaseSetupNetwork(context.Background())
	const want = "Added iptables FORWARD rules for coinetshell"
	if !slices.Contains(logged, want) {
		t.Errorf("want %q in the setup log, logged %q", want, logged)
	}
	assertBridgeRules(t, sudoLog, "coinetshell")
}

// stopRecorder is a container manager that records Stop.
type stopRecorder struct {
	container.ContainerManager
	stopped bool
}

func (r *stopRecorder) Stop(bool) error {
	r.stopped = true
	return nil
}

// coi shell stops the container when open mode cannot enforce
// block_metadata_endpoint (no usable nft, or the nft rules fail), and returns
// the reason. A restricted-mode failure keeps the container, held by its boot
// block.
func TestPhaseSetupNetwork_OpenMetadataNotEnforced(t *testing.T) {
	on, off := true, false
	for _, tc := range []struct {
		name     string
		mode     config.NetworkMode
		useSudo  *bool
		nftFails bool
		noNft    bool // sudo works, nft is not installed
		why      string
		stopped  bool
	}{
		{name: "open, no usable nft", mode: config.NetworkModeOpen, useSudo: &off, why: "nft is not usable", stopped: true},
		{name: "open, nft not installed", mode: config.NetworkModeOpen, noNft: true, why: "nft is not usable", stopped: true},
		{name: "open, nft rules fail", mode: config.NetworkModeOpen, nftFails: true, why: "could not add the nft rules", stopped: true},
		{name: "restricted, no usable nft", mode: config.NetworkModeRestricted, useSudo: &off, why: "nft is not available"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			scriptExit := 0
			if tc.nftFails {
				scriptExit = 1
			}
			sudoLog := fakeBridgeHostNft(t, "coi-open-shell", "incusbr0", scriptExit)
			if tc.noNft {
				dir := t.TempDir()
				if err := os.WriteFile(filepath.Join(dir, "sudo"), []byte("#!/bin/sh\necho \"sudo: nft: command not found\" >&2\nexit 1\n"), 0o700); err != nil {
					t.Fatal(err)
				}
				t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
			}
			mgr := &stopRecorder{}
			var logged []string
			st := &setupState{
				opts: SetupOptions{
					Logger: func(msg string) { logged = append(logged, msg) },
					Network: NetworkOptions{Config: &config.NetworkConfig{
						Mode: tc.mode, BlockMetadataEndpoint: &on, UseSudo: tc.useSudo,
					}},
				},
				result: &SetupResult{ContainerName: "coi-open-shell", Manager: mgr, Logger: logger.NewDiscard()},
			}
			_, err := st.phaseSetupNetwork(context.Background())
			if err == nil || !strings.Contains(err.Error(), tc.why) {
				t.Fatalf("err = %v, want it to contain %q", err, tc.why)
			}
			if mgr.stopped != tc.stopped {
				t.Errorf("container stopped = %v, want %v", mgr.stopped, tc.stopped)
			}
			if tc.stopped && !strings.Contains(err.Error(), "container stopped") {
				t.Errorf("error does not say the container was stopped: %v", err)
			}
			if tc.noNft && len(logged) > 0 {
				t.Errorf("no boot block went in, want no warning; logged %q", logged)
			}
			calls, _ := os.ReadFile(sudoLog)
			removed := strings.Contains(string(calls), "coi-boot-coi-open-shell")
			if wantRemoved := tc.nftFails; removed != wantRemoved {
				t.Errorf("boot block removed = %v, want %v; sudo calls:\n%s", removed, wantRemoved, calls)
			}
		})
	}
}

func TestConfigureContainer_ContainerBridge(t *testing.T) {
	sudoLog := fakeBridgeHost(t, "coi-br-2", "coinetconfigure")
	var logged []string
	_, _ = ConfigureContainer(context.Background(), ConfigureOptions{
		ContainerName: "coi-br-2",
		NetworkConfig: &config.NetworkConfig{Mode: config.NetworkModeRestricted},
		Logger:        func(msg string) { logged = append(logged, msg) },
	})
	const want = "Added iptables FORWARD rules for coinetconfigure"
	if !slices.Contains(logged, want) {
		t.Errorf("want %q in the configure log, logged %q", want, logged)
	}
	assertBridgeRules(t, sudoLog, "coinetconfigure")
}
