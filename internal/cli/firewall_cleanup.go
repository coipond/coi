package cli

import (
	"fmt"
	"os"

	"github.com/coipond/coi/internal/container"
	"github.com/coipond/coi/internal/network"
)

// stateAndFirewallIP reads a container's state with one incus call and returns
// it with the IP its firewall rules are keyed by (empty without nft). Only a
// running container without a reported lease is polled for one: a stopped
// container never reports an IP, and polling it cost ~3s per removal.
func stateAndFirewallIP(mgr *container.Manager) (container.InstanceState, string, error) {
	state, err := mgr.State()
	if err != nil || !network.NftAvailable() {
		return state, "", err
	}
	if !state.Running || state.IPv4 != "" {
		return state, state.IPv4, nil
	}
	ip, _ := network.GetContainerIPFast(mgr.ContainerName)
	return state, ip, nil
}

// cleanupContainerFirewall removes every host-side firewall artefact for one
// container: the IP-keyed rule bundle + sets, the IP-keyed monitoring LOG
// rules, and the NAME-keyed IPv6 egress block (removable even when the IP was
// unresolvable — leaked entirely by kill/shutdown before #696). Shared by
// coi kill and coi shutdown so the two reap paths cannot drift again; the
// session teardown in internal/network/manager.go performs the same steps for
// in-session exits.
func cleanupContainerFirewall(name, containerIP string) {
	if containerIP != "" {
		if err := cleanupNftRulesForIP(containerIP); err != nil {
			fmt.Fprintf(os.Stderr, "  Warning: Failed to cleanup nft rules: %v\n", err)
		}
		if err := cleanupNftMonitoringRulesForIP(containerIP); err != nil {
			fmt.Fprintf(os.Stderr, "  Warning: Failed to cleanup NFT monitoring rules: %v\n", err)
		}
	}
	if network.NftAvailable() {
		if err := network.RemoveIPv6BlockForContainer(name); err != nil {
			fmt.Fprintf(os.Stderr, "  Warning: Failed to cleanup IPv6 block rule: %v\n", err)
		}
		// A boot block outlives a setup that failed or was interrupted.
		if err := network.RemoveBootBlockRule(name); err != nil {
			fmt.Fprintf(os.Stderr, "  Warning: Failed to cleanup boot block rule: %v\n", err)
		}
		if err := network.RemoveBridgeIsolation(name); err != nil {
			fmt.Fprintf(os.Stderr, "  Warning: Failed to cleanup bridge isolation: %v\n", err)
		}
	}
}
