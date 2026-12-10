package network

import (
	"fmt"
	"net"
	"strings"
)

// Port isolation (and bridge_isolation.go) stop what the bridge switches
// between ports. They do not stop the routed path: root in a container can
// add a route to a sibling's address via the gateway, so the packet goes up to
// the host, which routes it back out onto the same bridge. That frame leaves
// from the bridge itself, which an isolated port accepts, so it reaches the
// sibling. The sibling's replies go back directly and port isolation drops
// them, so one compromised container gets one-way delivery into any sibling,
// and two compromised containers that both route via the gateway get a full
// channel. The ip coi forward chain cannot tell this apart from LAN traffic
// once allow_local_network_access, block_private_networks = false, or open
// mode accepts the bridge subnet.
//
// The bridge family's output hook sees exactly the frames the host itself
// sends onto a bridge: routed and locally generated packets, never frames the
// bridge switches between ports (whether or not br_netfilter is loaded). A
// routed packet the host sends back onto the bridge still carries the
// container's source address; nothing the host legitimately sends there does.
// Replies to the container, DHCP and DNS from the gateway, and connections an
// Incus network forward masquerades (SNAT runs before this hook) all carry
// another source address. So one rule per container closes the path:
//
//	chain coi-hp-<name> { type filter hook output priority filter;
//	                      ip saddr <ip> meta obrname "<bridge>" drop }
//
// The rule matches the container's own bridge only (meta obrname, the bridge
// the frame leaves through): the host routing the container's packets onto
// ANOTHER Incus bridge is ordinary routing, which the ip coi forward chain
// decides (LAN under allow_local_network_access).
//
// It goes in for every mode with usable nft, open and learn included: an open
// container would otherwise be the one sending into a restricted sibling.

// hairpinChain is the container's output-hook chain in the bridge coi table.
func hairpinChain(containerName string) string {
	return "coi-hp-" + containerName
}

// hairpinCmds builds the nft commands that create chain, dropping what the
// host sends onto bridge with source address ip. Pure, for testing.
func hairpinCmds(chain, ip, bridge string) [][]string {
	return [][]string{
		{"add", "table", "bridge", "coi"},
		{
			"add", "chain", "bridge", "coi", chain,
			"{", "type", "filter", "hook", "output", "priority", "filter", ";", "policy", "accept", ";", "}",
		},
		{
			"add", "rule", "bridge", "coi", chain, "ip", "saddr", ip, "meta", "obrname", fmt.Sprintf(`"%s"`, bridge),
			"counter", "drop", "comment", fmt.Sprintf(`"%s"`, chain),
		},
	}
}

// hairpinInPlace reports whether a `nft list chain bridge coi <chain>`
// listing already drops ip on bridge. Pure, for testing.
func hairpinInPlace(listing, ip, bridge string) bool {
	return strings.Contains(listing, fmt.Sprintf(`ip saddr %s meta obrname "%s" `, ip, bridge))
}

// ApplyHairpinBlock installs the container's hairpin chain for its address
// ip on the bridge its eth0 is attached to (see above).
func ApplyHairpinBlock(containerName, ip string) error {
	bridge, err := containerNetworkName(containerName)
	if err != nil {
		return fmt.Errorf("could not determine the bridge of %s for the hairpin block: %w", containerName, err)
	}
	return applyHairpinBlock(containerName, ip, bridge)
}

// applyHairpinBlock is ApplyHairpinBlock for a known bridge. A chain for ip
// on bridge is kept; any other (a lease that changed, a stop that skipped
// cleanup, another network) is replaced in one transaction.
func applyHairpinBlock(containerName, ip, bridge string) error {
	if parsed := net.ParseIP(ip); parsed == nil || parsed.To4() == nil {
		return fmt.Errorf("container %s: %q is not an IPv4 address", containerName, ip)
	}
	if !hostInterfaceNameRE.MatchString(bridge) {
		return fmt.Errorf("container %s: network %q is not a bridge interface name", containerName, bridge)
	}
	chain := hairpinChain(containerName)
	var cmds [][]string
	if output, err := runNFTCommand("list", "chain", "bridge", "coi", chain); err == nil {
		if hairpinInPlace(string(output), ip, bridge) {
			return nil
		}
		cmds = append(cmds, []string{"delete", "chain", "bridge", "coi", chain})
	}
	if err := runNFTScript(append(cmds, hairpinCmds(chain, ip, bridge)...)); err != nil {
		return fmt.Errorf("failed to install the hairpin block for %s (%s): %w", containerName, ip, err)
	}
	return nil
}

// RemoveHairpinBlock removes the chain ApplyHairpinBlock installed. A missing
// chain (or table) is not an error.
func RemoveHairpinBlock(containerName string) error {
	return deleteBridgeChain(hairpinChain(containerName))
}

// RemoveBridgeChains removes both of the container's bridge coi chains: the
// bridge isolation chain and the hairpin chain. Teardown and cleanup use it.
func RemoveBridgeChains(containerName string) error {
	if err := RemoveBridgeIsolation(containerName); err != nil {
		return err
	}
	return RemoveHairpinBlock(containerName)
}
