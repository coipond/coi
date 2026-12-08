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
//	chain coi-hp-<name> { type filter hook output priority filter; ip saddr <ip> drop }
//
// It goes in for every mode with usable nft, open and learn included: an open
// container would otherwise be the one sending into a restricted sibling.

// hairpinChain is the container's output-hook chain in the bridge coi table.
func hairpinChain(containerName string) string {
	return "coi-hp-" + containerName
}

// hairpinCmds builds the nft commands that create chain, dropping what the
// host sends onto a bridge with source address ip. Pure, for testing.
func hairpinCmds(chain, ip string) [][]string {
	return [][]string{
		{"add", "table", "bridge", "coi"},
		{
			"add", "chain", "bridge", "coi", chain,
			"{", "type", "filter", "hook", "output", "priority", "filter", ";", "policy", "accept", ";", "}",
		},
		{"add", "rule", "bridge", "coi", chain, "ip", "saddr", ip, "counter", "drop", "comment", fmt.Sprintf(`"%s"`, chain)},
	}
}

// hairpinInPlace reports whether a `nft list chain bridge coi <chain>`
// listing already drops ip. Pure, for testing.
func hairpinInPlace(listing, ip string) bool {
	return strings.Contains(listing, "ip saddr "+ip+" ")
}

// ApplyHairpinBlock installs the container's hairpin chain for its address
// ip (see above). A chain for ip is kept; one for another address (a lease
// that changed, a stop that skipped cleanup) is replaced in one transaction.
func ApplyHairpinBlock(containerName, ip string) error {
	if parsed := net.ParseIP(ip); parsed == nil || parsed.To4() == nil {
		return fmt.Errorf("container %s: %q is not an IPv4 address", containerName, ip)
	}
	chain := hairpinChain(containerName)
	var cmds [][]string
	if output, err := runNFTCommand("list", "chain", "bridge", "coi", chain); err == nil {
		if hairpinInPlace(string(output), ip) {
			return nil
		}
		cmds = append(cmds, []string{"delete", "chain", "bridge", "coi", chain})
	}
	if err := runNFTScript(append(cmds, hairpinCmds(chain, ip)...)); err != nil {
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
