package network

import (
	"fmt"
	"regexp"
)

// Containers on one Incus bridge reach each other directly at L2, and
// security.port_isolation on eth0 (container.EnableNICSecurity) stops that.
// It does not stop the routed path: root in a container can add a route to a
// sibling's address via the gateway, so the packet goes up to the host, which
// routes it back out onto the same bridge. Port isolation lets that through
// (the packet now leaves from the bridge's own port), and the forward chain
// accepts it whenever the sender's rules accept the bridge subnet:
// allow_local_network_access, restricted mode with block_private_networks =
// false, open and learn mode. Replies then pass on coi-base's conntrack
// accept, so the receiver's own rules do not protect it.
//
// Ordinary traffic between hosts on one bridge never takes this path, so
// every coi container gets a reject, first among its forward rules, for
// anything forwarded from it back out onto its own bridge. Traffic to other
// networks (the internet, the LAN, other bridges) leaves through another
// interface and is not affected.

// bridgeNameRE is what an Incus bridge (a Linux interface) can be called. It
// is checked before the name goes into an nft rule.
var bridgeNameRE = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,15}$`)

// containerBridge returns the bridge the container's eth0 is attached to.
func containerBridge(containerName string) (string, error) {
	bridge, err := containerNetworkName(containerName)
	if err != nil {
		return "", err
	}
	if !bridgeNameRE.MatchString(bridge) {
		return "", fmt.Errorf("container %s: network %q is not a bridge interface name", containerName, bridge)
	}
	return bridge, nil
}

// siblingRejectMatch is the match of the reject for traffic forwarded back
// out onto bridge.
func siblingRejectMatch(bridge string) []string {
	return []string{"oifname", fmt.Sprintf(`"%s"`, bridge)}
}

// siblingRejectCmds returns the nft commands that reject traffic from ip
// forwarded back out onto bridge: a TCP reset, then a reject for the rest.
// None when bridge is "" (not known).
func siblingRejectCmds(ip, bridge string) [][]string {
	if bridge == "" {
		return nil
	}
	rule := func(verdict ...string) []string {
		args := append([]string{"add", "rule", "ip", "coi", "forward", "ip", "saddr", ip}, siblingRejectMatch(bridge)...)
		args = append(args, verdict...)
		return append(args, "comment", fmt.Sprintf(`"coi-%s"`, ip))
	}
	return [][]string{rule(tcpReset...), rule("reject")}
}

// siblingRejectTexts is how nft lists siblingRejectCmds' rules.
func siblingRejectTexts(ip, bridge string) []string {
	if bridge == "" {
		return nil
	}
	return []string{
		fmt.Sprintf(`ip saddr %s oifname "%s" reject with tcp reset comment "coi-%s"`, ip, bridge, ip),
		fmt.Sprintf(`ip saddr %s oifname "%s" reject comment "coi-%s"`, ip, bridge, ip),
	}
}

// addSiblingReject adds siblingRejectCmds' rules for the manager's container
// (to the open batch, if any). Nothing when the bridge is not known.
func (f *NftManager) addSiblingReject() error {
	if f.bridge == "" {
		return nil
	}
	if err := f.addRuleWithMatch(f.containerIP, "0.0.0.0/0", siblingRejectMatch(f.bridge), "reject"); err != nil {
		return fmt.Errorf("failed to add sibling reject rule: %w", err)
	}
	return nil
}
