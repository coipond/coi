package network

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/coipond/coi/internal/config"
)

// hostInterfaceNameRE is what a Linux interface (the container's host-side
// veth) can be called. It is checked before the name goes into an nft rule.
var hostInterfaceNameRE = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,15}$`)

// security.port_isolation (container.EnableNICSecurity) keeps two ISOLATED
// bridge ports apart: it stops one coi container from reaching another at L2.
// A port without the flag (a container coi did not create, on the same bridge)
// still talks to every isolated port, in both directions, and that traffic is
// switched by the bridge without ever reaching the ip coi forward chain. So a
// restricted or allowlist container could reach a plain Incus container next
// to it, and be reached by it, whatever its egress policy said.
//
// The bridge family's forward hook sees exactly the frames the bridge switches
// from one port to another, and none of those delivered to the host (bridge
// input) or sent by it (bridge output): DHCP, DNS to the bridge resolver,
// routed egress through the gateway and ARP for the gateway are untouched. A
// per-container chain there drops every frame switched from or to the
// container's veth, whatever the other port is.

// bridgeIsolationChain is the container's chain in the bridge coi table.
func bridgeIsolationChain(containerName string) string {
	return "coi-iso-" + containerName
}

// bridgeIsolationCmds builds the nft commands that create chain, dropping
// frames the bridge switches from or to vethName. Pure, for testing.
func bridgeIsolationCmds(chain, vethName string) [][]string {
	comment := []string{"comment", fmt.Sprintf(`"%s"`, chain)}
	rule := func(match ...string) []string {
		return append(append([]string{"add", "rule", "bridge", "coi", chain}, match...), comment...)
	}
	return [][]string{
		{"add", "table", "bridge", "coi"},
		{
			"add", "chain", "bridge", "coi", chain,
			"{", "type", "filter", "hook", "forward", "priority", "filter", ";", "policy", "accept", ";", "}",
		},
		rule("iifname", fmt.Sprintf(`"%s"`, vethName), "counter", "drop"),
		rule("oifname", fmt.Sprintf(`"%s"`, vethName), "counter", "drop"),
	}
}

// bridgeIsolationInPlace reports whether a `nft list chain bridge coi <chain>`
// listing already drops vethName's frames both ways. Pure, for testing.
func bridgeIsolationInPlace(listing, vethName string) bool {
	return strings.Contains(listing, fmt.Sprintf(`iifname "%s"`, vethName)) &&
		strings.Contains(listing, fmt.Sprintf(`oifname "%s"`, vethName))
}

// ApplyBridgeIsolation installs the container's bridge isolation chain (see
// above). Incus gives the container a new veth on every start: a chain for
// the current veth is kept, any other (a stop that skipped cleanup) is
// replaced in one transaction.
func ApplyBridgeIsolation(containerName string) error {
	if !NftInstalled() {
		return fmt.Errorf("nft not installed, bridge isolation skipped")
	}
	vethName, err := GetContainerVethName(containerName)
	if err != nil {
		return fmt.Errorf("could not resolve veth for bridge isolation on %s: %w", containerName, err)
	}
	if vethName == "" {
		return fmt.Errorf("could not resolve veth for bridge isolation on %s: no host-side veth", containerName)
	}
	return applyBridgeIsolation(containerName, vethName)
}

// applyBridgeIsolation is ApplyBridgeIsolation for a known veth.
func applyBridgeIsolation(containerName, vethName string) error {
	if !hostInterfaceNameRE.MatchString(vethName) {
		return fmt.Errorf("container %s: veth %q is not an interface name", containerName, vethName)
	}
	chain := bridgeIsolationChain(containerName)
	var cmds [][]string
	if output, err := runNFTCommand("list", "chain", "bridge", "coi", chain); err == nil {
		if bridgeIsolationInPlace(string(output), vethName) {
			return nil
		}
		cmds = append(cmds, []string{"delete", "chain", "bridge", "coi", chain})
	}
	if err := runNFTScript(append(cmds, bridgeIsolationCmds(chain, vethName)...)); err != nil {
		return fmt.Errorf("failed to install bridge isolation for %s (veth %s): %w", containerName, vethName, err)
	}
	return nil
}

// BootBlockRequired reports whether a launch must install the boot block and
// fail when it cannot: every restricted/allowlist launch, and EVERY VM launch
// whatever the mode. A VM in open mode still gets the block: the metadata
// block that open mode installs is IP-keyed and lands only once the guest has
// its lease, so a startup job in the guest would otherwise reach the metadata
// endpoint in that window. A container in open mode opts into unrestricted
// egress and gets none.
func BootBlockRequired(mode config.NetworkMode, vm bool) bool {
	return vm || (mode != "" && !mode.IsOpen())
}

// ApplyBootIsolation installs the boot block (ApplyBootBlockRule) and, in
// restricted and allowlist mode, the bridge isolation chain with it. The boot
// block is a netdev ingress chain on the veth, so it only stops what the
// container sends: without the bridge chain this early, a container on the
// bridge without port isolation could reach the container's services until
// mode setup installed it. Mode setup applies the chain again, which keeps
// the one in place. Open mode gets no chain (and removes a stale one at
// setup).
func ApplyBootIsolation(containerName string, mode config.NetworkMode) error {
	if err := ApplyBootBlockRule(containerName); err != nil {
		return err
	}
	if mode.IsOpen() || !SudoEnabled() {
		return nil
	}
	return ApplyBridgeIsolation(containerName)
}

// RemoveBridgeIsolation removes the chain ApplyBridgeIsolation installed. A
// missing chain (or table) is not an error.
func RemoveBridgeIsolation(containerName string) error {
	return deleteBridgeChain(bridgeIsolationChain(containerName))
}

// deleteBridgeChain deletes chain from the bridge coi table. A missing chain
// (or table) is not an error.
func deleteBridgeChain(chain string) error {
	if !SudoEnabled() {
		return nil
	}
	_, err := runNFTCommand("delete", "chain", "bridge", "coi", chain)
	if err != nil && strings.Contains(err.Error(), "No such file or directory") {
		return nil
	}
	return err
}

// parseBridgeIsolationContainers extracts the container names of the
// coi-iso-<name> and coi-hp-<name> (hairpin.go) chains in `nft list table
// bridge coi` output. Pure, for testing.
func parseBridgeIsolationContainers(output string) []string {
	var names []string
	seen := make(map[string]bool)
	for _, line := range strings.Split(output, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 || fields[0] != "chain" {
			continue
		}
		chain := strings.Trim(fields[1], `"`)
		for _, prefix := range []string{"coi-iso-", "coi-hp-"} {
			if name, ok := strings.CutPrefix(chain, prefix); ok && name != "" && !seen[name] {
				seen[name] = true
				names = append(names, name)
			}
		}
	}
	return names
}
