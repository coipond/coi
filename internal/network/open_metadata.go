package network

import (
	"context"
	"fmt"
	"strings"

	"github.com/coipond/coi/internal/config"
)

// OpenMetadataBlock is coi run's open-mode metadata reject for one container
// (block_metadata_endpoint). coi run pays for it on every command, so it
// does not use SetupForContainer and its Teardown, which cost about 160 ms
// there: it only installs open mode's rules and removes a stale holder's.
type OpenMetadataBlock struct {
	ip   string
	name string
}

// ApplyOpenMetadataBlock installs open mode's rules with the metadata reject
// for containerName. A stale rule or allowlist set of a container that held
// the IP before is removed in the same script. It fails when the reject
// cannot be installed (no usable nft, no IP, nft failed), as SetupForContainer
// does: block_metadata_endpoint is never left unenforced.
func ApplyOpenMetadataBlock(cfg *config.NetworkConfig, containerName string) (*OpenMetadataBlock, error) {
	if !NftUsable(cfg) {
		return nil, metadataNotEnforced(errNftNotUsable)
	}
	ip, err := GetContainerIP(containerName)
	if err != nil {
		return nil, metadataNotEnforced(fmt.Sprintf("could not get the container IP: %v", err))
	}
	// Like coi shell's open mode, a missing bridge only skips the sibling reject.
	bridge, err := containerBridge(containerName)
	if err != nil {
		logWarnf("Warning: could not determine the container's bridge, so a route via the gateway can reach sibling containers: %v", err)
	}
	if err := applyOpenMetadataRules(ip, bridge); err != nil {
		return nil, metadataNotEnforced(fmt.Sprintf("could not add the nft rules: %v", err))
	}
	// As in coi shell's open mode, keep the container from routing into a
	// sibling via the gateway (hairpin.go); a failure only warns.
	if err := ApplyHairpinBlock(containerName, ip); err != nil {
		logWarnf("Warning: %v; a route via the gateway can reach sibling containers", err)
	}
	return &OpenMetadataBlock{ip: ip, name: containerName}, nil
}

// applyOpenMetadataRules makes the coi table hold exactly open mode's rules
// with the metadata reject for ip (and the sibling reject for bridge): one
// listing, then one script unless they are in place.
func applyOpenMetadataRules(ip, bridge string) error {
	listing, err := runNFTCommand("-t", "-a", "list", "table", "ip", "coi")
	if err != nil {
		if !strings.Contains(err.Error(), "No such file or directory") {
			return err
		}
		listing = nil // no table: the output is nft's error
	}
	cmds, inPlace := openMetadataCmds(string(listing), ip, bridge)
	if inPlace {
		return nil
	}
	return runNFTScript(cmds)
}

// openMetadataCmds returns the script that makes the coi table hold exactly
// open mode's rules with the metadata reject for ip, given the table's terse
// listing ("" when there is no table); inPlace means the rules are already
// exactly those (a reused container).
func openMetadataCmds(listing, ip, bridge string) (cmds [][]string, inPlace bool) {
	chains := splitChains(listing)
	forward, hasForward := chains["forward"]
	comment := "coi-" + ip
	rules := parseChainRules(forward, comment)
	input := parseChainRules(chains["input"], comment)
	var sets []string
	for _, name := range []string{staticSetName(ip), dynamicSetName(ip), staticPortSetName(ip), dynamicPortSetName(ip)} {
		if strings.Contains(listing, "set "+name+" ") {
			sets = append(sets, name)
		}
	}
	if len(input) == 0 && len(sets) == 0 && ruleTextsEqual(rules, openModeRuleTexts(ip, bridge, true)) {
		return nil, true
	}
	if listing == "" {
		cmds = append(cmds, []string{"add", "table", "ip", "coi"})
	}
	if !hasForward {
		cmds = append(cmds, addForwardChainCmd("ip"))
	}
	if len(parseChainRules(forward, "coi-base")) == 0 {
		cmds = append(cmds, addBaseRuleCmd())
	}
	cmds = append(cmds, deleteChainRuleCmds("forward", rules)...)
	cmds = append(cmds, deleteChainRuleCmds("input", input)...)
	for _, name := range sets {
		cmds = append(cmds, []string{"delete", "set", "ip", "coi", name})
	}
	return append(cmds, openModeCmds(ip, bridge, true)...), false
}

// splitChains returns each chain's part of a table listing, by chain name.
func splitChains(listing string) map[string]string {
	chains := make(map[string]string)
	var name string
	var b strings.Builder
	flush := func() {
		if name != "" {
			chains[name] = b.String()
		}
		name = ""
		b.Reset()
	}
	for _, line := range strings.Split(listing, "\n") {
		trimmed := strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(trimmed, "chain "):
			flush()
			name = strings.Fields(trimmed)[1]
		case trimmed == "}" && name != "":
			flush()
		case name != "":
			b.WriteString(line + "\n")
		}
	}
	flush()
	return chains
}

// Teardown deletes the container's open-mode rules and its hairpin chain.
func (b *OpenMetadataBlock) Teardown(_ context.Context, _ string) error {
	if b == nil {
		return nil
	}
	if err := RemoveHairpinBlock(b.name); err != nil {
		logWarnf("Warning: failed to remove the hairpin block for %s: %v", b.name, err)
	}
	rules, err := forwardRulesWithComment("coi-" + b.ip)
	if err != nil {
		return err
	}
	return runNFTScript(deleteChainRuleCmds("forward", rules))
}
