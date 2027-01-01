// Package network manages container network isolation: firewall rules for the
// restricted, open and allowlist modes, domain resolution and IP caching, and
// per-container /etc/hosts entries.
package network

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/container"
	"github.com/coipond/coi/internal/logger"
	"github.com/coipond/coi/internal/policyaudit"
)

// errNftNotAvailable is the user-facing error when nft is unavailable
const errNftNotAvailable = `nft is not available or passwordless sudo is not configured

Network isolation in restricted/allowlist modes requires nftables (nft).

To fix this:
  1. Install nftables: sudo apt install nftables
  2. Configure passwordless sudo for nft (validated with visudo):
     coi health --fix

Alternatively, run with unrestricted network access by setting open mode in
trusted config (~/.coi/config.toml, or a profile under ~/.coi/profiles; a
workspace .coi/config.toml cannot turn isolation off):

  [network]
  mode = "open"
  block_metadata_endpoint = false

Open mode blocks the cloud metadata endpoint with nft too, so without nft it
also needs block_metadata_endpoint = false.

If you have deliberately declined passwordless sudo (use_sudo = false), note
that restricted/allowlist modes cannot be enforced without it — use open mode.`

// errMetadataNotEnforced is the user-facing error when open mode cannot
// install the metadata reject of block_metadata_endpoint; %s says why.
const errMetadataNotEnforced = `cannot block the cloud metadata endpoint (169.254.0.0/16) in open mode: %s

block_metadata_endpoint = true (the default) needs nftables (nft) with
passwordless sudo, also in open mode, so coi refuses to continue without it.

To fix this:
  1. Install nftables: sudo apt install nftables
  2. Configure passwordless sudo for nft (validated with visudo):
     coi health --fix
  3. Do not set use_sudo = false

Alternatively, allow the metadata endpoint in trusted config
(~/.coi/config.toml, or a profile under ~/.coi/profiles; a workspace
.coi/config.toml cannot turn the block off):

  [network]
  block_metadata_endpoint = false`

// errNftNotUsable is the errMetadataNotEnforced reason when NftUsable is false.
const errNftNotUsable = "nft is not usable (not installed, no passwordless sudo for it, or use_sudo = false)"

// metadataNotEnforced returns errMetadataNotEnforced with why.
func metadataNotEnforced(why string) error {
	return fmt.Errorf(errMetadataNotEnforced, why)
}

// Manager provides high-level network isolation management for containers
type Manager struct {
	config        *config.NetworkConfig
	nft           nftRuler
	resolver      *Resolver
	cacheManager  *CacheManager
	containerName string
	containerIP   string
	logger        *logger.SessionLogger

	// iptables fallback (when FORWARD DROP is set and bridge rules are missing)
	iptablesBridgeName string

	// Allowlist mode: the compiled policy. Its hostnames are resolved once and the
	// answers written to both the firewall and the container's /etc/hosts.
	policy *AllowPolicy

	// Refresher lifecycle (for allowlist mode)
	refreshCtx    context.Context
	refreshCancel context.CancelFunc

	// hostAddrWarned holds resolved allowlist addresses that are host
	// addresses, already warned about (see warnResolvedHostAddrs).
	hostAddrWarned map[string]bool

	// resolvedHostWarnings holds the host-address warnings produced while
	// resolving the allowlist during setup, for the caller to show (see
	// ResolvedHostWarnings). Written only on the setup goroutine.
	resolvedHostWarnings []string

	// metadataBlocked: open mode's metadata reject is in place.
	metadataBlocked bool
}

// NewManager creates a new network manager with the specified configuration
func NewManager(cfg *config.NetworkConfig, log *logger.SessionLogger) *Manager {
	// Route the package's resolver/nft diagnostics (which log via the package
	// logger, including from package-level helpers and the background refresher)
	// to this Manager's logger. This makes the caller's choice authoritative: a
	// discard logger (coi run / ConfigureContainer) actually silences network
	// output instead of falling back to stderr, and a session file logger keeps
	// it off the tmux terminal — issue #372. session.Setup also calls SetLogger
	// earlier to cover the pre-Manager boot rules; that is the same logger, so
	// the two stay consistent.
	SetLogger(log)
	cfg.ApplyModeNone()

	return &Manager{
		config:       cfg,
		cacheManager: defaultCacheManager(),
		logger:       log,
	}
}

// SetupForContainer configures network isolation for a container.
// It always removes the temporary boot-block rule installed by ApplyBootBlockRule
// once proper isolation rules are in place (or, for open mode, unconditionally —
// the user has opted into unrestricted access). On error in restricted/allowlist
// mode the boot block is intentionally left in place so the container stays
// blocked until the caller tears everything down.
// The applied policy is recorded in the container's audit log.
func (m *Manager) SetupForContainer(ctx context.Context, containerName string) error {
	if err := m.setupForContainer(ctx, containerName); err != nil {
		return err
	}
	RecordPolicy(func(msg string) { m.logger.Errorf("%s", msg) }, containerName, m.config, m.metadataBlocked)
	return nil
}

// setupForContainer applies the rules of SetupForContainer.
func (m *Manager) setupForContainer(ctx context.Context, containerName string) error {
	m.containerName = containerName
	if err := ClearRuntimeHostPorts(containerName); err != nil {
		return err
	}

	// Handle different network modes
	switch m.config.Mode {
	case config.NetworkModeOpen, config.NetworkModeLearn:
		blockMetadata := config.BoolVal(m.config.BlockMetadataEndpoint)
		if blockMetadata {
			m.logger.Println("Network mode: open (only cloud metadata endpoints blocked)")
		} else {
			m.logger.Println("Network mode: open (no restrictions)")
		}
		nftUsable, _, err := m.applyOpenConnectivity(containerName)
		if err != nil {
			return err
		}
		// A restricted or allowlist session of this container that ended
		// without teardown, or the boot block, can leave a bridge isolation
		// chain on the current veth; open mode does not isolate.
		if nftUsable {
			if err := RemoveBridgeIsolation(containerName); err != nil {
				m.logger.Errorf("Warning: could not remove the bridge isolation chain: %v", err)
			}
		}
		// Open mode lifts the boot block: the errors above that do not return
		// are non-fatal, as the user has opted into unrestricted network
		// access. The metadata block's errors return with the boot block in
		// place.
		if err := m.applyUserHosts(containerName); err != nil {
			return err
		}
		m.removeBootBlock(containerName)
		return nil

	case config.NetworkModeRestricted:
		if err := m.setupRestricted(ctx, containerName); err != nil {
			return err // boot block stays: container remains isolated on error
		}

	case config.NetworkModeAllowlist, config.NetworkModeNone:
		if err := m.setupAllowlist(ctx, containerName); err != nil {
			return err // boot block stays: container remains isolated on error
		}

	default:
		return fmt.Errorf("unknown network mode: %s", m.config.Mode)
	}

	// Restricted or allowlist rules are now in place — lift the boot block.
	if err := m.applyUserHosts(containerName); err != nil {
		return err
	}
	m.removeBootBlock(containerName)
	return nil
}

// policyDecision describes the network policy applied for cfg: the blocks
// the rules enforce, not the raw config values. metadataBlocked says whether
// open mode's metadata reject went in.
func policyDecision(cfg *config.NetworkConfig, metadataBlocked bool) policyaudit.Decision {
	localAccess := config.BoolVal(cfg.AllowLocalNetworkAccess)
	n := &policyaudit.Network{
		Mode:                    cfg.Mode,
		AllowedPorts:            cfg.AllowedPorts,
		AllowLocalNetworkAccess: localAccess,
		AllowHostAccess:         config.BoolVal(cfg.AllowHostAccess),
		BlockMetadataEndpoint:   config.BoolVal(cfg.BlockMetadataEndpoint),
	}
	var reason string
	switch cfg.Mode {
	case config.NetworkModeRestricted:
		n.BlockPrivateNetworks = !localAccess && config.BoolVal(cfg.BlockPrivateNetworks)
		reason = "restricted mode: public internet allowed, blocked ranges rejected"
	case config.NetworkModeAllowlist, config.NetworkModeNone:
		// allowlistPrivateCIDRs: the private ranges and metadataCIDR are
		// rejected unless allow_local_network_access, metadataCIDR also under
		// block_metadata_endpoint.
		n.AllowedDomains = cfg.AllowedDomains
		n.BlockPrivateNetworks = !localAccess
		n.BlockMetadataEndpoint = n.BlockMetadataEndpoint || !localAccess
		reason = "allowlist mode: only allowed_domains reachable"
		if cfg.Mode == config.NetworkModeNone {
			reason = "none mode: no outbound network"
		}
	default:
		// Open mode (or no mode set) blocks no range and no host service, and
		// metadata only when its nft rule went in.
		n.AllowedPorts = nil
		n.AllowLocalNetworkAccess = true
		n.AllowHostAccess = true
		n.BlockMetadataEndpoint = metadataBlocked
		reason = "open mode: no restrictions"
		if metadataBlocked {
			reason = "open mode: only cloud metadata endpoints blocked"
		}
	}
	return policyaudit.Decision{
		Point:    policyaudit.PointNetworkPolicy,
		Action:   policyaudit.ActionApplied,
		Title:    "Network policy applied",
		Reason:   reason,
		Resource: string(n.Mode),
		Network:  n,
	}
}

// RecordPolicy writes the network policy applied for cfg to containerName's
// audit log, passing a failed write to warn. metadataBlocked says whether
// open mode's metadata reject is in place; other modes ignore it.
func RecordPolicy(warn func(string), containerName string, cfg *config.NetworkConfig, metadataBlocked bool) {
	policyaudit.WriteOrWarn(warn, containerName, policyDecision(cfg, metadataBlocked))
}

// applyUserHosts reconciles the container's user-hosts block with the
// configured [[network.hosts]] entries: it writes them and makes them
// reachable under the active mode, or — when none are configured — reconciles
// a block a previous session may have left (see clearRuntimeUserHosts).
// Fatal on failure and run BEFORE the boot block is lifted, so a bad host
// entry fails the session closed rather than leaving a half-applied firewall
// rule.
func (m *Manager) applyUserHosts(containerName string) error {
	if err := ApplyUserHosts(containerName, m.config.Mode, config.BoolVal(m.config.AllowLocalNetworkAccess),
		config.BoolVal(m.config.AllowHostAccess), m.config.Hosts, m.config.AllowedPorts); err != nil {
		return fmt.Errorf("failed to apply [[network.hosts]]: %w", err)
	}
	if len(m.config.Hosts) > 0 {
		m.logger.Printf("Applied %d configured host entr(y/ies) to /etc/hosts", len(m.config.Hosts))
	}
	return nil
}

// removeBootBlock removes the temporary boot-block nft rule for containerName,
// logging a warning if removal fails (non-fatal).
func (m *Manager) removeBootBlock(containerName string) {
	if err := RemoveBootBlockRule(containerName); err != nil {
		m.logger.Errorf("Warning: failed to remove boot block rule for %s: %v", containerName, err)
	}
}

// purgeStaleRulesForIP removes any coi-<IP> rules left in the forward chain by a
// previous container that held this IP. Incus DHCP recycles leases, so a new
// container frequently reuses a prior one's address; if that prior container did
// not tear down cleanly (kill -9, OOM, host crash, or a teardown that could not
// resolve the already-deleted container's IP), its IP-keyed rules are orphaned.
// Because the forward chain is evaluated first-match-wins, an inherited blanket
// ACCEPT would let a restricted/allowlist successor bypass its filter entirely.
// Reset-then-apply: purge the IP's rules before installing this container's
// policy. Best-effort — deleteNFTRulesByComment retries internally and the rule
// comment is matched exactly, so coi-base and coi-boot-<name> are never touched.
func (m *Manager) purgeStaleRulesForIP(containerIP string) {
	if containerIP == "" {
		return
	}
	if err := DeleteCOIFilterRulesForIP(containerIP); err != nil {
		m.logger.Errorf("Warning: failed to purge stale nft rules for %s: %v", containerIP, err)
	}
}

// chainRule is one rule of an `nft -a list chain` listing of an ip coi
// chain: its handle and its text without the trailing "# handle N".
type chainRule struct{ handle, text string }

// forwardRulesWithComment lists the forward-chain rules carrying comment, in
// one nft call. A missing chain holds no rules.
func forwardRulesWithComment(comment string) ([]chainRule, error) {
	output, err := runNFTCommand("-a", "list", "chain", "ip", "coi", "forward")
	if err != nil {
		msg := err.Error()
		if strings.Contains(msg, "No such file or directory") {
			return nil, nil
		}
		return nil, err
	}
	return parseChainRules(string(output), comment), nil
}

// parseChainRules picks the rules carrying comment out of an `nft -a list`
// listing of one chain.
func parseChainRules(listing, comment string) []chainRule {
	var rules []chainRule
	want := fmt.Sprintf(`comment "%s"`, comment)
	for _, line := range strings.Split(listing, "\n") {
		if !strings.Contains(line, want) {
			continue
		}
		h := extractNFTHandle(line)
		if h == "" {
			continue
		}
		text := line
		if i := strings.LastIndex(text, " # handle "); i >= 0 {
			text = text[:i]
		}
		rules = append(rules, chainRule{handle: h, text: strings.TrimSpace(text)})
	}
	return rules
}

// openModeRuleText is how nft lists the open-mode accept rule.
func openModeRuleText(ip string) string {
	return fmt.Sprintf(`ip saddr %s accept comment "coi-%s"`, ip, ip)
}

// openModeCmds returns the nft commands for open mode's rules for ip: under
// block_metadata_endpoint a metadataCIDR reject, then the accept.
func openModeCmds(ip string, blockMetadata bool) [][]string {
	comment := []string{"comment", fmt.Sprintf(`"coi-%s"`, ip)}
	rule := func(match ...string) []string {
		return append(append([]string{"add", "rule", "ip", "coi", "forward", "ip", "saddr", ip}, match...), comment...)
	}
	var cmds [][]string
	if blockMetadata {
		cmds = append(cmds,
			rule(append([]string{"ip", "daddr", metadataCIDR}, tcpReset...)...),
			rule("ip", "daddr", metadataCIDR, "reject"))
	}
	return append(cmds, rule("accept"))
}

// openModeRuleTexts is how nft lists openModeCmds' rules.
func openModeRuleTexts(ip string, blockMetadata bool) []string {
	var texts []string
	if blockMetadata {
		texts = append(texts,
			fmt.Sprintf(`ip saddr %s ip daddr %s reject with tcp reset comment "coi-%s"`, ip, metadataCIDR, ip),
			fmt.Sprintf(`ip saddr %s ip daddr %s reject comment "coi-%s"`, ip, metadataCIDR, ip))
	}
	return append(texts, openModeRuleText(ip))
}

// applyOpenRules installs open mode's rules for ip (openModeCmds). A reused
// container whose rules are already exactly those is left untouched; anything
// else is replaced in one transaction.
func (m *Manager) applyOpenRules(ip string) error {
	if err := EnsureBaseRules(); err != nil {
		m.logger.Errorf("Warning: failed to ensure base rules: %v", err)
	}
	blockMetadata := config.BoolVal(m.config.BlockMetadataEndpoint)
	openCmds, openTexts := openModeCmds(ip, blockMetadata), openModeRuleTexts(ip, blockMetadata)
	learn := m.config.Mode == config.NetworkModeLearn
	if learn {
		openCmds, openTexts = withLearnCmds(openCmds, ip), withLearnText(openTexts, ip)
	}
	rules, err := forwardRulesWithComment("coi-" + ip)
	if err == nil && ruleTextsEqual(rules, openTexts) {
		if learn {
			// A reused container: this session learns from an empty set.
			if _, err := runNFTCommand("flush", "set", "ip", "coi", learnSetName(ip)); err != nil {
				m.logger.Errorf("Warning: could not clear the learn mode set: %v", err)
			}
			return nil
		}
		m.purgeStaleSideStateForIP(ip)
		return nil // already in place (a reused container): nothing to do
	}
	if len(rules) > 0 && m.containerName != "" {
		// Another mode's rules: a running container from an earlier session,
		// maybe an allowlist one that stopped the resolver. A new container has
		// none, so it pays no exec.
		m.prepareContainer(m.containerName)
	}
	if err == nil {
		cmds := append(deleteChainRuleCmds("forward", rules), openCmds...)
		if runNFTScript(cmds) == nil {
			m.purgeStaleSideStateForIP(ip)
			return nil
		}
	}
	m.purgeStaleRulesForIP(ip)
	return runNFTScript(openCmds)
}

// ruleTextsEqual reports whether rules are, in order, exactly texts.
func ruleTextsEqual(rules []chainRule, texts []string) bool {
	if len(rules) != len(texts) {
		return false
	}
	for i, r := range rules {
		if r.text != texts[i] {
			return false
		}
	}
	return true
}

// applyRestrictedReplacing applies restricted mode for ip with the deletes of
// the IP's existing forward and input rules in the same transaction (see
// setupRestricted).
// If the rules can't be listed, or the combined transaction fails (e.g. a rule
// vanished meanwhile), it falls back to the original purge-then-apply.
func (m *Manager) applyRestrictedReplacing(ip string) error {
	nft, ok := m.nft.(*NftManager)
	if !ok { // a test double: original sequence
		m.purgeStaleRulesForIP(ip)
		return m.nft.ApplyRestricted(m.config)
	}
	if rules, chains, err := coiChainRules("coi-" + ip); err == nil {
		// The input-chain rules are replaced in the same transaction, so only
		// the allowlist sets remain to purge afterwards.
		prefix := deleteChainRuleCmds("forward", rules["forward"])
		prefix = append(prefix, deleteChainRuleCmds("input", rules["input"])...)
		replacing := len(prefix) > 0
		if !chains["input"] && !config.BoolVal(m.config.AllowHostAccess) {
			prefix = append(prefix, addInputChainCmd())
		}
		if err := nft.applyRestricted(m.config, prefix, true); err == nil {
			if err := removeAllowlistSetsForIP(ip); err != nil {
				m.logger.Errorf("Warning: failed to purge stale nft sets for %s: %v", ip, err)
			}
			return nil
		} else if !replacing {
			return err // nothing was being replaced: a real rule error
		}
	}
	m.purgeStaleRulesForIP(ip)
	return m.nft.ApplyRestricted(m.config)
}

// purgeStaleSideStateForIP removes what DeleteCOIFilterRulesForIP removes
// besides forward rules — input-chain rules and allowlist sets a previous
// holder of this IP may have left. Runs after the forward rules referencing
// those sets are gone.
func (m *Manager) purgeStaleSideStateForIP(ip string) {
	if err := removeInputRulesForIP(ip); err != nil {
		m.logger.Errorf("Warning: failed to purge stale input rules for %s: %v", ip, err)
	}
	if err := removeAllowlistSetsForIP(ip); err != nil {
		m.logger.Errorf("Warning: failed to purge stale nft sets for %s: %v", ip, err)
	}
}

// teardownRulesAtomically removes the container's forward rules (both
// families) in one transaction, then its input-chain rules and allowlist
// sets (unreferenced once the forward rules are gone). Reports whether it
// handled everything; false means the caller must fall back.
func (m *Manager) teardownRulesAtomically(containerName string) bool {
	nft, ok := m.nft.(*NftManager)
	if !ok || nft.containerIP == "" || !SudoEnabled() {
		return false
	}
	ip := nft.containerIP
	v4, err := runNFTCommand("-a", "list", "chain", "ip", "coi", "forward")
	if err != nil {
		return false
	}
	cmds := deleteChainRuleCmds("forward", parseChainRules(string(v4), "coi-"+ip))
	cmds = append(cmds, deleteChainRuleCmds("forward", parseChainRules(string(v4), bootBlockComment(containerName)))...)
	// coi6-<name> rules older coi versions put in the ip6 forward chain.
	if v6, err := runNFTCommand("-a", "list", "chain", "ip6", "coi", "forward"); err == nil {
		for _, r := range parseChainRules(string(v6), ipv6BlockComment(containerName)) {
			cmds = append(cmds, []string{"delete", "rule", "ip6", "coi", "forward", "handle", r.handle})
		}
	} else if !strings.Contains(err.Error(), "No such file or directory") {
		return false
	}
	if nd, err := runNFTCommand("list", "table", "netdev", "coi"); err == nil {
		for _, chain := range []string{ipv6BlockComment(containerName), bootBlockComment(containerName)} {
			if strings.Contains(string(nd), "chain "+chain+" {") {
				cmds = append(cmds, []string{"delete", "chain", "netdev", "coi", chain})
			}
		}
	} else if !strings.Contains(err.Error(), "No such file or directory") {
		return false
	}
	if br, err := runNFTCommand("list", "table", "bridge", "coi"); err == nil {
		for _, chain := range []string{bridgeIsolationChain(containerName), hairpinChain(containerName)} {
			if strings.Contains(string(br), "chain "+chain+" {") {
				cmds = append(cmds, []string{"delete", "chain", "bridge", "coi", chain})
			}
		}
	} else if !strings.Contains(err.Error(), "No such file or directory") {
		return false
	}
	if err := runNFTScript(cmds); err != nil {
		return false
	}
	m.purgeStaleSideStateForIP(ip)
	if m.config.Mode == config.NetworkModeLearn {
		removeLearnSet(ip)
	}
	return true
}

// setupRestricted configures restricted mode using nftables
func (m *Manager) setupRestricted(ctx context.Context, containerName string) error {
	m.logger.Println("Network mode: restricted (blocking local/internal networks)")

	// Check if nft is available (and that sudo is permitted by config)
	if !NftUsable(m.config) {
		return fmt.Errorf("%s", errNftNotAvailable)
	}

	// Get container IP
	containerIP, err := GetContainerIP(containerName)
	if err != nil {
		return fmt.Errorf("failed to get container IP: %w", err)
	}
	m.containerIP = containerIP
	m.logger.Printf("Container IP: %s", containerIP)

	// The gateway keys the gateway accept rule of the restricted set; rules
	// built with an empty gateway would leave it out. Failing here is
	// fail-closed: the boot block stays in place and the container has no
	// egress at all.
	gatewayIP, err := getContainerGatewayIP(containerName)
	if err != nil {
		return fmt.Errorf("failed to determine gateway IP (required for restricted mode): %w", err)
	}
	m.logger.Printf("Gateway IP: %s", gatewayIP)

	// Disable IPv6 inside the container (defence-in-depth; reversible by
	// in-container root, so the host-side drop below is the enforced boundary),
	// and give back the resolver an allowlist session on this boot stopped.
	m.prepareContainer(containerName)

	// Enforce the IPv6 boundary on the host: drop all IPv6 arriving from the
	// container's veth. The Coi filter table is IPv4-only, so without this an
	// agent that re-enables IPv6 escapes the firewall entirely. Fail closed — if
	// the drop cannot be installed the boot block stays in place and setup aborts.
	if err := ApplyIPv6BlockForContainer(containerName); err != nil {
		return fmt.Errorf("failed to enforce IPv6 egress block: %w", err)
	}

	// Keep the container apart from every other port on its bridge, also one
	// without port isolation (a container coi did not create): that traffic is
	// switched at L2 and never meets the rules below. Fail closed.
	if err := ApplyBridgeIsolation(containerName); err != nil {
		return fmt.Errorf("failed to isolate the container on its bridge: %w", err)
	}
	// And from the routed path back onto the bridge (hairpin.go).
	if err := ApplyHairpinBlock(containerName, containerIP); err != nil {
		return err
	}

	// Create nft manager
	m.nft = NewNftManager(containerIP, gatewayIP)

	// Replace any rules this IP still carries (a previous session of this
	// container, or a prior holder of a recycled DHCP lease) with this
	// container's policy in ONE transaction: the stale-rule deletes and the
	// new rules commit together, so even on an already-running container
	// (no boot block) there is never a moment with no filter in place.
	if err := m.applyRestrictedReplacing(containerIP); err != nil {
		return fmt.Errorf("failed to apply nft rules: %w", err)
	}

	m.logger.Printf("nft rules applied for container %s", containerName)

	m.logRestrictedPrivateAccess()

	return nil
}

// logRestrictedPrivateAccess logs how restricted mode treats private and cloud
// metadata, matching the rules addRestrictedRules installs:
// allow_local_network_access wins over block_private_networks.
func (m *Manager) logRestrictedPrivateAccess() {
	switch {
	case config.BoolVal(m.config.AllowLocalNetworkAccess) && len(m.config.AllowedPorts) > 0:
		m.logger.Printf("  Allowing private networks (RFC1918, 100.64.0.0/10) on ports %v (allow_local_network_access)", m.config.AllowedPorts)
	case config.BoolVal(m.config.AllowLocalNetworkAccess):
		m.logger.Println("  Allowing private networks (RFC1918, 100.64.0.0/10; allow_local_network_access)")
	case config.BoolVal(m.config.BlockPrivateNetworks):
		m.logger.Println("  Blocking private networks (RFC1918, 100.64.0.0/10)")
	}
	if config.BoolVal(m.config.BlockMetadataEndpoint) {
		m.logger.Println("  Blocking cloud metadata endpoints")
	}
}

// setupAllowlist configures allowlist mode.
//
// Name resolution is made deterministic instead of live: Coi resolves the
// allowed hostnames on the host, installs those addresses in the container's nft
// set, writes the SAME addresses into the container's /etc/hosts (see hosts.go),
// and blocks all DNS egress (see dnsblock.go). With no route to a nameserver, the
// hosts file Coi wrote is the container's only way to turn a name into an address
// — so it cannot learn about an address the firewall does not already trust, and
// the host/container divergence this mode exists to prevent has nowhere to occur.
//
// Nothing has to stay running for that to hold, which is what makes it survive
// coi exiting, a tmux detach, or a kill -9.
//
// Literal IP/CIDR entries in allowed_domains skip DNS entirely and go straight
// into the static set.
func (m *Manager) setupAllowlist(ctx context.Context, containerName string) error {
	if m.config.Mode == config.NetworkModeNone {
		m.logger.Println("Network mode: none (no outbound network, DNS blocked)")
	} else {
		m.logger.Println("Network mode: allowlist (deterministic name resolution, DNS blocked)")
	}

	// Check if nft is available (and that sudo is permitted by config)
	if !NftUsable(m.config) {
		return fmt.Errorf("%s", errNftNotAvailable)
	}

	// Validate configuration. An explicit allowed_domains = [] is a valid
	// allowlist that opens no destination: the container reaches only what
	// [[network.hosts]] and the host rules open, or nothing. A missing list is
	// still an error, so forgetting to set it does not go unnoticed.
	if m.config.AllowedDomains == nil {
		return fmt.Errorf("allowlist mode requires network.allowed_domains; " +
			"set allowed_domains = [] to allow no outbound destination")
	}

	// dns_servers is meaningless — and actively harmful — in allowlist mode, which
	// deliberately blocks ALL DNS and makes the container's /etc/hosts the single
	// source of name resolution. Re-opening :53 to a pinned resolver would let the
	// container learn addresses the firewall was never told about, the exact
	// host/container divergence this mode exists to prevent. Fail loudly rather
	// than silently ignore a security-shaped setting.
	if len(m.config.DNSServers) > 0 {
		return fmt.Errorf("network.dns_servers is not compatible with allowlist mode: " +
			"allowlist mode blocks all DNS and resolves names via /etc/hosts. " +
			"Use dns_servers with restricted mode, or list the resolver in allowed_domains")
	}

	policy, err := NewAllowPolicy(m.config.AllowedDomains)
	if err != nil {
		return fmt.Errorf("invalid allowed_domains: %w", err)
	}
	m.policy = policy

	// Get container IP
	containerIP, err := GetContainerIP(containerName)
	if err != nil {
		return fmt.Errorf("failed to get container IP: %w", err)
	}
	m.containerIP = containerIP
	m.logger.Printf("Container IP: %s", containerIP)

	// The gateway address keys the DHCP accept rule (the lease is what gives the
	// container the IP every other rule is keyed on), so allowlist mode cannot
	// proceed without it. Failing here is fail-closed: the boot block stays in
	// place and the container has no egress at all.
	gatewayIP, err := getContainerGatewayIP(containerName)
	if err != nil {
		return fmt.Errorf("failed to determine gateway IP (required for allowlist mode): %w", err)
	}
	m.logger.Printf("Gateway IP: %s", gatewayIP)

	// Disable IPv6 inside the container (defence-in-depth; reversible by
	// in-container root, so the host-side drop below is the enforced boundary),
	// and stop its resolver, which has no reachable upstream (see stopResolverCmd).
	m.prepareContainer(containerName)

	// Enforce the IPv6 boundary on the host: drop all IPv6 arriving from the
	// container's veth. The Coi filter table is IPv4-only, so without this an
	// agent that re-enables IPv6 escapes the allowlist entirely. Fail closed — if
	// the drop cannot be installed the boot block stays in place and setup aborts.
	if err := ApplyIPv6BlockForContainer(containerName); err != nil {
		return fmt.Errorf("failed to enforce IPv6 egress block: %w", err)
	}

	// Keep the container apart from every other port on its bridge, also one
	// without port isolation (a container coi did not create): that traffic is
	// switched at L2 and never meets the rules below. Fail closed.
	if err := ApplyBridgeIsolation(containerName); err != nil {
		return fmt.Errorf("failed to isolate the container on its bridge: %w", err)
	}
	// And from the routed path back onto the bridge (hairpin.go).
	if err := ApplyHairpinBlock(containerName, containerIP); err != nil {
		return err
	}

	// Create nft manager
	m.nft = NewNftManager(containerIP, gatewayIP)
	m.purgeStaleRulesForIP(containerIP)

	// Install the rules and the static (literal IP/CIDR) entries. The rules name
	// the container's sets, not individual addresses, so they are stable for the
	// life of the container. This also blocks all DNS egress — which is what makes
	// the hosts file written below the container's only source of addresses.
	staticCIDRs := policy.StaticCIDRs()
	if err := m.nft.ApplyAllowlist(m.config, staticCIDRs); err != nil {
		return fmt.Errorf("failed to apply nft rules: %w", err)
	}
	m.logger.Printf("nft rules applied for container %s (%d literal address entries, %d hostnames)",
		containerName, len(staticCIDRs), len(policy.Names()))

	// Resolve the configured hostnames and install the answers on BOTH sides: the
	// firewall set and the container's /etc/hosts. Fatal on failure — a container
	// that cannot resolve its allowlisted domains has no working network, and
	// saying so now beats a session that mysteriously cannot reach anything.
	if err := m.installNames(containerName); err != nil {
		return err
	}

	m.logger.Println("  Allowing only allowlisted destinations")
	m.logger.Println("  DNS blocked: /etc/hosts is the container's only name resolution")
	m.logAllowlistPrivateAccess()

	// Re-resolve periodically so the addresses do not drift too far from DNS. The
	// firewall and the hosts file are updated together, so they can never disagree
	// — and if this refresher dies with the coi process, both simply stop moving in
	// lockstep, which still leaves a container that works.
	m.startRefresher(ctx, m.resolver.GetMinTTL())

	return nil
}

// logAllowlistPrivateAccess logs how allowlist mode treats private and cloud
// metadata, matching the rules ApplyAllowlist installs for
// allow_local_network_access and block_metadata_endpoint.
func (m *Manager) logAllowlistPrivateAccess() {
	switch {
	case !config.BoolVal(m.config.AllowLocalNetworkAccess):
		m.logger.Println("  Blocking all private networks (RFC1918, 100.64.0.0/10)")
		m.logger.Println("  Blocking cloud metadata endpoints")
		return
	case len(m.config.AllowedPorts) > 0:
		m.logger.Printf("  Allowing private networks (RFC1918, 100.64.0.0/10) on ports %v (allow_local_network_access)", m.config.AllowedPorts)
	default:
		m.logger.Println("  Allowing private networks (RFC1918, 100.64.0.0/10; allow_local_network_access)")
	}
	if config.BoolVal(m.config.BlockMetadataEndpoint) {
		m.logger.Println("  Blocking cloud metadata endpoints")
	}
}

// installNames resolves the policy's hostnames and writes the result to the two
// places that must agree: the container's nft set and its /etc/hosts.
//
// Order matters. The firewall is updated FIRST, so there is never a moment where
// the container can resolve a name to an address the firewall has not yet been
// told about. The reverse order would open exactly the window this design exists
// to close, just a much smaller one.
func (m *Manager) installNames(containerName string) error {
	names := m.policy.Names()

	cache, err := m.cacheManager.Load(containerName)
	if err != nil {
		m.logger.Errorf("Warning: Failed to load cache: %v", err)
		cache = &IPCache{
			Domains:    make(map[string][]string),
			TTLs:       make(map[string]uint32),
			LastUpdate: time.Time{},
		}
	}
	m.resolver = NewResolver(cache)

	if len(names) == 0 {
		// An address-only allowlist is legitimate: the container reaches the
		// configured IPs directly and needs no names at all.
		return nil
	}

	m.logger.Printf("Resolving %d allowlisted hostnames...", len(names))
	domainIPs, err := m.resolver.ResolveAll(names)
	if err != nil && len(domainIPs) == 0 {
		return fmt.Errorf("failed to resolve any allowlisted hostname: %w", err)
	}

	if err := m.syncResolved(domainIPs, true); err != nil {
		return err
	}

	m.resolver.UpdateCache(domainIPs)
	if err := m.cacheManager.Save(containerName, m.resolver.GetCache()); err != nil {
		m.logger.Errorf("Warning: Failed to save cache: %v", err)
	}
	return nil
}

// syncResolved installs resolved addresses into the firewall and then into the
// container's /etc/hosts, keeping the two in lockstep. Firewall first — see
// installNames. show says the caller is the initial install and reports the
// host-address warnings it produces (see ResolvedHostWarnings).
func (m *Manager) syncResolved(domainIPs map[string][]string, show bool) error {
	allower := m.nftSetAllower()
	refreshInterval := m.dynamicElementLifetimeInterval()
	// The global allowed_ports a name inherits when it named no port of its own.
	// Already validated at ApplyAllowlist (setup fails closed before we get here),
	// so a plain conversion is safe.
	globalPorts := intsToPortRanges(m.config.AllowedPorts)
	for domain, ips := range domainIPs {
		if len(ips) == 0 {
			continue
		}
		ttl := m.resolver.DomainTTLs[domain]
		var entryPorts []portRange
		if m.policy != nil {
			entryPorts = m.policy.portsForName(domain)
		}
		ports := resolvePorts(entryPorts, globalPorts)
		if err := allower.AllowDynamicIPsPorts(ips, ports, ttl, refreshInterval); err != nil {
			return fmt.Errorf("failed to allow %d addresses for %s: %w", len(ips), domain, err)
		}
		m.logger.Printf("  %s -> %v", domain, ips)
	}

	m.warnResolvedHostAddrs(domainIPs, show)

	if m.containerName == "" {
		return nil // no container to write to (unit tests)
	}
	if err := WriteAllowlistHosts(m.containerName, domainIPs); err != nil {
		return fmt.Errorf("failed to write the container's hosts entries: %w", err)
	}
	return nil
}

// warnResolvedHostAddrs warns, once per address, when an allowlisted name
// resolves to an address of the host itself. The input chain opens only
// literal allowed_domains entries on the host, so such a name stays closed —
// unless another entry already opens that address, which makes the warning
// false. show adds the warnings to those SetupForContainer reports (see
// ResolvedHostWarnings): the package logger is a session log file or
// discarded, so a caller that shows nothing hides the warning.
func (m *Manager) warnResolvedHostAddrs(domainIPs map[string][]string, show bool) {
	if config.BoolVal(m.config.AllowHostAccess) {
		return
	}
	host := hostIPv4Addrs()
	opened := m.openedHostAddrs(host)
	for domain, ips := range domainIPs {
		for _, ip := range ips {
			if !host[ip] || opened[ip] || m.hostAddrWarned[ip] {
				continue
			}
			if m.hostAddrWarned == nil {
				m.hostAddrWarned = make(map[string]bool)
			}
			m.hostAddrWarned[ip] = true
			w := fmt.Sprintf("Warning: allowed_domains name %s resolves to %s, an address of this host, which stays closed; "+
				"list the address itself with ports (e.g. %s:443), or set network.allow_host_access", domain, ip, ip)
			m.logger.Errorf("%s", w)
			if show {
				m.resolvedHostWarnings = append(m.resolvedHostWarnings, w)
			}
		}
	}
}

// openedHostAddrs returns the host addresses that a literal allowed_domains
// entry or a [[network.hosts]] entry opens on at least one port: for such an
// address the resolved-name warning would claim it stays closed while the
// rules say otherwise. A literal entry counts only for its exact address
// (or its /32), never for a wider CIDR containing it — the same rule the
// closed-entry warnings use (see allowlistHostAccepts).
func (m *Manager) openedHostAddrs(host map[string]bool) map[string]bool {
	opened := make(map[string]bool)
	globalPorts := intsToPortRanges(m.config.AllowedPorts)
	if m.policy != nil {
		accepts, _ := allowlistHostAccepts(m.policy.staticTuples(), globalPorts, host)
		for _, a := range accepts {
			opened[a.IP] = true
		}
	}
	for _, h := range m.config.Hosts {
		ports := intsToPortRanges(h.Ports)
		if len(ports) == 0 {
			ports = globalPorts
		}
		if host[h.IP] && len(hostAcceptPorts(m.config.Mode, ports)) > 0 {
			opened[h.IP] = true
		}
	}
	return opened
}

// ResolvedHostWarnings returns the warnings the initial allowlist resolution
// produced during SetupForContainer, for the caller to show. It is empty
// before setup, with allow_host_access on, and for warnings a later refresh
// finds: those reach only the logger.
func (m *Manager) ResolvedHostWarnings() []string {
	return m.resolvedHostWarnings
}

// nftSetAllower exposes the nft manager's set writer. Falls back to a no-op when
// the nft layer is a test stub that cannot install elements.
func (m *Manager) nftSetAllower() dynAllower {
	if a, ok := m.nft.(dynAllower); ok {
		return a
	}
	return noopAllower{}
}

// dynamicElementLifetimeInterval reports the kernel timeout to give DNS-learned
// set elements. It is always 0 (permanent).
//
// A finite kernel timeout only stays safe if something re-adds the element before
// it expires, and the only thing that would is the in-process refresher goroutine
// — which cannot be relied on to outlive the container. `coi shell --background`
// returns within seconds (and its deferred Teardown cancels the refresher);
// detaching from tmux exits the process too. In both — the deployments the design
// advertises as surviving a `coi` exit — the container keeps running with no
// refresher, so a finite timeout would silently evict a still-valid address after
// TTL+interval+grace (~20 min by default, 12 h cap) and the container would then
// resolve an allowlisted name from /etc/hosts to an address the firewall no longer
// holds, hit the default reject, and die mid-task with "Unable to connect" — the
// exact failure this whole mode exists to prevent, now non-self-healing. This is
// precisely the reasoning that removed the in-process DNS proxy (the container
// outlives the coi process); it applies identically to the refresher.
//
// Permanent elements make the set survive a `coi` exit for the addresses the
// container was actually handed (frozen /etc/hosts ⊆ permanent set — always
// consistent, never a fresh-but-divergent state). The refresher, while it is
// alive, still adds newly-rotated pool members and syncs /etc/hosts; it just no
// longer bears the burden of keeping existing elements from expiring.
//
// Tradeoff: the set is no longer auto-pruned by kernel timeout, so it grows with
// every rotated address over a very long session. Bounded in practice (an
// ephemeral container's lifetime, a bounded frontend pool, and nft handles many
// thousands of elements), but the proper way to bound it is refresher-driven
// pruning of addresses that have dropped out of DNS — a follow-up, since eviction
// must never race an in-flight connection and needs its own grace window.
func (m *Manager) dynamicElementLifetimeInterval() time.Duration {
	return 0 // permanent: the refresher cannot outlive the container, so nothing can renew a finite timeout
}

// noopAllower stands in when the nft layer cannot install set elements (tests).
type noopAllower struct{}

// AllowDynamicIPsPorts discards the elements and always succeeds.
func (noopAllower) AllowDynamicIPsPorts([]string, []portRange, uint32, time.Duration) error {
	return nil
}

// computeRefreshInterval determines the refresh interval based on DNS TTL and config cap.
// The configured refresh_interval_minutes acts as a maximum cap.
// If minTTL is 0 (unknown), the config interval is used as-is.
func (m *Manager) computeRefreshInterval(minTTL uint32) time.Duration {
	configInterval := time.Duration(config.IntVal(m.config.RefreshIntervalMinutes)) * time.Minute

	if minTTL == 0 {
		return configInterval
	}

	ttlInterval := time.Duration(minTTL) * time.Second

	if ttlInterval < configInterval {
		return ttlInterval
	}

	return configInterval
}

// startRefresher starts the background IP refresh goroutine with TTL-aware scheduling.
// It uses time.Timer instead of time.Ticker to allow dynamic rescheduling after each refresh.
func (m *Manager) startRefresher(ctx context.Context, initialMinTTL uint32) {
	if config.IntVal(m.config.RefreshIntervalMinutes) <= 0 {
		m.logger.Println("IP refresh disabled (refresh_interval_minutes <= 0)")
		return
	}

	m.refreshCtx, m.refreshCancel = context.WithCancel(ctx)

	interval := m.computeRefreshInterval(initialMinTTL)
	timer := time.NewTimer(interval)

	m.logger.Printf("Starting IP refresh (interval: %s, TTL-based: %v)", interval, initialMinTTL > 0)

	go func() {
		defer timer.Stop()

		for {
			select {
			case <-timer.C:
				m.logger.Println("IP refresh: checking for updated IPs...")
				newMinTTL, err := m.refreshAllowedIPs()
				if err != nil {
					m.logger.Errorf("Warning: IP refresh failed: %v", err)
				}

				// Recompute interval from new TTLs
				nextInterval := m.computeRefreshInterval(newMinTTL)
				m.logger.Printf("IP refresh: next check in %s", nextInterval)
				timer.Reset(nextInterval)

			case <-m.refreshCtx.Done():
				m.logger.Println("IP refresher stopped")
				return
			}
		}
	}()
}

// stopRefresher stops the background refresher goroutine
func (m *Manager) stopRefresher() {
	if m.refreshCancel != nil {
		m.refreshCancel()
		m.refreshCancel = nil
	}
}

// refreshAllowedIPs re-resolves the policy's hostnames and re-installs the
// answers into both the firewall and the container's /etc/hosts. Returns the
// minimum TTL for rescheduling.
//
// This keeps the container's addresses from drifting too far from DNS over a long
// session. It is not load-bearing: the firewall and the hosts file are written
// together and therefore always agree, so if this refresher dies with the coi
// process the container is left with addresses that are merely stale — and a
// stale-but-consistent address still connects. It was fresh-but-divergent that
// broke, which is the state this design can no longer reach.
func (m *Manager) refreshAllowedIPs() (uint32, error) {
	if m.policy == nil || m.resolver == nil {
		return 0, nil
	}
	names := m.policy.Names()
	if len(names) == 0 {
		return 0, nil
	}

	newIPs, err := m.resolver.ResolveAll(names)
	if err != nil && len(newIPs) == 0 {
		return 0, fmt.Errorf("failed to resolve any domains")
	}

	if err := m.syncResolved(newIPs, false); err != nil {
		return 0, err
	}

	m.resolver.UpdateCache(newIPs)
	if err := m.cacheManager.Save(m.containerName, m.resolver.GetCache()); err != nil {
		m.logger.Errorf("Warning: Failed to save cache: %v", err)
	}

	return m.resolver.GetMinTTL(), nil
}

// removeIptablesFallbackRules removes the iptables bridge rules this Manager
// added, unless other coi containers are still running and need them.
func (m *Manager) removeIptablesFallbackRules(containerName string) {
	if m.iptablesBridgeName == "" {
		return
	}
	// Check if other coi containers are still running before removing
	output, err := container.IncusOutput("list", "--format=json")
	hasOtherContainers := true // conservative default
	if err == nil {
		hasOtherContainers = otherContainersRunning(output, containerName)
	}

	if !hasOtherContainers {
		if err := RemoveIptablesBridgeRules(m.iptablesBridgeName); err != nil {
			m.logger.Errorf("Warning: failed to remove iptables bridge rules: %v", err)
		} else {
			m.logger.Printf("iptables fallback: removed FORWARD ACCEPT rules for bridge %s", m.iptablesBridgeName)
		}
	} else {
		m.logger.Printf("iptables fallback: skipping rule removal, other containers still running")
	}
}

// Teardown removes network isolation for a container
func (m *Manager) Teardown(ctx context.Context, containerName string) error {
	// Stop background refresher if running (for allowlist mode)
	m.stopRefresher()

	m.removeIptablesFallbackRules(containerName)

	// For open mode, also clean up the rules applyOpenRules created
	if m.config.Mode.IsOpen() {
		if !NftUsable(m.config) && m.iptablesBridgeName == "" {
			return nil // No nft and no iptables fallback, no rules to clean up
		}

		// Use cached container IP if available (set during SetupForContainer)
		// Only try to get from container if not cached
		if m.containerIP == "" {
			containerIP, err := GetContainerIP(containerName)
			if err != nil {
				return nil // Container might be already deleted, and IP wasn't cached
			}
			m.containerIP = containerIP
		}

		// Create nft manager if not already created
		if m.nft == nil {
			m.nft = NewNftManager(m.containerIP, "")
		}
	}

	// Fast path: every rule this container owns — its coi-<IP> policy, the
	// IPv6 drop, any residual boot block — deleted in ONE nft transaction
	// (two listings + one exec instead of ~15 sudo nft calls). Any problem
	// falls through to the step-by-step removal below, which is idempotent.
	if m.teardownRulesAtomically(containerName) {
		m.logger.Printf("nft rules removed for container %s", containerName)
		return nil
	}

	// Remove nft rules for ALL modes
	if m.nft != nil {
		if err := m.nft.RemoveRules(); err != nil {
			m.logger.Errorf("Warning: failed to remove nft rules: %v", err)
		} else {
			m.logger.Printf("nft rules removed for container %s", containerName)
		}
	}

	if m.config.Mode == config.NetworkModeLearn {
		removeLearnSet(m.containerIP)
	}

	// Remove the host-side IPv6 egress block (idempotent — only present for
	// restricted/allowlist modes, but safe to call for all modes).
	if err := RemoveIPv6BlockForContainer(containerName); err != nil {
		m.logger.Errorf("Warning: failed to remove IPv6 block rule for %s: %v", containerName, err)
	}
	// Likewise the bridge isolation and hairpin chains.
	if err := RemoveBridgeChains(containerName); err != nil {
		m.logger.Errorf("Warning: failed to remove the bridge chains for %s: %v", containerName, err)
	}

	// Clean up any residual boot-block rule (idempotent — no-op if already removed
	// by SetupForContainer, but handles the case where setup failed mid-way).
	m.removeBootBlock(containerName)

	return nil
}

// GetMode returns the current network mode
func (m *Manager) GetMode() config.NetworkMode {
	return m.config.Mode
}

// PolicyIntact reports whether the container's full policy for mode is in
// place. Every mode installs forward rules commented coi-<IP>; the enforcing
// modes also need the bridge isolation chain and the IPv6 drop, and no mode
// may carry the boot block of an interrupted rebuild — a leftover coi-boot
// chain means the last setup never finished and the container would resume
// with egress dropped. known is false when the container's IP or the chains
// cannot be read (no nft access, no lease); a caller then fails closed rather
// than guessing. The reads are single lookups: a frozen container already
// holds its lease and its veth, so there is nothing to wait for.
func PolicyIntact(containerName string, mode config.NetworkMode) (intact, known bool) {
	ip, err := policyContainerIP(containerName)
	if err != nil {
		return false, false
	}
	rules, _, err := coiChainRules("coi-" + ip)
	if err != nil {
		return false, false
	}
	if len(rules["forward"]) == 0 {
		return false, true
	}
	if left, err := nftChainPresent("netdev", bootBlockComment(containerName)); err != nil {
		return false, false
	} else if left {
		return false, true // an interrupted rebuild: the boot block is still dropping egress
	}
	if mode.IsOpen() {
		return true, true
	}
	if present, err := nftChainPresent("bridge", bridgeIsolationChain(containerName)); err != nil {
		return false, false
	} else if !present {
		return false, true
	}
	if present, err := nftChainPresent("netdev", ipv6BlockComment(containerName)); err != nil {
		return false, false
	} else if !present {
		return false, true
	}
	return true, true
}

// policyContainerIP is the container IP read of PolicyIntact. A package var
// so tests can pin it (the real one queries Incus and checks the veth).
var policyContainerIP = getContainerIPOnce

// nftChainPresent reports whether chain of family is in the coi table. A
// missing chain is false with no error; a failed nft call is an error.
func nftChainPresent(family, chain string) (bool, error) {
	_, err := runNFTCommand("list", "chain", family, "coi", chain)
	if err != nil {
		if strings.Contains(err.Error(), "No such file or directory") {
			return false, nil
		}
		return false, err
	}
	return true, nil
}

// PolicyEnforceError is the user-facing error for resuming a container whose
// mode needs host rules while nft cannot enforce them: the same texts
// SetupForContainer returns — errNftNotAvailable for the enforcing modes,
// errMetadataNotEnforced for open mode with the metadata block.
func PolicyEnforceError(cfg *config.NetworkConfig) error {
	if cfg.Mode.IsOpen() {
		return metadataNotEnforced(errNftNotUsable)
	}
	return fmt.Errorf("%s", errNftNotAvailable)
}

// GetContainerGatewayIP exports the gateway IP detection for external use
func GetContainerGatewayIP(containerName string) (string, error) {
	return getContainerGatewayIP(containerName)
}

// getContainerGatewayIP auto-detects the gateway IP of the network the
// container's eth0 is attached to (not the default profile's).
func getContainerGatewayIP(containerName string) (string, error) {
	networkName, err := ContainerNetworkName(containerName)
	if err != nil {
		return "", err
	}
	gatewayMu.Lock()
	defer gatewayMu.Unlock()
	if gw, ok := gatewayByNetwork[networkName]; ok {
		return gw, nil
	}
	gw, err := lookupNetworkGateway(networkName)
	if err == nil {
		gatewayByNetwork[networkName] = gw
	}
	return gw, err
}

// gatewayByNetwork memoizes each bridge's IPv4 gateway for the process (it is
// the bridge's own address; successes only).
var (
	gatewayMu        sync.Mutex
	gatewayByNetwork = map[string]string{}
)

func lookupNetworkGateway(networkName string) (string, error) {
	// Get network configuration
	networkOutput, err := container.IncusOutput("network", "show", networkName)
	if err != nil {
		return "", fmt.Errorf("failed to get network info: %w", err)
	}

	// Parse gateway IP (ipv4.address field)
	for _, line := range strings.Split(networkOutput, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "ipv4.address:") {
			addressWithMask := strings.TrimSpace(strings.TrimPrefix(line, "ipv4.address:"))
			// Remove CIDR suffix (e.g., "10.128.178.1/24" -> "10.128.178.1")
			gatewayIP := addressWithMask
			if idx := strings.Index(addressWithMask, "/"); idx != -1 {
				gatewayIP = addressWithMask[:idx]
			}

			// Validate that we extracted a valid IPv4 address
			if net.ParseIP(gatewayIP) == nil {
				return "", fmt.Errorf("invalid IPv4 address extracted: %s", gatewayIP)
			}

			return gatewayIP, nil
		}
	}

	return "", fmt.Errorf("could not find ipv4.address in network %s", networkName)
}

// otherContainersRunning parses the JSON output of `incus list --format=json`
// and reports whether any container other than excludeName is currently Running.
// On JSON parse failure, or when a status cannot be settled, it returns true
// (conservative: keep bridge rules).
func otherContainersRunning(jsonOutput, excludeName string) bool {
	var containers []struct {
		Name  string `json:"name"`
		State struct {
			Status string `json:"status"`
		} `json:"state"`
	}
	if err := json.Unmarshal([]byte(jsonOutput), &containers); err != nil {
		return true // conservative: can't confirm no other containers, keep rules
	}
	var statuses []container.ContainerStatus
	for _, c := range containers {
		if c.Name != excludeName {
			statuses = append(statuses, container.ContainerStatus{Name: c.Name, Status: c.State.Status})
		}
	}
	running := func(c container.ContainerStatus) bool { return container.StatusIsRunning(c.Status) }
	if slices.ContainsFunc(statuses, running) {
		return true // whatever the frozen ones are
	}
	statuses, err := container.SettleStatuses(statuses)
	return err != nil || slices.ContainsFunc(statuses, running)
}
