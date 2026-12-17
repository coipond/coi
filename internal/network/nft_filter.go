package network

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/container"
)

// NftManager manages nftables rules for container network isolation.
// Rules live in the dedicated "ip coi" table, forward chain, keeping Coi
// rules isolated from Docker, ufw, and other tools.
type NftManager struct {
	containerIP string
	gatewayIP   string

	// dynSeen tracks the DNS-learned addresses already installed in the dynamic
	// address set, and dynSeenTuples the (address . port) elements in the dynamic
	// port-scoped set, with each element's expiry, so AllowDynamicIPsPorts can skip
	// the nft exec when an element is still fresh. Both are guarded by dynMu so a
	// re-sync from the background refresher cannot race a concurrent caller — see
	// AllowDynamicIPsPorts.
	dynMu         sync.Mutex
	dynSeen       map[string]time.Time
	dynSeenTuples map[string]time.Time

	// batch, when non-nil, collects the rule adds of ApplyRestricted /
	// ApplyAllowlist so they apply as ONE nft transaction (see runNFTScript)
	// instead of one sudo+nft exec per rule. Setup-only: the background
	// refresher never adds rules, it only touches set elements.
	batch [][]string
}

// beginBatch starts collecting rule adds. prefix commands (e.g. deletes of a
// previous session's rules for this IP) run first in the same transaction, so
// replacing a container's rules never passes through a moment with neither
// the old nor the new rules in place.
func (f *NftManager) beginBatch(prefix [][]string) {
	f.batch = append([][]string{}, prefix...)
}

// commitBatch applies the collected commands in one transaction and stops
// batching. On failure nothing was applied (nft transactions are atomic).
func (f *NftManager) commitBatch() error {
	cmds := f.batch
	f.batch = nil
	return runNFTScript(cmds)
}

// abortBatch drops the collected commands without applying them.
func (f *NftManager) abortBatch() { f.batch = nil }

// NewNftManager creates a new nft manager for a container
func NewNftManager(containerIP, gatewayIP string) *NftManager {
	return &NftManager{
		containerIP: containerIP,
		gatewayIP:   gatewayIP,
		dynSeen:     make(map[string]time.Time),
	}
}

// ApplyRestricted applies restricted mode rules (block private networks, allow
// internet).
//
// Two optional egress controls layer on top of the classic behaviour, each a
// no-op when unset so existing configs emit byte-identical rules:
//
//   - dns_servers: pin the resolvers reachable on port 53 (see pinDNSForward).
//   - allowed_ports: cap the otherwise-open internet egress to specific dports.
func (f *NftManager) ApplyRestricted(cfg *config.NetworkConfig) error {
	return f.applyRestricted(cfg, nil, false)
}

// applyRestricted is ApplyRestricted with prefix commands (stale-rule deletes)
// applied in the same transaction as the new rules. inputChainReady means the
// prefix already provides the coi input chain.
func (f *NftManager) applyRestricted(cfg *config.NetworkConfig, prefix [][]string, inputChainReady bool) error {
	if f.gatewayIP == "" {
		return errRestrictedNoGateway
	}
	// Validate the optional egress controls up front. Setup is fail-closed, so a
	// bad dns_servers/allowed_ports value aborts here with the boot block still in
	// place rather than installing a half-applied policy.
	dnsServers, err := validateDNSServers(cfg.DNSServers)
	if err != nil {
		return err
	}
	allowedPorts, err := validateAllowedPorts(cfg.AllowedPorts)
	if err != nil {
		return err
	}

	if err := EnsureBaseRules(); err != nil {
		logWarnf("Warning: failed to ensure base rules: %v", err)
	}

	if !inputChainReady && !config.BoolVal(cfg.AllowHostAccess) {
		if err := ensureCOIInputChain(); err != nil {
			return err
		}
	}

	// Every rule below is collected and applied as one transaction (together
	// with the prefix deletes): all of the policy or none of it.
	f.beginBatch(prefix)
	if err := f.addRestrictedRules(cfg, dnsServers, allowedPorts); err != nil {
		f.abortBatch()
		return err
	}
	if err := f.commitBatch(); err != nil {
		return fmt.Errorf("failed to apply restricted rules: %w", err)
	}
	return nil
}

// errRestrictedNoGateway refuses restricted rules without the gateway: the
// set would lack its gateway accept. setupRestricted already fails when the
// gateway cannot be detected; this states it where the rules are built.
var errRestrictedNoGateway = errors.New("restricted mode requires a gateway IP (for the gateway accept rule)")

// addRestrictedRules emits restricted mode's rules, in order.
func (f *NftManager) addRestrictedRules(cfg *config.NetworkConfig, dnsServers []string, allowedPorts []int) error {
	if f.gatewayIP == "" {
		return errRestrictedNoGateway
	}
	if err := f.addRule(f.containerIP, f.gatewayIP+"/32", "accept"); err != nil {
		return fmt.Errorf("failed to add gateway allow rule: %w", err)
	}

	// DNS pinning must precede the private network block so a pinned LAN
	// resolver stays reachable on 53, and must precede the permissive default
	// so a pinned public resolver is accepted before the port cap / catch-all
	// could touch it.
	if err := f.pinDNSForward(dnsServers); err != nil {
		return err
	}

	if config.BoolVal(cfg.AllowLocalNetworkAccess) {
		// allowed_ports still applies to the LAN (see addLocalNetworkAllows): local
		// access opens the LAN, but only on the permitted ports when a cap is set.
		if err := f.addLocalNetworkAllows(allowedPorts); err != nil {
			return err
		}
	} else if config.BoolVal(cfg.BlockPrivateNetworks) {
		for _, cidr := range config.PrivateNetworkCIDRs() {
			if err := f.addRule(f.containerIP, cidr, "reject"); err != nil {
				return fmt.Errorf("failed to add private network block rule: %w", err)
			}
		}
	}

	if config.BoolVal(cfg.BlockMetadataEndpoint) {
		if err := f.addRule(f.containerIP, metadataCIDR, "reject"); err != nil {
			return fmt.Errorf("failed to add metadata block rule: %w", err)
		}
	}

	// Allow remaining internet traffic (needed when FORWARD policy is DROP). With
	// allowed_ports set this becomes a port-capped accept plus a default reject,
	// turning restricted mode from allow-by-default into "internet, but only on
	// these ports"; ICMP echo stays permitted so ping/health checks still work.
	// Without allowed_ports it is the historic blanket accept.
	if len(allowedPorts) > 0 {
		if err := f.addRuleWithMatch(f.containerIP, "0.0.0.0/0", l4PortMatch(allowedPorts), "accept"); err != nil {
			return fmt.Errorf("failed to add port-capped allow rule: %w", err)
		}
		if err := f.addRuleWithMatch(f.containerIP, "0.0.0.0/0",
			[]string{"icmp", "type", "echo-request", "limit", "rate", "10/second"}, "accept"); err != nil {
			return fmt.Errorf("failed to add ICMP allow rule: %w", err)
		}
		if err := f.addRule(f.containerIP, "0.0.0.0/0", "reject"); err != nil {
			return fmt.Errorf("failed to add port-cap default deny rule: %w", err)
		}
	} else if err := f.addRule(f.containerIP, "0.0.0.0/0", "accept"); err != nil {
		return fmt.Errorf("failed to add default allow rule: %w", err)
	}

	return f.addHostInputRules(cfg, config.NetworkModeRestricted, nil)
}

// ApplyAllowlist applies allowlist mode rules: block all DNS, accept traffic to
// the container's allowlist sets, reject everything else.
//
// The rules installed here are fixed for the life of the container — they name
// the sets, not the addresses. Everything that varies (a domain's addresses
// rotating out of DNS) is an element operation on a set, applied atomically by
// the kernel. See nftset.go.
//
// The literal IP/CIDR entries come from allowed_domains. Resolved name entries
// land in the dynamic set, and the same addresses are written into the container's
// /etc/hosts (see hosts.go) — which, with DNS blocked, is the container's only
// route from a name to an address.
//
// The compiled policy is the SINGLE source for both the address set (ICMP + the
// security monitor) and the port-scoped set (L4), so the two cannot diverge. The
// second parameter is retained for the nftRuler interface; the addresses it would
// carry are exactly policy.StaticCIDRs(), which we derive here instead.
//
// A gateway IP is mandatory: allowlist mode is default-reject, so DHCP lease
// renewal has to be explicitly allowed or the lease eventually lapses and the
// container loses the IP every rule here is keyed on. setupAllowlist already
// fails closed when the gateway cannot be detected; this guard states the same
// requirement at the point that consumes it.
func (f *NftManager) ApplyAllowlist(cfg *config.NetworkConfig, _ []string) error {
	if f.gatewayIP == "" {
		return fmt.Errorf("allowlist mode requires a gateway IP (for the DHCP renewal accept rule)")
	}

	// allowed_ports optionally caps which dports the allowlisted hosts are reachable
	// on. Validated up front so setup fails closed on a bad value. (dns_servers is
	// rejected earlier, in setupAllowlist: allowlist mode blocks all DNS by design.)
	allowedPorts, err := validateAllowedPorts(cfg.AllowedPorts)
	if err != nil {
		return err
	}
	// Compile the allowlist once — both sets are built from it, so the address set
	// and the port-scoped set share one source of truth.
	policy, err := NewAllowPolicy(cfg.AllowedDomains)
	if err != nil {
		return fmt.Errorf("failed to compile allowed_domains: %w", err)
	}

	if err := EnsureBaseRules(); err != nil {
		logWarnf("Warning: failed to ensure base rules: %v", err)
	}

	if err := f.ensureAllowlistSets(); err != nil {
		return err
	}
	if err := f.AddStaticIPs(policy.StaticCIDRs()); err != nil {
		return err
	}
	if err := f.AddStaticTuples(policy.staticTuples(), intsToPortRanges(allowedPorts)); err != nil {
		return err
	}

	// Block DNS before anything else is allowed. This is what makes the hosts file
	// authoritative: with no way to query a nameserver, the container cannot learn
	// an address the firewall has not already been told about, and the host/container
	// divergence that this whole mode exists to prevent has nowhere to occur.
	//
	// It has to be done in TWO chains. Traffic to an off-box resolver (8.8.8.8) is
	// forwarded, so the forward chain catches it — and it must be rejected BEFORE
	// the set rules, or a resolver that happens to sit inside an allowlisted CIDR
	// would be reachable on port 53 and could hand the container any address it
	// liked. Traffic to the bridge's own resolver is addressed to the host, so it
	// never traverses the forward chain at all; only an input rule can stop it.
	if err := f.blockDNS(); err != nil {
		return err
	}

	// The remaining rules are collected and applied as ONE transaction, after
	// the DNS block above is already in place (so ordering is unchanged): all
	// of them apply, or none do and the boot block keeps the container dark.
	f.beginBatch(nil)
	if err := f.addAllowlistRules(cfg, allowedPorts); err != nil {
		f.abortBatch()
		return err
	}
	var hostAccepts []hostPortAccept
	if !config.BoolVal(cfg.AllowHostAccess) {
		hostAccepts = allowlistHostAccepts(policy.staticTuples(), intsToPortRanges(allowedPorts), hostIPv4Addrs())
	}
	if err := f.addHostInputRules(cfg, config.NetworkModeAllowlist, hostAccepts); err != nil {
		f.abortBatch()
		return err
	}
	if err := f.commitBatch(); err != nil {
		return fmt.Errorf("failed to apply allowlist rules: %w", err)
	}
	return nil
}

// addAllowlistRules emits allowlist mode's forward rules after the DNS block,
// in order.
func (f *NftManager) addAllowlistRules(cfg *config.NetworkConfig, allowedPorts []int) error {
	// DHCP still has to work. The lease is what gives the container the address
	// every one of these rules is keyed on. The gateway is guaranteed present by
	// the guard above, so this rule is unconditional.
	if err := f.addRuleWithMatch(f.containerIP, f.gatewayIP+"/32",
		[]string{"udp", "dport", "{", "67,", "68", "}"}, "accept"); err != nil {
		return fmt.Errorf("failed to add gateway DHCP allow rule: %w", err)
	}

	// Private-network / link-local handling MUST precede the set-accept rules
	// below. A resolved DNS answer — or a literal allowed_domains entry — that
	// lands in a private or link-local range would otherwise be matched by the
	// set-accept rule before any reject runs, opening a DNS-rebinding path to
	// 169.254.169.254 (cloud metadata → credential theft) or to internal hosts.
	//
	// block_metadata_endpoint rejects link-local whatever
	// allow_local_network_access says, as in restricted mode. Without local
	// access, link-local stays rejected with the private ranges.
	blockMetadata := config.BoolVal(cfg.BlockMetadataEndpoint)
	if blockMetadata {
		if err := f.addRule(f.containerIP, metadataCIDR, "reject"); err != nil {
			return fmt.Errorf("failed to add metadata block rule: %w", err)
		}
	}
	if config.BoolVal(cfg.AllowLocalNetworkAccess) {
		// allowed_ports still applies to the LAN (see addLocalNetworkAllows): local
		// access opens the LAN, but only on the permitted ports when a cap is set.
		if err := f.addLocalNetworkAllows(allowedPorts); err != nil {
			return err
		}
	} else {
		for _, cidr := range allowlistPrivateCIDRs {
			if cidr == metadataCIDR && blockMetadata {
				continue
			}
			if err := f.addRule(f.containerIP, cidr, "reject"); err != nil {
				return fmt.Errorf("failed to add private/metadata block rule: %w", err)
			}
		}
	}

	// L4 accepts are port-scoped per destination (Phase 3): the concatenated set
	// carries each allowlisted address paired with the ports it may be reached on,
	// and `ip daddr . th dport @set` matches an address only on its own ports. The
	// explicit `meta l4proto { tcp, udp }` restricts these accepts to TCP and UDP
	// (covering HTTPS/git/npm and QUIC/HTTP3-over-UDP) — WITHOUT it, `th dport` alone
	// does not assert the L4 protocol, so other IP protocols (raw IP, GRE, SCTP,
	// custom proto numbers) could slip through as a covert exfil channel to an
	// allowed host. With it, they fall through to the default deny. (An entry with no
	// explicit port inherited the global allowed_ports, else all ports.)
	for _, set := range []string{staticPortSetName(f.containerIP), dynamicPortSetName(f.containerIP)} {
		if err := f.addRuleWithMatch(f.containerIP, "0.0.0.0/0",
			[]string{"meta", "l4proto", "{", "tcp,", "udp", "}", "ip", "daddr", ".", "th", "dport", "@" + set}, "accept"); err != nil {
			return fmt.Errorf("failed to add allowlist L4 rule for set %s: %w", set, err)
		}
	}

	// ICMP echo-request is allowed but rate-limited (~10/s plus nft's default burst)
	// so ordinary ping and health checks work while ICMP cannot become a
	// high-bandwidth covert channel. It has no port, so it matches the address-only
	// sets (which stay populated in parallel with the port-scoped sets above).
	// Excess echo and all other ICMP types fall through to the default deny.
	for _, set := range []string{staticSetName(f.containerIP), dynamicSetName(f.containerIP)} {
		if err := f.addRuleWithMatch(f.containerIP, "@"+set,
			[]string{"icmp", "type", "echo-request", "limit", "rate", "10/second"}, "accept"); err != nil {
			return fmt.Errorf("failed to add allowlist ICMP rule for set %s: %w", set, err)
		}
	}

	// Default deny for allowlist mode
	if err := f.addRule(f.containerIP, "0.0.0.0/0", "reject"); err != nil {
		return fmt.Errorf("failed to add default deny rule: %w", err)
	}

	return nil
}

// RemoveRules removes every host-side artefact Coi installed for this container:
// forward rules, allowlist sets and the input-chain rules. See
// DeleteCOIFilterRulesForIP, which is the shared implementation and the same path
// kill and orphan cleanup take.
func (f *NftManager) RemoveRules() error {
	return DeleteCOIFilterRulesForIP(f.containerIP)
}

// ReplaceAllowlist re-syncs the static allowlist entries for this container.
//
// It no longer rewrites rules. The rules installed by ApplyAllowlist reference
// the container's sets by name and are stable for the life of the container, so
// updating the allowlist means adding set elements — which the kernel applies
// atomically, with no window in which a stale rule shadows a fresh one.
//
// The old implementation appended a new rule set behind the still-present
// default reject and then deleted the previous handles one exec at a time; for
// the duration of that teardown, any address present only in the new set was
// rejected. That window is gone: there is nothing to tear down.
//
// Dynamic (DNS-learned) addresses are not touched here — the resolver/refresher
// path (installNames → syncResolved → AllowDynamicIPs) owns them. They are
// installed without a timeout (see dynamicElementLifetimeInterval), so an
// address that is still in use never expires out from under an open connection.
//
// This method is retained on the nftRuler interface as the static-entry re-sync
// primitive; a regression test pins that setup does not fall back to it.
func (f *NftManager) ReplaceAllowlist(cfg *config.NetworkConfig, staticCIDRs []string) error {
	if f.containerIP == "" {
		return nil
	}
	if err := f.ensureAllowlistSets(); err != nil {
		return err
	}
	// With cfg we recover the per-entry ports and re-sync BOTH sets from that single
	// source (as ApplyAllowlist does), so the address set and the port-scoped set the
	// L4 rules match stay in step. A nil cfg — only reachable via the interface, never
	// the setup path — has no port information, so it re-syncs addresses only.
	if cfg == nil {
		return f.AddStaticIPs(staticCIDRs)
	}
	allowedPorts, err := validateAllowedPorts(cfg.AllowedPorts)
	if err != nil {
		return err
	}
	policy, err := NewAllowPolicy(cfg.AllowedDomains)
	if err != nil {
		return fmt.Errorf("failed to compile allowed_domains: %w", err)
	}
	if err := f.AddStaticIPs(policy.StaticCIDRs()); err != nil {
		return err
	}
	return f.AddStaticTuples(policy.staticTuples(), intsToPortRanges(allowedPorts))
}

// EnsureBaseRules creates the ip coi table/chain and adds the shared conntrack rule.
func EnsureBaseRules() error {
	if err := ensureCOITableAndChain(); err != nil {
		return err
	}
	exists, err := nftRuleExistsWithComment("coi-base")
	if err != nil || exists {
		return err
	}
	_, err = runNFTCommand(addBaseRuleCmd()...)
	return err
}

// addBaseRuleCmd returns the nft command that adds the shared conntrack
// accept (coi-base) to the ip coi forward chain.
func addBaseRuleCmd() []string {
	return []string{
		"add", "rule", "ip", "coi", "forward",
		"ct", "state", "established,related", "accept", "comment", `"coi-base"`,
	}
}

// addForwardChainCmd returns the nft command that creates family's coi
// forward chain: hook forward at priority 10, default-accept policy.
func addForwardChainCmd(family string) []string {
	return []string{
		"add", "chain", family, "coi", "forward",
		"{", "type", "filter", "hook", "forward", "priority", "10", ";", "policy", "accept", ";", "}",
	}
}

// EnsureOpenModeRules adds an ACCEPT rule for all traffic from a container in open mode.
func EnsureOpenModeRules(containerIP string) error {
	if err := EnsureBaseRules(); err != nil {
		logWarnf("Warning: failed to ensure base rules: %v", err)
	}
	exists, err := nftRuleExistsWithComment("coi-" + containerIP)
	if err != nil {
		return err
	}
	if exists {
		return nil
	}
	_, err = runNFTCommand("add", "rule", "ip", "coi", "forward",
		"ip", "saddr", containerIP,
		"accept",
		"comment", fmt.Sprintf(`"coi-%s"`, containerIP))
	if err != nil {
		return fmt.Errorf("failed to add open mode rule: %w", err)
	}
	return nil
}

// RemoveOpenModeRules removes the ACCEPT rules for a container in open mode.
func RemoveOpenModeRules(containerIP string) error {
	if containerIP == "" {
		return nil
	}
	return deleteNFTRulesByComment("coi-" + containerIP)
}

// ApplyBootBlockRule installs a temporary drop of all IPv4 except DHCP, and of
// all IPv6, at the ingress of the instance's host NIC (a container's veth, a
// VM's tap; see installVethIngressChain) immediately after it starts, before
// any startup scripts can run.
// This closes the network gap between boot and SetupForContainer
// installing proper IP-based isolation rules.
//
// The chain is named "coi-boot-<containerName>" and must be lifted
// by RemoveBootBlockRule once proper isolation rules are in place. It is
// idempotent: calling it twice for the same container is safe.
//
// The host NIC is created by the kernel the moment Incus starts the instance,
// before DHCP assigns an IP. We poll for it here so callers do not need to
// know the timing. For a container, if it does not appear within 2 s, or nft
// or sudo is unavailable, the error is returned and the caller decides (open
// mode warns and continues, the others stop the container).
//
// A VM's tap does not exist before `incus start` (volatile.eth0.host_name is
// empty while it is stopped) and Incus offers no earlier hook, so the block
// goes in right after start; measured, the tap appears 0.8 s after the start
// command and the guest needs about 12 s more to boot to an address, with
// firmware only running meanwhile. For a VM nothing is skipped: use_sudo =
// false is an error here, as is a missing nft or a tap that does not appear
// within bootBlockTapWaitVM.
func ApplyBootBlockRule(containerName string) error {
	vm, err := instanceIsVM(containerName)
	if err != nil {
		return err
	}
	if !SudoEnabled() {
		if vm {
			return fmt.Errorf("the boot network block of VM %s needs sudo for nft, and use_sudo = false", containerName)
		}
		return nil // use_sudo=false: best-effort boot block skipped (no sudo)
	}
	if !NftInstalled() {
		return fmt.Errorf("nft not installed, boot block skipped")
	}

	// Poll for the host-side NIC — it is created when Incus sets up the
	// instance's network, typically within a few hundred ms.
	wait := bootBlockWait
	if vm {
		wait = bootBlockTapWaitVM
	}
	const pollInterval = 100 * time.Millisecond
	var vethName string
	for deadline := time.Now().Add(wait); ; {
		name, err := GetContainerVethName(containerName)
		if err == nil && name != "" {
			vethName = name
			break
		}
		if !time.Now().Add(pollInterval).Before(deadline) {
			break
		}
		time.Sleep(pollInterval)
	}
	if vethName == "" {
		return fmt.Errorf("host network interface for %s did not appear within %s", containerName, wait)
	}

	if err := installVethIngressChain(bootBlockComment(containerName), vethName, bootBlockRules); err != nil {
		return fmt.Errorf("failed to add boot block rule for %s (interface %s): %w", containerName, vethName, err)
	}
	return nil
}

// instanceIsVM reports whether the instance is a VM: from the instance-net
// cache when it holds a complete answer, else from Incus' record of its type.
// An instance Incus does not know is not a VM; any other failure is an error.
func instanceIsVM(containerName string) (bool, error) {
	if v, ok := instanceNetCache.Load(containerName); ok {
		if n, ok := v.(instanceNet); ok && time.Since(n.at) < instanceNetTTL {
			return n.vm, nil
		}
	}
	vm, err := container.InstanceIsVM(containerName)
	if errors.Is(err, container.ErrContainerNotFound) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("could not tell whether %s is a VM: %w", containerName, err)
	}
	return vm, nil
}

// How long ApplyBootBlockRule waits for the host-side NIC to appear (variables
// so tests can shorten them).
var (
	bootBlockWait      = 2 * time.Second
	bootBlockTapWaitVM = 10 * time.Second
)

// RemoveBootBlockRule removes the temporary boot-block rule installed by
// ApplyBootBlockRule. Safe to call even if no rule was ever installed.
func RemoveBootBlockRule(containerName string) error {
	if !SudoEnabled() {
		return nil // nothing was applied without sudo
	}
	return deleteVethIngressChain(bootBlockComment(containerName))
}

func bootBlockComment(containerName string) string {
	return "coi-boot-" + containerName
}

// bootBlockRules let the DHCP broadcasts through, so the container gets its
// address, and drop all other IPv4 and all IPv6. ARP passes.
var bootBlockRules = [][]string{
	{"meta", "protocol", "ip", "ip", "daddr", "255.255.255.255", "udp", "sport", "68", "udp", "dport", "67", "accept"},
	{"meta", "protocol", "ip", "counter", "drop"},
	{"meta", "protocol", "ip6", "counter", "drop"},
}

// ipv6BlockRules drop all IPv6, to any destination, the host included.
var ipv6BlockRules = [][]string{
	{"meta", "protocol", "ip6", "counter", "drop"},
}

// disableIPv6Cmd disables IPv6 in the container to prevent firewall bypass.
// All Coi IPv4 nft rules are IPv4-only; IPv6 would circumvent them entirely.
//
// NOTE: this runs an in-container sysctl, which in-container root can simply set
// back to 0 (it owns CAP_NET_ADMIN over its own netns). It is therefore
// defence-in-depth only — the enforced IPv6 boundary is the host-side drop
// installed by ApplyIPv6BlockForContainer, which the container cannot touch.
const disableIPv6Cmd = "sysctl -w net.ipv6.conf.all.disable_ipv6=1 net.ipv6.conf.default.disable_ipv6=1"

// allSteps joins shell steps into one script that runs every step and fails
// when any of them failed.
func allSteps(steps ...string) string {
	var b strings.Builder
	b.WriteString("rc=0\n")
	for _, s := range steps {
		b.WriteString(s + " || rc=1\n")
	}
	b.WriteString("exit $rc")
	return b.String()
}

func execInContainer(containerName, cmd string) error {
	mgr := container.NewManager(containerName)
	_, err := mgr.ExecCommand(cmd, container.ExecCommandOptions{Capture: true})
	return err
}

func ipv6BlockComment(containerName string) string {
	return "coi6-" + containerName
}

// ApplyIPv6BlockForContainer installs a host-side nft chain that drops ALL
// IPv6 traffic arriving from the container's host-side veth.
//
// This is the enforced IPv6 boundary. Because the chain lives in the host's
// netdev table bound to the veth (Coi never assigns the container an IPv6
// address, so address-based matching is impossible anyway), in-container root
// cannot remove it or bypass it by re-enabling IPv6. It must
// be called after the container is running so its veth exists. Used in
// restricted and allowlist modes; open mode skips it by design (the user opted
// into unrestricted egress).
func ApplyIPv6BlockForContainer(containerName string) error {
	if !NftInstalled() {
		return fmt.Errorf("nft not installed, IPv6 block skipped")
	}
	vethName, err := GetContainerVethName(containerName)
	if err != nil {
		return fmt.Errorf("could not resolve veth for IPv6 block on %s: %w", containerName, err)
	}
	if vethName == "" {
		return fmt.Errorf("could not resolve veth for IPv6 block on %s: no host-side veth", containerName)
	}
	if err := installVethIngressChain(ipv6BlockComment(containerName), vethName, ipv6BlockRules); err != nil {
		return fmt.Errorf("failed to install IPv6 block rule for %s (veth %s): %w", containerName, vethName, err)
	}
	return nil
}

// installVethIngressChain makes chain the netdev coi chain hooked on the
// ingress of vethName, holding rules (each tagged with comment chain).
//
// Ingress, not the forward hook: traffic routed out of a bridge reaches the
// forward hook with iifname set to the bridge, never the bridge port, so an
// iifname match on the veth there matches nothing. Ingress also catches
// traffic to the host itself.
//
// Incus gives the container a new veth on every start, and a chain left
// behind by a stop that skipped cleanup is bound to a veth that no longer
// exists. Keep the chain only if it is already bound to this veth; otherwise
// replace it in one transaction.
func installVethIngressChain(chain, vethName string, rules [][]string) error {
	var cmds [][]string
	if output, err := runNFTCommand("list", "chain", "netdev", "coi", chain); err == nil {
		if ingressChainDevice(string(output)) == vethName {
			return nil
		}
		cmds = append(cmds, []string{"delete", "chain", "netdev", "coi", chain})
	}
	return runNFTScript(append(cmds, vethIngressChainCmds(chain, vethName, rules)...))
}

// vethIngressChainCmds builds the nft commands that create chain on the
// ingress of vethName with rules. Pure, for testing.
func vethIngressChainCmds(chain, vethName string, rules [][]string) [][]string {
	cmds := [][]string{
		{"add", "table", "netdev", "coi"},
		{
			"add", "chain", "netdev", "coi", chain,
			"{", "type", "filter", "hook", "ingress", "device", fmt.Sprintf(`"%s"`, vethName),
			"priority", "-500", ";", "policy", "accept", ";", "}",
		},
	}
	for _, r := range rules {
		cmd := append([]string{"add", "rule", "netdev", "coi", chain}, r...)
		cmds = append(cmds, append(cmd, "comment", fmt.Sprintf(`"%s"`, chain)))
	}
	return cmds
}

// ingressChainDevice returns the device an `nft list chain netdev coi <chain>`
// listing is bound to, or "" when it names none. Pure, for testing.
func ingressChainDevice(output string) string {
	const marker = `device "`
	i := strings.Index(output, marker)
	if i == -1 {
		return ""
	}
	rest := output[i+len(marker):]
	end := strings.Index(rest, `"`)
	if end == -1 {
		return ""
	}
	return rest[:end]
}

// deleteVethIngressChain removes chain from the netdev coi table. A missing
// chain (or table) is not an error.
func deleteVethIngressChain(chain string) error {
	_, err := runNFTCommand("delete", "chain", "netdev", "coi", chain)
	if err != nil && strings.Contains(err.Error(), "No such file or directory") {
		return nil
	}
	return err
}

// RemoveIPv6BlockForContainer removes the host-side IPv6 drop chain installed
// by ApplyIPv6BlockForContainer, and the coi6-<name> rule older coi versions
// put in the ip6 coi forward chain. Safe to call even if none was installed.
func RemoveIPv6BlockForContainer(containerName string) error {
	if !SudoEnabled() {
		return nil
	}
	if err := deleteVethIngressChain(ipv6BlockComment(containerName)); err != nil {
		return err
	}
	return deleteNFTRulesByCommentFamily("ip6", ipv6BlockComment(containerName))
}

// ListDropChainContainers returns the container names that own a coi6-<name>
// or coi-boot-<name> chain in the netdev coi table, a coi-iso-<name> chain in
// the bridge coi table (bridge_isolation.go), or a coi6-<name> rule
// older coi versions put in the ip6 coi forward chain. Used by orphan
// detection to find drop chains whose containers are no longer running.
func ListDropChainContainers() ([]string, error) {
	var names []string
	if output, err := runNFTCommand("list", "table", "netdev", "coi"); err == nil {
		names = parseDropChainContainers(string(output))
	}
	if output, err := runNFTCommand("list", "table", "bridge", "coi"); err == nil {
		for _, n := range parseBridgeIsolationContainers(string(output)) {
			if !slices.Contains(names, n) {
				names = append(names, n)
			}
		}
	}
	if output, err := runNFTCommand("list", "chain", "ip6", "coi", "forward"); err == nil {
		for _, n := range parseLegacyIP6RuleContainers(string(output)) {
			if !slices.Contains(names, n) {
				names = append(names, n)
			}
		}
	}
	return names, nil
}

// parseLegacyIP6RuleContainers extracts the unique container names from the
// coi6-<name> rule comments in `nft list chain ip6 coi forward` output (rules
// of older coi versions). Pure, for testing.
func parseLegacyIP6RuleContainers(output string) []string {
	var names []string
	for _, line := range strings.Split(output, "\n") {
		const prefix = `comment "coi6-`
		idx := strings.Index(line, prefix)
		if idx == -1 {
			continue
		}
		rest := line[idx+len(prefix):]
		end := strings.Index(rest, `"`)
		if end == -1 {
			continue
		}
		if name := rest[:end]; name != "" && !slices.Contains(names, name) {
			names = append(names, name)
		}
	}
	return names
}

// parseDropChainContainers extracts the unique container names from the
// coi6-<name> and coi-boot-<name> chains in `nft list table netdev coi`
// output. Pure, for testing.
func parseDropChainContainers(output string) []string {
	var names []string
	seen := make(map[string]bool)
	for _, line := range strings.Split(output, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 || fields[0] != "chain" {
			continue
		}
		var name string
		switch chain := strings.Trim(fields[1], `"`); {
		case strings.HasPrefix(chain, "coi6-"):
			name = strings.TrimPrefix(chain, "coi6-")
		case strings.HasPrefix(chain, "coi-boot-"):
			name = strings.TrimPrefix(chain, "coi-boot-")
		}
		if name != "" && !seen[name] {
			seen[name] = true
			names = append(names, name)
		}
	}
	return names
}

// addRule appends a nftables rule to ip coi forward for this container.
// Rules are appended in call order, so callers must invoke addRule from most-specific
// to least-specific (gateway → allowlist → private network block → default).
func (f *NftManager) addRule(source, destination, action string) error {
	return f.addRuleWithMatch(source, destination, nil, action)
}

// addRuleWithMatch is addRule with an optional extra match clause inserted
// between the daddr match and the action (e.g. an L4 protocol / ICMP-type
// constraint). match is a slice of nft tokens; nil/empty behaves like addRule.
//
// A reject also adds the tcpReset rule ahead of it.
func (f *NftManager) addRuleWithMatch(source, destination string, match []string, action string) error {
	if action == "reject" {
		if err := f.addForwardRule(source, destination, match, tcpReset); err != nil {
			return err
		}
	}
	return f.addForwardRule(source, destination, match, []string{action})
}

// addForwardRule adds one rule to the coi forward chain (or the open batch).
func (f *NftManager) addForwardRule(source, destination string, match, verdict []string) error {
	args := []string{
		"add", "rule", "ip", "coi", "forward",
		"ip", "saddr", source,
	}
	// 0.0.0.0/0 matches all destinations — omit the daddr match for cleaner nft syntax
	if destination != "0.0.0.0/0" {
		args = append(args, "ip", "daddr", destination)
	}
	args = append(args, match...)
	args = append(args, verdict...)
	args = append(args, "comment", fmt.Sprintf(`"coi-%s"`, f.containerIP))
	if f.batch != nil {
		f.batch = append(f.batch, args)
		return nil
	}
	if _, err := runNFTCommand(args...); err != nil {
		return fmt.Errorf("nft rule add failed: %w", err)
	}
	return nil
}

// ensureCOITableAndChain creates the ip coi table and forward chain if absent.
// The chain hooks into the forward path at priority 10, which runs after the
// nftmonitor chain at priority 0 so traffic is logged before being filtered.
func ensureCOITableAndChain() error {
	if _, err := runNFTCommand("add", "table", "ip", "coi"); err != nil {
		return fmt.Errorf("failed to create nft table ip coi: %w", err)
	}
	// nft add chain with hook spec fails if the chain already exists — check first.
	if _, err := runNFTCommand("list", "chain", "ip", "coi", "forward"); err == nil {
		return nil
	}
	_, err := runNFTCommand(addForwardChainCmd("ip")...)
	if err != nil {
		return fmt.Errorf("failed to create nft chain ip coi forward: %w", err)
	}
	return nil
}

// nftRuleExistsWithComment returns true if any rule in ip coi forward carries the given comment.
func nftRuleExistsWithComment(comment string) (bool, error) {
	return nftRuleExistsWithCommentFamily("ip", comment)
}

// nftRuleExistsWithCommentFamily is the family-aware variant of
// nftRuleExistsWithComment ("ip" for IPv4, "ip6" for IPv6).
func nftRuleExistsWithCommentFamily(family, comment string) (bool, error) {
	output, err := runNFTCommand("list", "chain", family, "coi", "forward")
	if err != nil {
		return false, nil // chain doesn't exist yet
	}
	return strings.Contains(string(output), fmt.Sprintf(`comment "%s"`, comment)), nil
}

// nftGetHandlesByCommentFamily is the family-aware variant of
// nftGetHandlesByComment ("ip" for IPv4, "ip6" for IPv6).
func nftGetHandlesByCommentFamily(family, comment string) ([]string, error) {
	output, err := runNFTCommand("-a", "list", "chain", family, "coi", "forward")
	if err != nil {
		// A chain that was never created holds no rules — treating it as an
		// error made deleteNFTRulesByCommentFamily spin all 8 retry rounds
		// (~2s + 8 warnings) on hosts that never ran the family in question
		// (e.g. the ip6 chain in open network mode). Same for disabled sudo:
		// without it nothing can be listed OR deleted, so retrying is pure
		// stall. Both mean "nothing to delete here".
		msg := err.Error()
		if strings.Contains(msg, "No such file or directory") || strings.Contains(msg, "sudo disabled") {
			return nil, nil
		}
		return nil, err
	}
	var handles []string
	for _, line := range strings.Split(string(output), "\n") {
		if strings.Contains(line, fmt.Sprintf(`comment "%s"`, comment)) {
			if h := extractNFTHandle(line); h != "" {
				handles = append(handles, h)
			}
		}
	}
	return handles, nil
}

// deleteNFTRulesByComment removes all rules in ip coi forward that carry the given comment.
// It loops up to maxRounds times, re-scanning handles after each pass, so transient nft
// lock failures and any handles missed in earlier scans are retried automatically.
func deleteNFTRulesByComment(comment string) error {
	return deleteNFTRulesByCommentFamily("ip", comment)
}

// deleteNFTRulesByCommentFamily is the family-aware variant of
// deleteNFTRulesByComment ("ip" for IPv4, "ip6" for IPv6).
func deleteNFTRulesByCommentFamily(family, comment string) error {
	const (
		maxRounds = 8
		delay     = 300 * time.Millisecond
	)
	// Back off only after a failed list or delete (a transient nft lock). A
	// clean round re-lists at once: the re-list is the verification that
	// every matching rule is gone, and sleeping before it cost 300 ms on
	// every boot-block lift and stale-rule purge for nothing.
	backoff := false
	for round := 0; round < maxRounds; round++ {
		if backoff {
			time.Sleep(delay)
		}
		backoff = false
		handles, err := nftGetHandlesByCommentFamily(family, comment)
		if err != nil {
			logWarnf("Warning: nft list failed (round %d/%d): %v, retrying...", round+1, maxRounds, err)
			backoff = true
			continue
		}
		if len(handles) == 0 {
			return nil
		}
		for _, h := range handles {
			if _, delErr := runNFTCommand("delete", "rule", family, "coi", "forward", "handle", h); delErr != nil {
				logWarnf("Warning: failed to delete nft rule handle %s (round %d/%d): %v", h, round+1, maxRounds, delErr)
				backoff = true
			}
		}
	}
	return nil
}

// ListCOIFilterRuleIPs returns a map of container IP → rule handles from ip coi forward.
// Used by orphan detection to find rules whose containers are no longer running.
func ListCOIFilterRuleIPs() (map[string][]string, error) {
	output, err := runNFTCommand("-a", "list", "chain", "ip", "coi", "forward")
	if err != nil {
		return nil, nil
	}
	result := make(map[string][]string)
	for _, line := range strings.Split(string(output), "\n") {
		const prefix = `comment "coi-`
		idx := strings.Index(line, prefix)
		if idx == -1 {
			continue
		}
		rest := line[idx+len(prefix):]
		end := strings.Index(rest, `"`)
		if end == -1 {
			continue
		}
		ip := rest[:end]
		if ip == "base" {
			continue
		}
		if h := extractNFTHandle(line); h != "" {
			result[ip] = append(result[ip], h)
		}
	}
	return result, nil
}

// DeleteCOIFilterRulesForIP removes every host-side artefact Coi installed for a
// container IP: its forward rules, then its input-chain rules (host filter and
// DNS block), then its allowlist sets.
//
// This is the single teardown entry point used by kill, orphan cleanup and
// setup's stale-rule purge, so it must account for everything the modes
// create: forward rules, input-chain rules, and the two allowlist sets.
//
// Rules go first, in both chains — the kernel refuses to drop a set that a rule
// still references.
//
// It is safe for containers that never had sets or input rules (open mode):
// removing something that was never created is a no-op.
func DeleteCOIFilterRulesForIP(ip string) error {
	if ip == "" {
		return nil
	}
	// The transaction fails as a whole when a rule it names is already gone
	// (another cleanup raced this one) or nft is briefly locked; the
	// per-chain deletes below re-list and retry.
	if rules, _, err := coiChainRules("coi-" + ip); err == nil {
		cmds := append(deleteChainRuleCmds("forward", rules["forward"]), deleteChainRuleCmds("input", rules["input"])...)
		if runNFTScript(cmds) == nil {
			return removeAllowlistSetsForIP(ip)
		}
	}
	if err := deleteNFTRulesByComment("coi-" + ip); err != nil {
		return err
	}
	if err := removeInputRulesForIP(ip); err != nil {
		return err
	}
	return removeAllowlistSetsForIP(ip)
}

// GetContainerIP retrieves the IPv4 address of an instance from Incus. It
// retries for up to 30 seconds waiting for DHCP to assign an IP to a container,
// vmIPWaitSeconds for a VM (see getContainerIPWait).
func GetContainerIP(containerName string) (string, error) {
	return getContainerIPWait(containerName, 30, vmIPWaitSeconds, true)
}

// vmIPWaitSeconds is how long GetContainerIP waits for a VM's address. A VM
// has none until its guest has booted, run incus-agent and taken a DHCP lease:
// measured about 12 s after `incus start`, and slower on a loaded host. Until
// it appears the boot block stays in place, so waiting costs no exposure.
const vmIPWaitSeconds = 120

// GetContainerIPFast retrieves the instance IP with minimal retries, for
// teardown and cleanup: it removes rules keyed by that IP, so it must never
// wait on the guest. For a VM it is the host-side lease (state.network.eth0 by
// MAC) with NO guest confirmation: a hung or hostile guest cannot make its
// IP-keyed ACCEPT rules outlive it.
func GetContainerIPFast(containerName string) (string, error) {
	return getContainerIPWait(containerName, 3, 3, false)
}

// GetContainerIPWithRetries retrieves the IPv4 address, waiting up to
// maxRetries seconds for DHCP. It polls every ipPollInterval rather than once
// a second: on a just-(re)started container the lease usually lands a few
// hundred ms after start, and a 1 s step turned that into a full extra second
// of every launch.
func GetContainerIPWithRetries(containerName string, maxRetries int) (string, error) {
	return getContainerIPWait(containerName, maxRetries, maxRetries, true)
}

// getContainerIPWait polls for the instance's IPv4 address for containerSecs
// seconds, or vmSecs when it is a VM. The wait ends in an error naming the
// instance and the wait: never an empty address. confirm is whether a VM's
// lease must also be confirmed by its guest (confirmVMGuestIPv4): true when the
// address is about to get rules, false for teardown and cleanup.
func getContainerIPWait(containerName string, containerSecs, vmSecs int, confirm bool) (string, error) {
	start := time.Now()
	secs := containerSecs
	var lastErr error
	for {
		n, err := lookupInstanceNet(containerName)
		if err == nil {
			if n.vm {
				secs = vmSecs
			}
			switch {
			case n.ip != "" && (!n.vm || !confirm):
				return n.ip, nil
			case n.ip != "" && confirmVMGuestIPv4(containerName, n.hwaddr, n.ip):
				return n.ip, nil
			case n.vm:
				err = fmt.Errorf("VM %s has no confirmed IPv4 address (lease %q; the guest must report it on its NIC %s)", containerName, n.ip, n.hwaddr)
			default:
				err = fmt.Errorf("no IPv4 address found for %s", containerName)
			}
		}
		lastErr = err
		deadline := start.Add(time.Duration(secs) * ipWaitUnit)
		interval := ipPollInterval
		if n.vm && confirm {
			interval = vmConfirmInterval
		}
		if secs <= 1 || !time.Now().Add(interval).Before(deadline) {
			break
		}
		time.Sleep(interval)
	}
	return "", fmt.Errorf("timeout waiting for the IP of %s after %d seconds: %w", containerName, secs, lastErr)
}

// ipWaitUnit is the length of one "second" of the wait arguments of
// getContainerIPWait; tests shorten it, nothing else changes it.
var ipWaitUnit = time.Second

// ipPollInterval is how often GetContainerIPWithRetries re-checks for a lease.
const ipPollInterval = 200 * time.Millisecond

// vmConfirmInterval is how often a VM's lease is re-confirmed with the guest
// (an incus exec per attempt), instead of ipPollInterval.
var vmConfirmInterval = 1 * time.Second

// instanceNet is an instance's eth0 IPv4 address, host-side NIC name (a
// container's veth or a VM's tap) and the Incus network eth0 is attached to.
type instanceNet struct {
	ip, veth, network string
	vm                bool
	hwaddr            string // a VM's eth0 MAC (volatile.eth0.hwaddr)
	at                time.Time
}

// instanceNetCache remembers complete (IPv4 + veth) answers briefly: one
// launch asks for the IP and the veth 3-4 times (boot block, mode setup,
// IPv6 block, [[network.hosts]]), each an instance state query.
// Only complete answers are cached, so a container still waiting for its DHCP
// lease is always re-queried, and the short TTL covers just one launch.
var instanceNetCache sync.Map // container name -> instanceNet

const instanceNetTTL = 5 * time.Second

// lookupInstanceNet returns the container's eth0 IPv4 address, veth name and
// network (any may be empty) from one instance query.
func lookupInstanceNet(containerName string) (instanceNet, error) {
	if v, ok := instanceNetCache.Load(containerName); ok {
		// The veth is recreated on every container start: only trust a cached
		// answer whose veth still exists on the host.
		if n, ok := v.(instanceNet); ok && time.Since(n.at) < instanceNetTTL && hostInterfaceExists(n.veth) {
			return n, nil
		}
		instanceNetCache.Delete(containerName)
	}
	output, err := container.ContainerFullJSON(containerName)
	if errors.Is(err, container.ErrContainerNotFound) {
		return instanceNet{}, nil
	}
	if err != nil {
		return instanceNet{}, fmt.Errorf("failed to get container info: %w", err)
	}
	n, err := parseInstanceNet(output)
	if err != nil {
		return instanceNet{}, err
	}
	if n.ip != "" && n.veth != "" {
		n.at = time.Now()
		instanceNetCache.Store(containerName, n)
	}
	if hostInterfaceExists(n.veth) {
		recordHostVeth(n.veth)
	}
	return n, nil
}

// hostInterfaceExists reports whether a network interface exists on the host.
func hostInterfaceExists(name string) bool {
	if name == "" || strings.ContainsAny(name, "/.") {
		return false
	}
	_, err := os.Stat("/sys/class/net/" + name)
	return err == nil
}

// parseInstanceNet extracts eth0's IPv4 address, host_name and network from
// `/1.0/instances/<name>?recursion=1` JSON. The network is the expanded eth0
// device's `network`, or its `parent` for a bridged NIC without one. Other
// NICs (macvlan, ipvlan, routed, physical) name a host NIC as `parent`, not a
// bridge: no network.
//
// A container's state.network is keyed by the device name (eth0). A VM's is
// keyed by the GUEST interface name (enp5s0), reported by incus-agent, so the
// VM's interface is the one whose hwaddr is the device's volatile.eth0.hwaddr
// (see parseVMNet), never "the first inet".
func parseInstanceNet(output string) (instanceNet, error) {
	var c struct {
		Type            string                       `json:"type"`
		ExpandedConfig  map[string]string            `json:"expanded_config"`
		ExpandedDevices map[string]map[string]string `json:"expanded_devices"`
		State           struct {
			Network map[string]struct {
				Hwaddr    string `json:"hwaddr"`
				HostName  string `json:"host_name"`
				Addresses []struct {
					Family  string `json:"family"`
					Address string `json:"address"`
				} `json:"addresses"`
			} `json:"network"`
		} `json:"state"`
	}
	if err := json.Unmarshal([]byte(output), &c); err != nil {
		return instanceNet{}, fmt.Errorf("failed to parse container info: %w", err)
	}
	var n instanceNet
	if dev := c.ExpandedDevices["eth0"]; dev["network"] != "" {
		n.network = dev["network"]
	} else if dev["nictype"] == "bridged" {
		n.network = dev["parent"]
	}
	if c.Type == container.IncusTypeVM {
		n.vm = true
		n.veth = c.ExpandedConfig["volatile.eth0.host_name"]
		var nics []guestNIC
		for name, nic := range c.State.Network {
			g := guestNIC{name: name, hwaddr: nic.Hwaddr}
			for _, a := range nic.Addresses {
				if a.Family == "inet" {
					g.v4 = append(g.v4, a.Address)
				}
			}
			nics = append(nics, g)
		}
		n.hwaddr = c.ExpandedConfig["volatile.eth0.hwaddr"]
		ip, err := vmNICIPv4(n.hwaddr, nics)
		if err != nil {
			return instanceNet{}, err
		}
		n.ip = ip
		return n, nil
	}
	if eth0, ok := c.State.Network["eth0"]; ok {
		n.veth = eth0.HostName
		for _, addr := range eth0.Addresses {
			if addr.Family == "inet" {
				n.ip = addr.Address
				break
			}
		}
	}
	return n, nil
}

// guestNIC is one interface a VM's incus-agent reports.
type guestNIC struct {
	name, hwaddr string
	v4           []string
}

// vmNICIPv4 returns the IPv4 address Incus reports on the NIC with the VM's
// eth0 MAC, or "" when there is none.
//
// Where it comes from depends on the VM. With incus-agent queried for state,
// state.network lists the GUEST's interfaces (enp5s0). A coi VM is created with
// security.agent.metrics=false, so the agent is not queried: state.network is
// a single synthesized "eth0" (the device name) holding the DHCP lease of the
// MAC. Either way the match is by MAC, never by name and never "the first
// inet". The address is only a candidate: a lease can be a previous boot's, so
// it is used only once the guest confirms it (confirmVMGuestIPv4).
func vmNICIPv4(hwaddr string, nics []guestNIC) (string, error) {
	if hwaddr == "" {
		return "", nil
	}
	found := ""
	for _, nic := range nics {
		if nic.name == "lo" || !strings.EqualFold(nic.hwaddr, hwaddr) {
			continue
		}
		for _, a := range nic.v4 {
			if found != "" && found != a {
				return "", fmt.Errorf("the instance record has two IPv4 addresses (%s, %s) on the NIC with MAC %s", found, a, hwaddr)
			}
			found = a
		}
	}
	return found, nil
}

// guestIPAddrJSON lists the guest's interfaces; vmGuestAddrs runs it in the
// guest (variable so tests can fake the exec).
// (Not -4: iproute2 leaves the MAC out of a family-filtered listing.)
const guestIPAddrJSON = "ip -j addr show"

// The guest is untrusted: each attempt is cut off after vmGuestExecTimeout, and
// output over vmGuestExecMaxBytes is an error. Either means "not confirmed" (the
// address is not used), so a hung or chatty guest costs its own start, never a
// hang or an unbounded buffer on the host.
var vmGuestAddrs = func(containerName string) (string, error) {
	return container.IncusOutputBounded(vmGuestExecTimeout, vmGuestExecMaxBytes,
		"exec", containerName, "--", "bash", "-c", guestIPAddrJSON)
}

// Bounds of one guest address query; variables so tests can shrink them.
var (
	vmGuestExecTimeout  = 5 * time.Second
	vmGuestExecMaxBytes = 1 << 20
)

// confirmVMGuestIPv4 reports whether the guest itself has ip on the interface
// with the MAC hwaddr. It is a VETO ONLY, never a source: the address comes
// from the host side (the lease Incus reports for the NIC's MAC), and the guest
// can only agree that it holds that address now, which filters out the previous
// boot's stale lease. Whatever the guest reports, no address it names is ever
// returned or used: a guest that lies, or names another address, merely fails
// its own start (the wait times out with no IP and no rules for it). It asks
// through incus-agent (exec works with security.agent.metrics=false); an agent
// that is not up yet is "not confirmed" and the caller keeps waiting. Teardown
// and cleanup never call it (GetContainerIPFast).
func confirmVMGuestIPv4(containerName, hwaddr, ip string) bool {
	out, err := vmGuestAddrs(containerName)
	if err != nil {
		return false
	}
	var ifs []struct {
		Address  string `json:"address"`
		AddrInfo []struct {
			Family string `json:"family"`
			Local  string `json:"local"`
		} `json:"addr_info"`
	}
	if json.Unmarshal([]byte(out), &ifs) != nil {
		return false
	}
	for _, i := range ifs {
		if !strings.EqualFold(i.Address, hwaddr) {
			continue
		}
		for _, a := range i.AddrInfo {
			if a.Family == "inet" && a.Local == ip {
				return true
			}
		}
	}
	return false
}

// NftInstalled checks if the nft binary is installed
func NftInstalled() bool {
	_, err := exec.LookPath("nft")
	return err == nil
}

// NftAvailable checks if nft is available and passwordless sudo is configured.
// Returns false without probing when sudo is disabled (use_sudo=false), so no
// callsite that gates on NftAvailable() ever shells out to sudo.
func NftAvailable() bool {
	if !SudoEnabled() {
		return false
	}
	cmd := exec.Command("sudo", "-n", "nft", "list", "tables")
	return cmd.Run() == nil
}

// NftPasswordlessSudo reports whether `sudo nft` works WITHOUT a password —
// i.e. a NOPASSWD rule is in effect — ignoring any cached sudo credential
// (`sudo -k -n`). NftAvailable can't tell those apart: right after the user
// typed a sudo password it succeeds for ~15 minutes, then isolation breaks.
// Health checks use this; runtime keeps NftAvailable (a cached credential does
// work for the moment).
func NftPasswordlessSudo() bool {
	if !SudoEnabled() {
		return false
	}
	return runSudoProbe("-k", "-n", "nft", "list", "tables") == nil
}

// runSudoProbe runs `sudo <args>`; a package var so tests can observe the args.
var runSudoProbe = func(args ...string) error {
	return exec.Command("sudo", args...).Run() //nolint:gosec // fixed args from NftPasswordlessSudo
}

// NftUsable reports whether Coi can actually use nft for the given config:
// config must permit sudo (`[network] use_sudo` != false) AND the passwordless
// sudo probe must succeed. When use_sudo=false this returns false without ever
// invoking sudo, so Coi behaves as if passwordless sudo were unavailable.
func NftUsable(cfg *config.NetworkConfig) bool {
	return cfg.SudoAllowed() && NftAvailable()
}

// UfwInstalled checks if the ufw binary is installed
func UfwInstalled() bool {
	_, err := exec.LookPath("ufw")
	return err == nil
}

// UfwActive checks if ufw is active.
func UfwActive() bool {
	if err := exec.Command("systemctl", "is-active", "--quiet", "ufw").Run(); err == nil {
		return true
	}
	out, err := exec.Command("sudo", "-n", "ufw", "status").CombinedOutput()
	if err != nil {
		return false
	}
	return strings.Contains(string(out), "Status: active")
}

// MasqueradeEnabled checks if the Incus bridge has NAT (masquerade) enabled.
// Incus manages masquerade natively via its bridge config; no extra firewall daemon needed.
// ipv4.nat defaults to true for Incus-managed bridges; an unset/empty value
// means the default (enabled), so only an explicit "false" means disabled.
func MasqueradeEnabled() bool {
	bridgeName, err := GetIncusBridgeName()
	if err != nil {
		return false
	}
	output, err := container.IncusOutput("network", "get", bridgeName, "ipv4.nat")
	if err != nil {
		return false
	}
	val := strings.TrimSpace(output)
	return val != "false" // empty string = default = enabled
}

// BridgeInTrustedZone checks whether the Incus bridge has iptables FORWARD ACCEPT
// rules in place (the nft-based replacement for iptables bridge forwarding rules).
// Returns (inZone, bridgeName, error).
func BridgeInTrustedZone() (bool, string, error) {
	bridgeName, err := GetIncusBridgeName()
	if err != nil {
		return false, "", fmt.Errorf("could not determine bridge name: %w", err)
	}
	return IptablesBridgeRulesExist(bridgeName), bridgeName, nil
}

// EnsureBridgeInTrustedZone ensures the Incus bridge has iptables FORWARD ACCEPT
// rules so containers can obtain IPs via DHCP even when the FORWARD policy is DROP.
// When sudo refuses iptables, it asks for nothing if the FORWARD chain already
// accepts the bridge's traffic. It acts once per process and bridge: later
// calls return (false, bridgeName, nil).
// The bridge is the default profile's, which a container launched next gets;
// once the container exists, use EnsureContainerBridgeInTrustedZone.
// Returns (changed, bridgeName, error).
func EnsureBridgeInTrustedZone() (bool, string, error) {
	bridgeName, err := GetIncusBridgeName()
	if err != nil {
		return false, "", fmt.Errorf("could not determine bridge name: %w", err)
	}
	return ensureBridgeForwardOnce(bridgeName)
}

// EnsureContainerBridgeInTrustedZone is EnsureBridgeInTrustedZone for the
// network the container's eth0 is attached to. When that network cannot be
// determined, it adds no rules and returns an error.
func EnsureContainerBridgeInTrustedZone(containerName string) (bool, string, error) {
	bridgeName, err := ContainerNetworkName(containerName)
	if err != nil {
		return false, "", fmt.Errorf("could not determine bridge name: %w", err)
	}
	return ensureBridgeForwardOnce(bridgeName)
}

// ContainerNetworkName returns the Incus network the container's eth0 is
// attached to, or an error when it has none.
func ContainerNetworkName(containerName string) (string, error) {
	n, err := lookupInstanceNet(containerName)
	if err != nil {
		return "", err
	}
	if n.network == "" {
		return "", fmt.Errorf("no eth0 network found for container %s", containerName)
	}
	return n.network, nil
}

// IptablesAvailable checks if the iptables binary is installed
func IptablesAvailable() bool {
	_, err := exec.LookPath("iptables")
	return err == nil
}

// ForwardPolicyIsDrop checks if the iptables FORWARD chain policy is DROP
func ForwardPolicyIsDrop() bool {
	if !SudoEnabled() {
		return false // can't (and won't) probe iptables without sudo
	}
	cmd := exec.Command("sudo", "-n", "iptables", "-L", "FORWARD", "-n")
	output, err := cmd.Output()
	if err != nil {
		return false
	}
	lines := strings.SplitN(string(output), "\n", 2)
	if len(lines) == 0 {
		return false
	}
	return strings.Contains(lines[0], "policy DROP")
}

// NeedsIptablesFallback returns true when nft is not available but
// the FORWARD chain policy is DROP and iptables is available as a fallback
func NeedsIptablesFallback() bool {
	if !SudoEnabled() {
		return false // iptables fallback also needs sudo
	}
	return !NftAvailable() && ForwardPolicyIsDrop() && IptablesAvailable()
}

// GetIncusBridgeName extracts the bridge/network name from the Incus default profile
func GetIncusBridgeName() (string, error) {
	bridgeNameMu.Lock()
	defer bridgeNameMu.Unlock()
	if bridgeName != "" {
		return bridgeName, nil
	}
	name, err := lookupIncusBridgeName()
	if err == nil {
		bridgeName = name
	}
	return name, err
}

// bridgeName memoizes GetIncusBridgeName's answer for the process: the default
// profile's network doesn't change under a running coi, and a launch may ask
// for it more than once. Only successes are kept.
var (
	bridgeNameMu sync.Mutex
	bridgeName   string
)

func lookupIncusBridgeName() (string, error) {
	profileOutput, err := container.IncusOutput("profile", "device", "show", "default")
	if err != nil {
		return "", fmt.Errorf("failed to get default profile: %w", err)
	}

	lines := strings.Split(profileOutput, "\n")
	for i, line := range lines {
		if strings.TrimSpace(line) == "eth0:" {
			for j := i + 1; j < len(lines) && j < i+10; j++ {
				if strings.Contains(lines[j], "network:") {
					parts := strings.Split(lines[j], ":")
					if len(parts) >= 2 {
						return strings.TrimSpace(parts[1]), nil
					}
				}
			}
			break
		}
	}
	return "", fmt.Errorf("could not determine network/bridge name from default profile")
}

// EnsureIptablesBridgeRules idempotently adds FORWARD ACCEPT rules for the
// given bridge interface. The rules are tagged with a comment so they can be
// identified for cleanup.
func EnsureIptablesBridgeRules(bridgeName string) error {
	_, err := insertIptablesBridgeRules(bridgeName)
	return err
}

// insertIptablesBridgeRules is EnsureIptablesBridgeRules that also reports
// whether it inserted a rule.
func insertIptablesBridgeRules(bridgeName string) (bool, error) {
	rules := [][]string{
		{"-i", bridgeName, "-j", "ACCEPT", "-m", "comment", "--comment", bridgeForwardComment},
		{"-o", bridgeName, "-j", "ACCEPT", "-m", "comment", "--comment", bridgeForwardComment},
	}

	inserted := false
	for _, ruleSpec := range rules {
		if iptablesRuleExists("FORWARD", ruleSpec...) {
			continue
		}
		args := append([]string{"-n", "iptables", "-I", "FORWARD"}, ruleSpec...)
		cmd := exec.Command("sudo", args...)
		output, err := cmd.CombinedOutput()
		if err != nil {
			return inserted, fmt.Errorf("failed to add iptables rule: %s: %w", strings.TrimSpace(string(output)), err)
		}
		inserted = true
	}
	return inserted, nil
}

// RemoveIptablesBridgeRules removes the coi-bridge-forward iptables rules.
func RemoveIptablesBridgeRules(bridgeName string) error {
	rules := [][]string{
		{"-i", bridgeName, "-j", "ACCEPT", "-m", "comment", "--comment", bridgeForwardComment},
		{"-o", bridgeName, "-j", "ACCEPT", "-m", "comment", "--comment", bridgeForwardComment},
	}

	for _, ruleSpec := range rules {
		if !iptablesRuleExists("FORWARD", ruleSpec...) {
			continue
		}
		args := append([]string{"-n", "iptables", "-D", "FORWARD"}, ruleSpec...)
		cmd := exec.Command("sudo", args...)
		output, err := cmd.CombinedOutput()
		if err != nil {
			return fmt.Errorf("failed to remove iptables rule: %s: %w", strings.TrimSpace(string(output)), err)
		}
	}
	return nil
}

// IptablesBridgeRulesExist checks whether the coi-bridge-forward rules exist
func IptablesBridgeRulesExist(bridgeName string) bool {
	inRule := iptablesRuleExists("FORWARD",
		"-i", bridgeName, "-j", "ACCEPT", "-m", "comment", "--comment", bridgeForwardComment)
	outRule := iptablesRuleExists("FORWARD",
		"-o", bridgeName, "-j", "ACCEPT", "-m", "comment", "--comment", bridgeForwardComment)
	return inRule && outRule
}

func iptablesRuleExists(chain string, ruleSpec ...string) bool {
	args := append([]string{"-n", "iptables", "-C", chain}, ruleSpec...)
	cmd := exec.Command("sudo", args...)
	return cmd.Run() == nil
}

// IsDockerRunning checks if the Docker daemon is running
func IsDockerRunning() bool {
	if exec.Command("systemctl", "is-active", "--quiet", "docker").Run() == nil {
		return true
	}
	return exec.Command("pgrep", "-x", "dockerd").Run() == nil
}

// GetContainerVethName retrieves the host-side veth interface name for a container
func GetContainerVethName(containerName string) (string, error) {
	// Incus records the host-side veth in volatile.eth0.host_name when the
	// NIC starts. Reading that one key is cheap; the full-state query below
	// can block for seconds against a container that is still starting
	// (measured: 2.7 s in half of restart runs). Trusted only while the
	// interface really exists on the host.
	if veth, err := container.ConfigGetUncached(context.Background(), containerName, "volatile.eth0.host_name"); err == nil && hostInterfaceExists(veth) {
		recordHostVeth(veth)
		return veth, nil
	}
	n, err := lookupInstanceNet(containerName)
	if err != nil {
		return "", err
	}
	if n.veth == "" {
		return "", fmt.Errorf("no veth interface found for container %s", containerName)
	}
	return n.veth, nil
}
