package network

import (
	"context"
	"fmt"
	"slices"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/logger"
)

// BuildPolicy returns the network policy an image build container runs under
// for the user's cfg. A build runs config-file steps and must reach the
// public package mirrors, so the modes do not carry over unchanged:
//
//   - restricted (also "" or a nil config): the user's settings as they are.
//   - allowlist and none: restricted with the private-network and metadata
//     blocks forced on and allow_local_network_access, allow_host_access,
//     allowed_domains and dns_servers dropped — an allowlist authored for a
//     session would starve a build of its package downloads.
//   - open and learn: open, metadata block per block_metadata_endpoint.
//
// Every row drops [[network.hosts]] (its lines would be baked into the
// image), and a non-empty allowed_ports gains 80 and 443 so package
// downloads work under a port cap; an unset cap already allows every port,
// and `none` has no cap at all because the mode ignores allowed_ports.
// The input config is never modified.
func BuildPolicy(cfg *config.NetworkConfig) *config.NetworkConfig {
	if cfg == nil {
		useSudo := SudoEnabled()
		on := true
		return &config.NetworkConfig{
			Mode:                  config.NetworkModeRestricted,
			BlockPrivateNetworks:  &on,
			BlockMetadataEndpoint: &on,
			UseSudo:               &useSudo,
		}
	}

	p := *cfg
	p.Hosts = nil
	p.PendingDomains = nil
	switch cfg.Mode {
	case config.NetworkModeOpen, config.NetworkModeLearn:
		p.Mode = config.NetworkModeOpen
	case config.NetworkModeAllowlist, config.NetworkModeNone:
		p.Mode = config.NetworkModeRestricted
		on, off := true, false
		p.BlockPrivateNetworks = &on
		p.BlockMetadataEndpoint = &on
		p.AllowLocalNetworkAccess = &off
		p.AllowHostAccess = &off
		p.AllowedDomains = nil
		p.DNSServers = nil
	default:
		// restricted and unset; the schema rejects any other mode.
		p.Mode = config.NetworkModeRestricted
	}
	p.AllowedPorts = buildAllowedPorts(cfg.AllowedPorts)
	if cfg.Mode == config.NetworkModeNone {
		// `none` ignores allowed_ports in a session, so the cap does not carry
		// into a build that runs plain restricted.
		p.AllowedPorts = nil
	}
	return &p
}

// buildAllowedPorts adds the web ports a build needs to a non-empty port
// cap, on a copy; an empty cap is returned as it is.
func buildAllowedPorts(ports []int) []int {
	if len(ports) == 0 {
		return ports
	}
	out := slices.Clone(ports)
	for _, p := range []int{80, 443} {
		if !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	return out
}

// BuildNetwork applies the user's network policy to the image build
// container between its launch and its cleanup, with the same order as a
// session: Check before anything starts, BlockBoot right after the start,
// Apply once the container has its address, Teardown last. It is built for
// one container name and is not safe for concurrent use.
type BuildNetwork struct {
	m      *Manager
	name   string
	policy *config.NetworkConfig
	logger *logger.SessionLogger

	// nftUsable is the Check verdict; BlockBoot and Teardown act on it.
	nftUsable bool
	// bootBlocked says BlockBoot ran: a failed install may have left the
	// block in place, so Teardown must still try to remove it.
	bootBlocked bool
	// applied says Apply succeeded and full policy rules are in place.
	applied bool
}

// NewBuildNetwork returns the policy enforcer for the build container
// containerName under cfg's policy, logging to log.
func NewBuildNetwork(cfg *config.NetworkConfig, containerName string, log *logger.SessionLogger) *BuildNetwork {
	policy := BuildPolicy(cfg)
	// Not NewManager: it calls SetLogger, which would redirect the package's
	// own diagnostics process-wide into the build log (see
	// EnsureOpenConnectivity), and ApplyModeNone, which no build policy needs.
	b := &BuildNetwork{
		m:      &Manager{config: policy, cacheManager: defaultCacheManager(), logger: log},
		name:   containerName,
		policy: policy,
		logger: log,
	}
	if cfg != nil && (cfg.Mode == config.NetworkModeAllowlist || cfg.Mode == config.NetworkModeNone) {
		b.logger.Printf("Network mode %q: image builds run in restricted mode (private networks and cloud metadata blocked, public package downloads allowed)", cfg.Mode)
	}
	return b
}

// Mode returns the policy mode the build container runs under: restricted or
// open, never the input's allowlist, none, learn or "".
func (b *BuildNetwork) Mode() config.NetworkMode {
	return b.policy.Mode
}

// Check reports whether the host can enforce the policy, before any build
// work starts. Like a session, only the modes that must not run unfiltered
// need nft: every mode except open without the metadata block.
func (b *BuildNetwork) Check() error {
	b.nftUsable = NftUsable(b.policy)
	if !b.nftUsable && (!b.policy.Mode.IsOpen() || config.BoolVal(b.policy.BlockMetadataEndpoint)) {
		return PolicyEnforceError(b.policy)
	}
	return nil
}

// BlockBoot blocks the container's network right after its start, until
// Apply installs the policy: a base image runs something on init. A failure
// fails the build in restricted mode and only warns in open mode, as a
// session launch does. Without usable nft no boot rules can be installed;
// Check already refused the modes that need them.
func (b *BuildNetwork) BlockBoot() error {
	if !NftUsable(b.policy) {
		return nil
	}
	b.bootBlocked = true
	if err := ApplyBootIsolation(b.name, b.policy.Mode); err != nil {
		if !b.policy.Mode.IsOpen() {
			return fmt.Errorf("boot network block failed in %s mode: %w", b.policy.Mode, err)
		}
		b.logger.Errorf("Warning: boot block not applied (open mode): %v", err)
	}
	return nil
}

// Apply installs the policy rules on the started container and lifts the
// boot block. Unlike a session it records no policy audit entry: the build
// container is a throwaway, not a session.
func (b *BuildNetwork) Apply(ctx context.Context) error {
	if err := b.m.setupForContainer(ctx, b.name); err != nil {
		return err
	}
	b.applied = true
	return nil
}

// Teardown removes everything BlockBoot and Apply installed. Safe to call
// when neither ran: then no rule was added and no sudo call is made.
func (b *BuildNetwork) Teardown() {
	if !b.bootBlocked && !b.applied {
		return
	}
	if b.policy.Mode.IsOpen() {
		b.m.teardownOpenContainer(b.name, b.nftUsable)
		if b.nftUsable {
			// teardownOpenContainer skips the Manager teardown when no IP was
			// cached, so the boot block needs its own removal.
			if err := RemoveBootIsolation(b.name); err != nil {
				b.logger.Errorf("Warning: could not remove the boot block: %v", err)
			}
		}
		return
	}
	_ = b.m.Teardown(context.Background(), b.name)
}
