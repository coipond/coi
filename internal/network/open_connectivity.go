package network

import (
	"context"
	"fmt"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/logger"
)

// EnsureOpenConnectivity opens the network path of a container that runs
// outside a session (a health probe): the same open-mode decision a session
// applies — nft accept rules plus the hairpin block, or the iptables bridge
// fallback when nft is unusable. Problems are logged to log with Errorf, as
// in a session. pathOpen reports whether a forward rule was actually put in
// place; warnings that left the path open (hairpin block, base rules) do not
// clear it. The returned cleanup removes what was added and is never nil;
// like a session teardown it keeps the iptables bridge rules while any other
// container still runs.
func EnsureOpenConnectivity(containerName string, log *logger.SessionLogger) (cleanup func(), pathOpen bool) {
	useSudo := SudoEnabled()
	cfg := &config.NetworkConfig{Mode: config.NetworkModeOpen, UseSudo: &useSudo}
	// Not NewManager: it calls SetLogger, which would redirect the package's
	// own diagnostics process-wide into this caller's log — the build log or
	// the probe's warning collector must not become the package sink.
	m := &Manager{config: cfg, cacheManager: defaultCacheManager(), logger: log}
	// BlockMetadataEndpoint is nil, so applyOpenConnectivity has no error
	// path here: every failure is logged as a warning and tolerated.
	nftUsable, pathOpen, _ := m.applyOpenConnectivity(containerName)
	return func() { m.teardownOpenContainer(containerName, nftUsable) }, pathOpen
}

// teardownOpenContainer removes what applyOpenConnectivity added. Without
// usable nft or a cached IP no rule was added — the rules need the IP — and
// the container may already be gone: Teardown's lease lookup would then poll
// for 30 s before giving up.
func (m *Manager) teardownOpenContainer(containerName string, nftUsable bool) {
	if !nftUsable || m.containerIP == "" {
		m.removeIptablesFallbackRules(containerName)
		return
	}
	_ = m.Teardown(context.Background(), containerName)
}

// openContainerIP is the lease lookup applyOpenConnectivity waits on.
// Indirected so a unit test can drive the no-IP branch without waiting out the
// 30 s the real lookup polls for a lease that never comes.
var openContainerIP = GetContainerIP

// applyOpenConnectivity applies the open-mode rules of setupForContainer to
// containerName and reports whether nft was usable and whether a forward
// rule was put in place (pathOpen). It sets the Manager's cached IP, nft
// manager, metadata-block flag and iptables fallback bridge, the state
// Teardown needs. The error is the metadata-block refusal only: without
// BlockMetadataEndpoint it never fires.
func (m *Manager) applyOpenConnectivity(containerName string) (nftUsable, pathOpen bool, err error) {
	blockMetadata := config.BoolVal(m.config.BlockMetadataEndpoint)
	nftUsable = NftUsable(m.config)
	if blockMetadata && !nftUsable {
		return false, false, metadataNotEnforced(errNftNotUsable)
	}
	pathOpen = true
	// Add ACCEPT rules via nft so traffic flows even when FORWARD policy is DROP
	if nftUsable {
		containerIP, err := openContainerIP(containerName)
		if err != nil {
			if blockMetadata {
				return false, false, metadataNotEnforced(fmt.Sprintf("could not get the container IP: %v", err))
			}
			m.logger.Errorf("Warning: %s has no IP address yet, so its open-mode nft rules were not applied: %v", containerName, err)
			return nftUsable, false, nil
		}
		m.containerIP = containerIP
		m.nft = NewNftManager(containerIP, "")
		// An open container could otherwise route into a restricted
		// sibling via the gateway (hairpin.go). Open mode degrades.
		if err := ApplyHairpinBlock(containerName, containerIP); err != nil {
			m.logger.Errorf("Warning: %v; a route via the gateway can reach sibling containers", err)
		}
		if err := m.applyOpenRules(containerIP); err != nil {
			if blockMetadata {
				return false, false, metadataNotEnforced(fmt.Sprintf("could not add the nft rules: %v", err))
			}
			m.logger.Errorf("Warning: could not add open mode rules: %v", err)
			pathOpen = false
		}
		m.metadataBlocked = blockMetadata
	} else if m.config.SudoAllowed() && NeedsIptablesFallback() {
		bridgeName, err := ContainerNetworkName(containerName)
		if err != nil {
			m.logger.Errorf("Warning: could not get bridge name for iptables fallback: %v", err)
			pathOpen = false
		} else {
			if err := EnsureIptablesBridgeRules(bridgeName); err != nil {
				m.logger.Errorf("Warning: could not add iptables bridge rules: %v", err)
				pathOpen = false
			} else {
				m.iptablesBridgeName = bridgeName
				m.logger.Printf("iptables fallback: added FORWARD ACCEPT rules for bridge %s (FORWARD policy is DROP, nft not available)", bridgeName)
			}
		}
	}
	return nftUsable, pathOpen, nil
}
