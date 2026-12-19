package monitor

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/coipond/coi/internal/config"
)

// Collector orchestrates data collection from multiple sources
type Collector struct {
	containerName     string
	containerIP       string
	workspacePath     string
	networkMode       config.NetworkMode
	allowedCIDRs      []string
	allowedCIDRsFn    func() []string
	permitted         PermittedDestinationFunc
	permittedReady    <-chan struct{} // nil once waited for
	portPermitted     PermittedDestinationFunc
	gateway           func() string
	filesystemMonitor *FilesystemMonitor
	// permittedFlows holds the flows the previous poll did not flag, keyed by
	// flowKey. Collect runs one poll at a time.
	permittedFlows map[string]bool
}

// SetAllowedCIDRsProvider supplies a function that returns the CURRENT allowlist
// CIDRs, consulted on every collection. In allowlist mode this reads the live nft
// set (the firewall's source of truth), so the monitor decides "is this connection
// allowed?" against exactly what the firewall enforces — even as a rotating
// frontend's addresses change — instead of a frozen, independently-resolved
// snapshot that drifts and flags legitimate traffic. The static allowedCIDRs
// remain the fallback: if the provider returns nothing (read failed, sets absent),
// the collector uses them, so it is never worse than before.
func (c *Collector) SetAllowedCIDRsProvider(fn func() []string) {
	c.allowedCIDRsFn = fn
}

// SetNetworkMode supplies the container's [network] mode (see
// DaemonConfig.NetworkMode). Until it is set, the collector checks no
// private addresses: it has no gateway or firewall-permit check to exempt
// the container's own DNS or a permitted LAN service.
func (c *Collector) SetNetworkMode(mode config.NetworkMode) {
	c.networkMode = mode
}

// SetPermittedDestination supplies the firewall-permit check (see
// DaemonConfig.PermittedDestination).
func (c *Collector) SetPermittedDestination(fn PermittedDestinationFunc) {
	c.permitted = fn
}

// SetPermittedDestinationReady supplies the channel closed once the
// firewall-permit check has read the rules (see
// DaemonConfig.PermittedDestinationReady).
func (c *Collector) SetPermittedDestinationReady(ready <-chan struct{}) {
	c.permittedReady = ready
}

// permitsReadyTimeout bounds the first wait for the firewall-permit check, so
// a hung rule read cannot hold monitoring back. Same-package tests shorten it.
var permitsReadyTimeout = 5 * time.Second

// awaitPermits waits, on the first call only, until the firewall-permit check
// has read the rules (AwaitPermitsReady).
func (c *Collector) awaitPermits(ctx context.Context) error {
	ready := c.permittedReady
	c.permittedReady = nil
	return AwaitPermitsReady(ctx, ready)
}

// AwaitPermitsReady waits until ready (nil: no wait) is closed or ctx is done,
// at most permitsReadyTimeout. Before the firewall-permit check has read the
// rules it knows only the configured hosts, so a destination the firewall
// accepts (any gateway port in restricted mode, the LAN under
// allow_local_network_access) would be flagged. It returns an error on
// timeout; the caller then goes on with the configured hosts.
func AwaitPermitsReady(ctx context.Context, ready <-chan struct{}) error {
	if ready == nil {
		return nil
	}
	timer := time.NewTimer(permitsReadyTimeout)
	defer timer.Stop()
	select {
	case <-ready:
	case <-ctx.Done():
	case <-timer.C:
		return fmt.Errorf("firewall rules not read after %s, checking against the configured hosts", permitsReadyTimeout)
	}
	return nil
}

// SetExplicitPortPermit supplies the explicit port-permit check (see
// DaemonConfig.ExplicitPortPermit).
func (c *Collector) SetExplicitPortPermit(fn PermittedDestinationFunc) {
	c.portPermitted = fn
}

// SetGateway supplies the container's bridge gateway (see
// DaemonConfig.Gateway).
func (c *Collector) SetGateway(fn func() string) {
	c.gateway = fn
}

// currentAllowedCIDRs returns the live allowlist when a provider is set and yields
// entries, otherwise the static snapshot captured at daemon start.
func (c *Collector) currentAllowedCIDRs() []string {
	if c.allowedCIDRsFn != nil {
		if live := c.allowedCIDRsFn(); len(live) > 0 {
			return live
		}
	}
	return c.allowedCIDRs
}

// keepPermittedFlows clears the allowlist flag on a flow the previous poll did
// not flag. DNS-learned elements never time out, but a new firewall setup for
// the running container rebuilds the dynamic nft set from a fresh resolution,
// so an address the name no longer returns leaves the set while the firewall
// keeps the flow open (ct state established). That is not a violation. A new
// flow to the same address has a new key and is still flagged.
func (c *Collector) keepPermittedFlows(stats *NetworkStats) {
	permitted := make(map[string]bool, len(stats.Connections))
	for i := range stats.Connections {
		conn := &stats.Connections[i]
		key := flowKey(*conn)
		if conn.Suspicious && conn.SuspectReason == reasonNotInAllowlist && c.permittedFlows[key] {
			conn.Suspicious = false
			conn.SuspectReason = ""
			stats.SuspiciousCount--
		}
		if !conn.Suspicious {
			permitted[key] = true
		}
	}
	c.permittedFlows = permitted
}

// flowKey identifies one socket's flow by protocol and both endpoints.
func flowKey(conn Connection) string {
	return conn.Protocol + " " + conn.LocalAddr + " " + conn.RemoteAddr
}

// NewCollector creates a new data collector
func NewCollector(containerName, containerIP, workspacePath string, allowedCIDRs []string) *Collector {
	return &Collector{
		containerName:     containerName,
		containerIP:       containerIP,
		workspacePath:     workspacePath,
		networkMode:       config.NetworkModeOpen,
		allowedCIDRs:      allowedCIDRs,
		filesystemMonitor: NewFilesystemMonitor(workspacePath),
	}
}

// Collect gathers a complete snapshot of container metrics
func (c *Collector) Collect(ctx context.Context) (MonitorSnapshot, error) {
	snapshot := MonitorSnapshot{
		Timestamp:     time.Now(),
		ContainerName: c.containerName,
		ContainerIP:   c.containerIP,
		Errors:        make([]string, 0),
	}

	// Use a WaitGroup to collect data in parallel
	var wg sync.WaitGroup
	var mu sync.Mutex

	// One container scan per poll: the collectors that need container-side
	// data share it, so a poll runs one exec, not one per collector.
	scan := newContainerScan(c.containerName)

	// Collect network stats
	wg.Add(1)
	go func() {
		defer wg.Done()
		if err := c.awaitPermits(ctx); err != nil {
			mu.Lock()
			snapshot.Errors = append(snapshot.Errors, fmt.Sprintf("network: %v", err))
			mu.Unlock()
		}
		networkStats, err := collectNetworkStats(ctx, c.containerName, c.containerIP, scan, c.networkMode, c.currentAllowedCIDRs(), c.permitted, c.portPermitted, c.gateway)
		mu.Lock()
		defer mu.Unlock()
		if err != nil {
			snapshot.Errors = append(snapshot.Errors, fmt.Sprintf("network: %v", err))
			snapshot.Network = NetworkStats{ActiveConnections: 0}
		} else {
			c.keepPermittedFlows(&networkStats)
			snapshot.Network = networkStats
		}
	}()

	// Collect process stats
	wg.Add(1)
	go func() {
		defer wg.Done()
		processStats, err := collectProcessStats(ctx, c.containerName, scan)
		mu.Lock()
		defer mu.Unlock()
		if err != nil {
			snapshot.Errors = append(snapshot.Errors, fmt.Sprintf("process: %v", err))
			snapshot.Processes = ProcessStats{Available: false}
		} else {
			snapshot.Processes = processStats
		}
	}()

	// Collect filesystem stats
	wg.Add(1)
	go func() {
		defer wg.Done()
		filesystemStats, err := c.filesystemMonitor.Collect(ctx, c.containerName)
		mu.Lock()
		defer mu.Unlock()
		if err != nil {
			snapshot.Errors = append(snapshot.Errors, fmt.Sprintf("filesystem: %v", err))
			snapshot.Filesystem = FilesystemStats{Available: false}
		} else {
			snapshot.Filesystem = filesystemStats
			snapshot.Filesystem.WorkspacePath = c.workspacePath
			if filesystemStats.diskSpaceErr != nil {
				snapshot.Errors = append(snapshot.Errors, fmt.Sprintf("disk space: %v", filesystemStats.diskSpaceErr))
			}
		}
	}()

	// Collect resource stats
	wg.Add(1)
	go func() {
		defer wg.Done()
		resourceStats, err := CollectResourceStats(ctx, c.containerName)
		mu.Lock()
		defer mu.Unlock()
		if err != nil {
			snapshot.Errors = append(snapshot.Errors, fmt.Sprintf("resources: %v", err))
			snapshot.Resources = ResourceStats{}
		} else {
			snapshot.Resources = resourceStats
		}
	}()

	// Wait for all collectors to finish
	wg.Wait()

	return snapshot, nil
}
