package cli

import (
	"context"
	"fmt"
	"os"
	"sync"
	"time"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/logger"
	"github.com/coipond/coi/internal/monitor"
	"github.com/coipond/coi/internal/network"
	"github.com/coipond/coi/internal/nftmonitor"
	"github.com/coipond/coi/internal/session"
)

// startSessionMonitoring starts the security monitors
// (process/filesystem + nft network) for a container and returns a teardown
// that stops them. It is the single implementation shared by the shell and
// run pipelines so the two paths cannot drift: an arbitrary command or run
// script deserves exactly the same watchers as an agent session.
//
//   - Honors [monitoring] enabled and [monitoring.nft] enabled.
//   - Skips nft monitoring cleanly under [network] use_sudo = false (it needs
//     sudo nft) instead of attempting sudo and warning on failure.
//   - In allowlist mode the allowed domains are resolved ONCE and the CIDRs
//     shared by both daemons (each starter previously re-resolved the full
//     list with a fresh cache — two redundant DNS sweeps per launch).
//   - The teardown stops both daemons concurrently: each Stop blocks on
//     in-flight collection (up to seconds), which short `coi run` commands
//     would otherwise pay twice, serially, on every invocation.
//   - ioStartupWindow opens the monitor's start-up I/O window (see
//     Detector.WithIOStartupWindow): true where a tool starts right after the
//     monitor (a session, a `coi run --prompt` run), false where the command
//     is arbitrary and has no start-up I/O to excuse.
//
// Returns nil when monitoring is disabled.
func (a *App) startSessionMonitoring(ctx context.Context, containerName, workspacePath string, ioStartupWindow bool, log *logger.SessionLogger, mon *monitor.MonitorDaemon, nft *nftmonitor.NFTMonitorDaemon) session.Teardown {
	if !config.BoolVal(a.cfg.Monitoring.Enabled) {
		return nil
	}

	allowedCIDRs, policy, resolved := monitorAllowlist(a.cfg)
	nftEnabled := config.BoolVal(a.cfg.Monitoring.NFT.Enabled) && a.cfg.Network.SudoAllowed()
	permitted, permitsReady, stopPermits := a.startEgressPermits(ctx, containerName)
	portPermitted, stopPortPermits := startExplicitPortPermits(ctx, containerName, a.cfg.Network.Hosts, policy, resolved, true)

	if err := startMonitoringDaemon(ctx, containerName, workspacePath, ioStartupWindow, a.cfg, allowedCIDRs, permitted, permitsReady, portPermitted, log, mon); err != nil {
		fmt.Fprintf(os.Stderr, "Warning: Failed to start security monitor: %v\n", err)
	}

	if config.BoolVal(a.cfg.Monitoring.NFT.Enabled) {
		if !nftEnabled {
			fmt.Fprintf(os.Stderr, "NFT network monitoring skipped: [network] use_sudo = false\n")
		} else if err := startNFTMonitoringDaemon(ctx, containerName, a.cfg, allowedCIDRs, permitted, permitsReady, portPermitted, log, nft); err != nil {
			fmt.Fprintf(os.Stderr, "Warning: Failed to start NFT monitoring: %v\n", err)
		}
	}

	return func() {
		stopPermits()
		stopPortPermits()
		var wg sync.WaitGroup
		if *mon != nil {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if err := (*mon).Stop(); err != nil {
					fmt.Fprintf(os.Stderr, "Warning: Failed to stop security monitor: %v\n", err)
				}
			}()
		}
		if *nft != nil {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if err := (*nft).Stop(); err != nil {
					fmt.Fprintf(os.Stderr, "Warning: Failed to stop NFT monitoring: %v\n", err)
				}
			}()
		}
		wg.Wait()
	}
}

// canaryOptions returns the canary files a session plants: none without the
// security monitor, which is what watches a session.
func canaryOptions(cfg *config.Config) session.CanaryOptions {
	return session.CanaryOptions{
		Enabled: config.BoolVal(cfg.Monitoring.Enabled) && cfg.Monitoring.IsCanaryFilesEnabled(),
		Paths:   cfg.Monitoring.EffectiveCanaryPaths(),
	}
}

// monitorAllowlist resolves cfg's allowed_domains for the monitors in
// allowlist mode: the CIDRs, the compiled policy and the per-name answers
// (resolveDomainsToHostCIDRs). Outside allowlist mode it returns nils.
func monitorAllowlist(cfg *config.Config) (allowedCIDRs []string, policy *network.AllowPolicy, resolved map[string][]string) {
	if !cfg.Network.Mode.IsAllowlist() {
		return nil, nil, nil
	}
	allowedCIDRs, policy, resolved = resolveDomainsToHostCIDRs(cfg.Network.AllowedDomains)
	if len(allowedCIDRs) == 0 {
		// Both monitors read an empty list as "not allowlist mode" and switch
		// their allowlist check off. Domains that failed to resolve at start
		// must not do that: keep the list non-empty with an address no
		// connection can have.
		allowedCIDRs = []string{"255.255.255.255/32"}
	}
	return allowedCIDRs, policy, resolved
}

// allowlistCIDRsProvider returns the security monitor's live allowlist: in
// allowlist mode it reads the container's nft allowlist sets on every
// collection, so the monitor checks against what the firewall enforces even
// as a rotating frontend's addresses change. A drifted static list would flag
// permitted traffic and, under auto_pause_on_high, pause the container. nil
// outside allowlist mode or when getIP finds no IP for the container; a
// failed read returns nil, and the collector then falls back to its static
// CIDRs.
func allowlistCIDRsProvider(cfg *config.Config, containerName string, getIP func(string) (string, error)) func() []string {
	if !cfg.Network.Mode.IsAllowlist() {
		return nil
	}
	ip, err := getIP(containerName)
	if err != nil || ip == "" {
		return nil
	}
	return func() []string {
		cidrs, err := network.CurrentAllowlistCIDRs(ip)
		if err != nil {
			return nil
		}
		return cidrs
	}
}

// startEgressPermits returns the check both monitors share for "does the
// firewall deliberately permit this destination?", so a configured LAN service
// (also one added later with `coi hosts add`) is not reported as a
// private-network leak and auto-paused, while other ports on that host are. It
// also permits the container's own address: a connection to it stays inside the
// container. Both monitors consult it in either enforcing mode, so it is not
// built in open mode. The rules are refreshed in the background until the
// returned stop is called; the returned channel is closed once the first
// refresh has finished (nil without a check).
func (a *App) startEgressPermits(ctx context.Context, containerName string) (func(proto, ip string, port int) bool, <-chan struct{}, func()) {
	return runEgressPermits(ctx, a.newEgressPermits(containerName, network.GetContainerIP))
}

// runEgressPermits starts the background refresh of permits (nil: no check)
// for startEgressPermits.
func runEgressPermits(ctx context.Context, permits *network.EgressPermits) (func(proto, ip string, port int) bool, <-chan struct{}, func()) {
	if permits == nil {
		return nil, nil, func() {}
	}
	pctx, cancel := context.WithCancel(ctx)
	permits.Start(pctx, 5*time.Second)
	return permits.Permits, permits.Ready(), cancel
}

// newEgressPermits returns the firewall-permit checker of containerName, or nil
// in open mode or when getIP finds no IP for the container.
func (a *App) newEgressPermits(containerName string, getIP func(string) (string, error)) *network.EgressPermits {
	if a.cfg.Network.Mode.IsOpen() {
		return nil
	}
	containerIP, err := getIP(containerName)
	if err != nil || containerIP == "" {
		return nil
	}
	return network.NewEgressPermits(containerIP, a.cfg.Network.Hosts, a.cfg.Network.AllowedPorts)
}

// startExplicitPortPermits returns the check both monitors share for "did the
// user permit this exact host:port?" (network.ExplicitPortPermits). With
// watch it is refreshed in the background until the returned stop is called;
// without, it is read once now, for a one-shot collection.
func startExplicitPortPermits(ctx context.Context, containerName string, hosts []config.HostEntry, policy *network.AllowPolicy, resolved map[string][]string, watch bool) (func(proto, ip string, port int) bool, func()) {
	permits := network.NewExplicitPortPermits(containerName, hosts, policy, resolved)
	if !watch {
		permits.Refresh()
		return permits.Permits, func() {}
	}
	pctx, cancel := context.WithCancel(ctx)
	permits.Start(pctx, explicitPortPermitsRefresh)
	return permits.Permits, cancel
}

// explicitPortPermitsRefresh is how often startExplicitPortPermits re-reads
// the firewall's name addresses in watch mode. Same-package tests shorten it.
var explicitPortPermitsRefresh = 5 * time.Second
