package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/coipond/coi/internal/alias"
	"github.com/coipond/coi/internal/audit"
	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/container"
	"github.com/coipond/coi/internal/monitor"
	"github.com/coipond/coi/internal/network"
	"github.com/coipond/coi/internal/session"
	"github.com/spf13/cobra"
)

var (
	monitorJSON   bool
	monitorFormat string
	monitorWatch  int
)

func init() {
	monitorCmd.Flags().StringVar(&monitorFormat, "format", "text", "Output format: text or json")
	monitorCmd.Flags().BoolVar(&monitorJSON, "json", false, "Output in JSON format (alias for --format json)")
	monitorCmd.Flags().IntVar(&monitorWatch, "watch", 0, "Watch mode: update every N seconds (0 = one-shot)")
}

var monitorCmd = &cobra.Command{
	Use:   "monitor [container]",
	Short: "Display real-time security monitoring for a container",
	Long: `Display real-time security monitoring for a container.

This command shows current container metrics including:
- Network connections (with suspicious connection detection)
- Running processes (with reverse shell detection)
- Filesystem activity (container I/O read and write monitoring)
- Resource usage (CPU, memory, I/O)
- Security threats and alerts

Text output also lists up to 10 threats the session monitor logged for the
container in the last 24 hours, newest first. coi audit prints the whole
audit log.

If no container name is provided, it will attempt to detect the container
from the current workspace.

Examples:
  coi monitor                    # Auto-detect container, one-shot
  coi monitor coi-abc-1          # Monitor specific container
  coi monitor --format json      # JSON output
  coi monitor --json             # JSON output (backward-compatible alias)
  coi monitor --watch 2          # Update every 2 seconds`,
	Args: usageArgs(cobra.MaximumNArgs(1)),
	RunE: app.monitorCommand,
}

func (a *App) monitorCommand(cmd *cobra.Command, args []string) error {
	// Resolve the same session identity the launch used (profile-carried
	// session_name), error-tolerantly per #607.
	if err := a.applyDefaultProfileForOps(cmd); err != nil {
		return err
	}
	// Reconcile --json flag with --format flag (backward compatibility)
	if monitorJSON {
		monitorFormat = "json"
	}

	// Validate format value
	if err := validateTextOrJSON(monitorFormat); err != nil {
		return err
	}

	// Watch mode doesn't support JSON output
	if monitorFormat == "json" && monitorWatch > 0 {
		return &ExitCodeError{Code: 2, Message: "--format json is not supported with --watch"}
	}

	ctx := cmd.Context()

	// Determine container name using 3-tier resolution:
	// 1. Positional argument
	// 2. COI_CONTAINER environment variable
	// 3. Auto-detect from workspace
	containerName, err := a.resolveMonitorContainer(args)
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "Monitoring container: %s\n", containerName)

	collectorCfg, detector, stopPermits := a.monitorSetup(ctx, containerName, monitorWatch > 0, monitorContainerIP)
	defer stopPermits()
	collector := monitor.NewDaemonCollector(collectorCfg)

	// Text output also lists the threats the session monitor logged; JSON
	// output is unchanged (coi audit prints the log as JSON).
	var reader *loggedThreatReader
	if monitorFormat != "json" {
		reader = newLoggedThreatReader(ctx, containerName)
		defer reader.close()
	}

	// Watch mode or one-shot
	if monitorWatch > 0 {
		return runMonitorWatch(ctx, collector, detector, monitorWatch, reader)
	}

	// One-shot collection
	snapshot, err := collector.Collect(ctx)
	if err != nil {
		return fmt.Errorf("failed to collect metrics: %w", err)
	}

	// Detect threats
	snapshot.Threats = detector.Analyze(snapshot)

	// Output
	if monitorFormat == "json" {
		data, err := json.MarshalIndent(snapshot, "", "  ")
		if err != nil {
			return fmt.Errorf("failed to marshal JSON: %w", err)
		}
		fmt.Println(string(data))
	} else {
		fmt.Print(monitorText(reader, snapshot))
	}

	return nil
}

// egressPermitSource is the part of network.EgressPermits coi monitor uses.
type egressPermitSource interface {
	Refresh()
	Start(ctx context.Context, interval time.Duration)
	Ready() <-chan struct{}
	Permits(proto, ip string, port int, established bool) bool
}

// monitorPermitted readies permits for coi monitor: their rules are read now
// for a one-shot collection, or kept fresh until ctx is done in watch mode.
// In watch mode it also returns the channel closed once the first read has
// finished, for the first collection to wait on.
func monitorPermitted(ctx context.Context, permits egressPermitSource, watch bool) (monitor.PermittedDestinationFunc, <-chan struct{}) {
	if watch {
		permits.Start(ctx, 5*time.Second)
		return permits.Permits, permits.Ready()
	}
	permits.Refresh()
	return permits.Permits, nil
}

// monitorContainerIP looks up the container's IPv4 once, without waiting for a
// DHCP lease: a running container already has one.
func monitorContainerIP(containerName string) (string, error) {
	return network.GetContainerIPWithRetries(containerName, 1)
}

// monitorSetup builds the collector config and the detector of coi monitor
// from the settings the session monitor runs with (monitoredSessionConfig):
// network mode, gateway, allowlist CIDRs, firewall permits, explicit port
// permits and the [monitoring] thresholds. A one-shot collection gets the
// permits read first. getIP looks up the container's IP, at most once. The
// returned stop ends the permits' background refreshes.
func (a *App) monitorSetup(ctx context.Context, containerName string, watch bool, getIP func(string) (string, error)) (monitor.DaemonConfig, *monitor.Detector, func()) {
	ip := sync.OnceValues(func() (string, error) { return getIP(containerName) })
	lookupIP := func(string) (string, error) { return ip() }

	sessionApp := &App{cfg: a.monitoredSessionConfig(containerName)}
	cfg := sessionApp.cfg
	allowedCIDRs, policy, resolved := monitorAllowlist(cfg)
	pctx, cancel := context.WithCancel(ctx)
	var permitted monitor.PermittedDestinationFunc
	var permitsReady <-chan struct{}
	if permits := sessionApp.newEgressPermits(containerName, lookupIP); permits != nil {
		permitted, permitsReady = monitorPermitted(pctx, permits, watch)
	}
	portPermitted, _ := startExplicitPortPermits(pctx, containerName, cfg.Network.Hosts, policy, resolved, watch)

	collectorCfg := monitorDaemonConfig(cfg, containerName, "", "", allowedCIDRs, permitted, permitsReady, portPermitted)
	collectorCfg.AllowedCIDRsProvider = allowlistCIDRsProvider(cfg, containerName, lookupIP)
	return collectorCfg, newMonitorDetector(cfg), cancel
}

// containerStartedAt returns when the container was last started.
var containerStartedAt = func(containerName string) (time.Time, error) {
	return container.NewManager(containerName).LastUsedAt()
}

// ownConfig is a copy of a's config with the approved allowed_domains of
// project sources added, as a launch adds them, so coi monitor allows what the
// firewall allows. The launch warning is not printed here. The saved session
// state needs none of this: it was gated when its launch saved it.
func (a *App) ownConfig() *config.Config {
	cfg := *a.cfg
	session.GateAllowedDomains(&cfg.Network)
	return &cfg
}

// sessionSavedNetwork returns a copy of a's config carrying the [network]
// section the container's session saved, and whether that state is present
// and fresh. The state file outlives its session, so one written before the
// container's current start is stale and not used. A policy-only state (no
// supervisor) keeps the caller's [monitoring]: only a supervisor's state
// overrides it.
func (a *App) sessionSavedNetwork(containerName string) (*config.Config, bool) {
	statePath, _, err := supervisorPaths(containerName)
	if err != nil {
		return nil, false
	}
	info, err := os.Stat(statePath)
	if err != nil {
		return nil, false
	}
	started, err := containerStartedAt(containerName)
	if err != nil || info.ModTime().Before(started) {
		return nil, false
	}
	state, err := readSupervisorState(statePath)
	if err != nil {
		return nil, false
	}
	cfg := *a.cfg
	cfg.Network = state.Network
	if !state.PolicyOnly {
		cfg.Monitoring = state.Monitoring
	}
	return &cfg, true
}

// monitoredSessionConfig returns the config coi monitor checks containerName
// with: cfg with the [network] and [monitoring] sections `coi shell` saved
// for the container's supervisor, as the session monitor runs with them.
// Without that fresh state it is a's own config (see sessionSavedNetwork).
func (a *App) monitoredSessionConfig(containerName string) *config.Config {
	if cfg, ok := a.sessionSavedNetwork(containerName); ok {
		return cfg
	}
	return a.ownConfig()
}

// newMonitorDetector builds the detector of coi monitor from cfg's
// [monitoring] settings.
func newMonitorDetector(cfg *config.Config) *monitor.Detector {
	return monitor.NewDetector(cfg.Monitoring.FileReadThresholdMB, cfg.Monitoring.FileReadRateMBPerSec).
		WithReverseShellOneLinerPolicy(config.StringVal(cfg.Monitoring.ReverseShellOneLiners)).
		WithRejectedBurst(cfg.Monitoring.RejectedBurstThreshold, time.Duration(cfg.Monitoring.RejectedBurstWindowSec)*time.Second)
}

// resolveMonitorContainer resolves the container name using the following strategy:
// 1. Use positional arg if provided
// 2. Check COI_CONTAINER environment variable
// 3. Find container for current workspace
func (a *App) resolveMonitorContainer(args []string) (string, error) {
	// 1. Use positional arg if provided (with alias resolution)
	if len(args) > 0 {
		name := args[0]
		if resolved, err := alias.ResolveAliasForRunning(name); err == nil {
			name = resolved
		} else if !alias.IsContainerName(name) {
			return "", err
		}
		mgr := container.NewManager(name)
		exists, err := mgr.Exists()
		if err != nil {
			return "", fmt.Errorf("failed to check container: %w", err)
		}
		if !exists {
			return "", fmt.Errorf("container '%s' not found", name)
		}
		return name, nil
	}

	// 2. Check COI_CONTAINER environment variable
	if envContainer := os.Getenv("COI_CONTAINER"); envContainer != "" {
		mgr := container.NewManager(envContainer)
		exists, err := mgr.Exists()
		if err != nil {
			return "", fmt.Errorf("failed to check container: %w", err)
		}
		if !exists {
			return "", fmt.Errorf("container '%s' from COI_CONTAINER not found", envContainer)
		}
		return envContainer, nil
	}

	// 3. Find container for current workspace
	absWorkspace, err := filepath.Abs(a.workspace)
	if err != nil {
		return "", fmt.Errorf("failed to resolve workspace path: %w", err)
	}

	sessions, err := session.ListWorkspaceSessions(absWorkspace, a.sessionName())
	if err != nil {
		return "", fmt.Errorf("failed to list workspace sessions: %w", err)
	}

	if len(sessions) == 0 {
		return "", fmt.Errorf("no Coi containers found for current workspace - pass container name as argument")
	}

	if len(sessions) > 1 {
		var names []string
		for _, name := range sessions {
			names = append(names, name)
		}
		return "", fmt.Errorf("multiple Coi containers found for workspace, pass container name as argument: %s", strings.Join(names, ", "))
	}

	// Exactly one container
	for _, name := range sessions {
		return name, nil
	}

	return "", fmt.Errorf("no Coi containers found for current workspace")
}

// loggedThreatReader reads the threats the session monitor logged for a
// container: the poller hands every new audit-log line to the history, and
// text output shows what the history holds. The log's absence is not an
// error: a container that was never monitored has none.
type loggedThreatReader struct {
	poller  *audit.HostAuditPoller
	history *monitor.ThreatHistory
	baseErr error // the log's base path could not be computed
}

// newLoggedThreatReader opens the reader for containerName.
func newLoggedThreatReader(ctx context.Context, containerName string) *loggedThreatReader {
	r := &loggedThreatReader{history: monitor.NewThreatHistory()}
	base, err := auditLogBase(containerName)
	if err != nil {
		r.baseErr = err
		return r
	}
	r.poller = audit.NewHostAuditPoller(ctx, base, monitor.ThreatHistoryWindow, monitor.ThreatRecordPrefix, r.history.AddRecord)
	return r
}

// close releases the log files the reader holds open.
func (r *loggedThreatReader) close() {
	if r.poller != nil {
		r.poller.Close()
	}
}

// monitorText polls the container's audit log and formats the snapshot with
// the logged threats it holds. A log that cannot be read is reported in the
// ERRORS section; the rest of the snapshot still shows.
func monitorText(reader *loggedThreatReader, snapshot monitor.MonitorSnapshot) string {
	switch {
	case reader.baseErr != nil:
		snapshot.Errors = append(snapshot.Errors, fmt.Sprintf("audit log: %v", reader.baseErr))
	default:
		if err := reader.poller.Poll(); err != nil {
			snapshot.Errors = append(snapshot.Errors, fmt.Sprintf("audit log: %v", err))
		}
	}
	return monitor.FormatSnapshot(snapshot, reader.history.Recent(time.Now()))
}

// showMonitor collects one snapshot, analyzes it and prints the text frame:
// the live snapshot plus the threats the session monitor logged.
func showMonitor(ctx context.Context, collector *monitor.Collector, detector *monitor.Detector, reader *loggedThreatReader) error {
	snapshot, err := collector.Collect(ctx)
	if err != nil {
		return fmt.Errorf("failed to collect metrics: %w", err)
	}
	snapshot.Threats = detector.Analyze(snapshot)

	// Clear screen and display
	fmt.Print("\033[2J\033[H") // Clear screen, move cursor to top
	fmt.Print(monitorText(reader, snapshot))
	fmt.Printf("\nLast Updated: %s | Press Ctrl+C to exit\n", time.Now().Format("2006-01-02 15:04:05"))
	return nil
}

// runMonitorWatch refreshes the text frame every intervalSec seconds until
// ctx is done. The first collection's error ends the command; a later one
// is printed and the watch goes on.
func runMonitorWatch(ctx context.Context, collector *monitor.Collector, detector *monitor.Detector, intervalSec int, reader *loggedThreatReader) error {
	ticker := time.NewTicker(time.Duration(intervalSec) * time.Second)
	defer ticker.Stop()

	if err := showMonitor(ctx, collector, detector, reader); err != nil {
		return err
	}

	// Watch loop
	for {
		select {
		case <-ticker.C:
			if err := showMonitor(ctx, collector, detector, reader); err != nil {
				fmt.Fprintf(os.Stderr, "Error: %v\n", err)
			}

		case <-ctx.Done():
			return nil
		}
	}
}
