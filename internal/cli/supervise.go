package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/container"
	"github.com/coipond/coi/internal/flock"
	"github.com/coipond/coi/internal/limits"
	"github.com/coipond/coi/internal/logger"
	"github.com/coipond/coi/internal/monitor"
	"github.com/coipond/coi/internal/network"
	"github.com/coipond/coi/internal/nftmonitor"
	"github.com/coipond/coi/internal/session"
	"github.com/spf13/cobra"
)

// A shell session's security monitor, nft network monitor, runtime-limit timer
// and secret_paths watch must keep running for as long as the container does,
// not only as long as `coi shell`: that returns at once with --background, and
// when the user detaches or exits the agent while the container is kept
// running. So `coi shell` hands them to a per-container supervisor process
// (`coi supervise`, detached with setsid) that lives until the container stops
// or is deleted.

// supervisorPollInterval is how often the supervisor checks whether its
// container still exists.
const supervisorPollInterval = 2 * time.Second

// supervisorMaxQueryFailure is how long the supervisor keeps going while incus
// can't tell it the container's state: long enough to ride out a daemon
// restart, short enough not to leave a stray process behind forever.
const supervisorMaxQueryFailure = 5 * time.Minute

// supervisorBusyRetry is how long a supervisor start keeps retrying its lock
// when it finds it held: `coi clean` probes the lock for a moment
// (supervisorLockHeld), and a start landing in that window must wait it out —
// concluding "already running" would leave the session unmonitored. Sized to
// the probe's hold with margin: a running supervisor holds the lock for its
// whole life, so every re-attach onto one pays this budget in full.
const supervisorBusyRetry = 50 * time.Millisecond

// supervisorBusyPoll is how often lockSupervisorWaiting retries a held
// supervisor lock.
const supervisorBusyPoll = time.Millisecond

// supervisorBusyHook, when non-nil, runs in lockSupervisorWaiting after an
// attempt finds the lock held. A test seam: a test releases a held lock
// there instead of racing the wall clock.
var supervisorBusyHook func()

// supervisorState is what `coi shell` or `coi container start` hands a
// supervisor: only the config sections the supervised services read. Tool,
// credential and environment settings are deliberately left out — they can hold
// secrets, and the supervisor doesn't need them.
type supervisorState struct {
	ContainerName string                  `json:"container_name"`
	WorkspacePath string                  `json:"workspace_path"`
	Incus         config.IncusConfig      `json:"incus"`
	Network       config.NetworkConfig    `json:"network"`
	Monitoring    config.MonitoringConfig `json:"monitoring"`
	Detection     config.DetectionConfig  `json:"detection"`
	Runtime       config.RuntimeLimits    `json:"runtime"`
	// SecretMasks is nil when the container has no secret_paths masks.
	SecretMasks *secretMaskState `json:"secret_masks,omitempty"`
	// MasksOnly is set for startSecretMaskSupervisor's supervisor.
	MasksOnly bool `json:"masks_only,omitempty"`
	// PolicyOnly marks a state written just to record the applied network
	// policy (no supervisor runs from it): the [monitoring] section is empty
	// and readers must keep their own.
	PolicyOnly bool `json:"policy_only,omitempty"`
}

// writeSavedPolicy records cfg's network section as the container's saved
// policy (~/.coi/run/<name>.supervisor.json, the supervisor's state file):
// `coi unfreeze` rebuilds a torn-down policy from it and refuses when it can
// tell neither the policy nor see a complete one. Only the network section
// is saved (PolicyOnly): [monitoring] belongs to a real supervisor's state,
// and `coi monitor` must keep answering with the caller's monitoring for
// these writes. Sessions that run a supervisor write the full state through
// startSessionSupervisor; the other paths call this.
func writeSavedPolicy(cfg *config.Config, containerName string) error {
	statePath, _, err := supervisorPaths(containerName)
	if err != nil {
		return err
	}
	return writeSupervisorState(statePath, supervisorState{
		ContainerName: containerName,
		Network:       cfg.Network,
		PolicyOnly:    true,
	})
}

// writeSupervisorState writes state for readSupervisorState.
func writeSupervisorState(statePath string, state supervisorState) error {
	data, err := json.Marshal(state)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(statePath), 0o700); err != nil {
		return err
	}
	return os.WriteFile(statePath, data, 0o600)
}

// needsSupervisor reports whether a session has anything for a supervisor to
// run: security monitoring, a runtime limit or the watch over masks.
func needsSupervisor(cfg *config.Config, runtime config.RuntimeLimits, masks *secretMaskState) bool {
	if masks != nil || config.BoolVal(cfg.Monitoring.Enabled) {
		return true
	}
	d, err := limits.ParseDuration(runtime.MaxDuration)
	return err == nil && d > 0
}

// readSupervisorState reads the state `coi shell` wrote for a supervisor.
func readSupervisorState(statePath string) (supervisorState, error) {
	var state supervisorState
	data, err := os.ReadFile(statePath)
	if err != nil {
		return state, fmt.Errorf("read supervisor state: %w", err)
	}
	if err := json.Unmarshal(data, &state); err != nil {
		return state, fmt.Errorf("parse supervisor state: %w", err)
	}
	return state, nil
}

// coiRunDir is the directory coi keeps per-container runtime state under the
// user's home: supervisor and agent-relay state files, their locks, and the
// agent-relay socket and log.
func coiRunDir() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".coi", "run"), nil
}

// supervisorPaths returns the state and lock file paths for a container.
func supervisorPaths(containerName string) (statePath, lockPath string, err error) {
	dir, err := coiRunDir()
	if err != nil {
		return "", "", err
	}
	return filepath.Join(dir, containerName+".supervisor.json"),
		filepath.Join(dir, containerName+".supervisor.lock"), nil
}

// lockSupervisor takes the container's supervisor lock without blocking. It
// returns (nil, nil) when another supervisor already holds it. The lock is
// released when the returned file is closed (or the process exits).
func lockSupervisor(lockPath string) (*os.File, error) {
	if err := os.MkdirAll(filepath.Dir(lockPath), 0o700); err != nil {
		return nil, err
	}
	f, err := flock.TryLock(lockPath)
	if err != nil {
		if errors.Is(err, flock.ErrBusy) {
			return nil, nil
		}
		return nil, err
	}
	return f, nil
}

// lockSupervisorWaiting takes the supervisor lock like lockSupervisor, but
// retries a held lock for supervisorBusyRetry before concluding a supervisor
// already runs: a `coi clean` probe holds it for a moment only, and a start
// that mistook that for a running supervisor would leave the session
// unmonitored. It returns (nil, nil) only when the lock stays held for the
// whole retry.
func lockSupervisorWaiting(lockPath string) (*os.File, error) {
	deadline := time.Now().Add(supervisorBusyRetry)
	for {
		f, err := lockSupervisor(lockPath)
		if err != nil || f != nil {
			return f, err
		}
		if supervisorBusyHook != nil {
			supervisorBusyHook()
		}
		if time.Now().After(deadline) {
			return nil, nil
		}
		time.Sleep(supervisorBusyPoll)
	}
}

// supervisorLockHeld reports whether a supervisor currently holds the
// container's supervisor lock. It takes the lock and releases it at once;
// a supervisor start waits out that moment (lockSupervisorWaiting), so the
// probe cannot strand a session unmonitored. A container that never had a
// supervisor reports false without creating the lock file.
func supervisorLockHeld(containerName string) (bool, error) {
	_, lockPath, err := supervisorPaths(containerName)
	if err != nil {
		return false, err
	}
	if _, err := os.Stat(lockPath); err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, err
	}
	f, err := lockSupervisor(lockPath)
	if err != nil {
		return false, err
	}
	if f == nil {
		return true, nil
	}
	_ = f.Close()
	return false, nil
}

// startSessionSupervisor starts the container's supervisor unless one is
// already running for it (a re-attach keeps the existing one, so its runtime
// limit keeps counting from the original start). alreadyRunning reports the
// latter.
func startSessionSupervisor(state supervisorState, log *logger.SessionLogger) (alreadyRunning bool, err error) {
	statePath, lockPath, err := supervisorPaths(state.ContainerName)
	if err != nil {
		return false, err
	}
	held, err := lockSupervisorWaiting(lockPath)
	if err != nil {
		return false, fmt.Errorf("supervisor lock: %w", err)
	}
	if held == nil {
		log.Printf("[supervisor] already running for %s", state.ContainerName)
		return true, nil
	}
	// Probe only: the supervisor takes the lock itself.
	_ = held.Close()
	return false, launchSupervisor(statePath, state, log)
}

// launchSupervisor writes state to statePath and starts a supervisor process
// on it.
func launchSupervisor(statePath string, state supervisorState, log *logger.SessionLogger) error {
	if err := writeSupervisorState(statePath, state); err != nil {
		return err
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if err := startSupervisorProcess(exe, statePath, log.ErrPath()); err != nil {
		return fmt.Errorf("start supervisor: %w", err)
	}
	log.Printf("[supervisor] started for %s", state.ContainerName)
	return nil
}

// startSupervisorProcess launches the detached supervisor process for
// statePath, logging startup failures to logPath. A test seam: a test records
// the call instead of starting a process.
var startSupervisorProcess = func(exe, statePath, logPath string) error {
	return startDetachedProcess(exe, []string{"supervise", "--state", statePath}, logPath)
}

// startDetachedProcess launches exe with args in a new session (setsid) so it
// outlives the caller, appending its stdout and stderr to logPath. A test seam:
// the real one execs this binary; a test records the call instead of starting
// a process.
var startDetachedProcess = func(exe string, args []string, logPath string) error {
	cmd := exec.Command(exe, args...) //nolint:gosec // our own binary
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	cmd.Dir = "/"
	// The child writes its diagnostics to the log itself; its stdout/stderr
	// only carry a startup failure, so send them there too.
	if out, err := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o640); err == nil {
		cmd.Stdout, cmd.Stderr = out, out
		defer out.Close()
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	_ = cmd.Process.Release()
	return nil
}

// waitSupervisorExit waits up to timeout for the container's supervisor to
// release its lock. It reports false when it still holds it.
func waitSupervisorExit(containerName string, timeout time.Duration) bool {
	_, lockPath, err := supervisorPaths(containerName)
	if err != nil {
		return false
	}
	deadline := time.Now().Add(timeout)
	for {
		held, err := lockSupervisor(lockPath)
		if err == nil && held != nil {
			_ = held.Close()
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// supervisorNotice is the line coi shell prints once the session supervisor
// owns any of the security monitoring, the runtime limit and the secret_paths
// watch. The supervisor itself writes only to the session log, so this says
// what it covers, that it outlives this command, and where to look. It never
// uses the [limits] prefix: runtime-limit diagnostics are kept off the terminal
// (#372).
func supervisorNotice(monitoring bool, maxDuration string, masks, alreadyRunning bool, logPath string) string {
	var covers []string
	if monitoring {
		covers = append(covers, "security monitoring")
	}
	if d, err := limits.ParseDuration(maxDuration); err == nil && d > 0 {
		covers = append(covers, "the "+maxDuration+" max_duration limit")
	}
	if masks {
		covers = append(covers, "the secret_paths watch")
	}
	what := strings.Join(covers, " and ")
	if len(covers) == 3 {
		what = covers[0] + ", " + covers[1] + " and " + covers[2]
	}
	msg := "[supervisor] Running " + what + " until the container stops"
	if alreadyRunning {
		msg = "[supervisor] Already running for this container (" + what + ")"
	}
	if logPath != "" {
		msg += " (log: " + logPath + ")"
	}
	return msg
}

var superviseStatePath string

var superviseCmd = &cobra.Command{
	Use:    "supervise",
	Short:  "Run a session's monitoring, runtime limit and secret_paths watch until its container stops (internal)",
	Hidden: true,
	Args:   usageArgs(cobra.NoArgs),
	RunE: func(cmd *cobra.Command, _ []string) error {
		return runSupervisor(superviseStatePath)
	},
}

func init() {
	superviseCmd.Flags().StringVar(&superviseStatePath, "state", "", "Path to the supervisor state file")
	_ = superviseCmd.MarkFlagRequired("state")
}

// runSupervisor runs the container's monitoring, runtime-limit timer and
// secret_paths watch until the container stops or is deleted, then stops them
// (removing the nft rules) and exits.
func runSupervisor(statePath string) error {
	state, err := readSupervisorState(statePath)
	if err != nil {
		return err
	}
	if !state.MasksOnly {
		_, lockPath, err := supervisorPaths(state.ContainerName)
		if err != nil {
			return err
		}
		held, err := lockSupervisorWaiting(lockPath)
		if err != nil {
			return fmt.Errorf("supervisor lock: %w", err)
		}
		if held == nil {
			return nil // another supervisor already runs for this container
		}
		defer held.Close()
	}

	// Same process-wide settings `coi shell` applied for this session.
	container.Configure(state.Incus.Project, state.Incus.CodeUser, state.Incus.CodeUID)
	network.SetSudoAllowed(state.Network.SudoAllowed())

	home, _ := os.UserHomeDir()
	log := logger.New(state.ContainerName, home)
	defer log.Close()

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP)
	defer stop()

	cfg := &config.Config{
		Incus:      state.Incus,
		Network:    state.Network,
		Monitoring: state.Monitoring,
		Detection:  state.Detection,
	}
	a := &App{cfg: cfg}
	if teardown := a.startSupervisedMonitoring(ctx, state, log); teardown != nil {
		defer teardown()
	}

	if d, err := limits.ParseDuration(state.Runtime.MaxDuration); err == nil && d > 0 {
		tm := limits.NewTimeoutMonitor(ctx, state.ContainerName, d,
			config.BoolVal(state.Runtime.AutoStop), config.BoolVal(state.Runtime.StopGraceful),
			state.Incus.Project, log)
		if wait, maxWait, err := state.Runtime.StopIdleWaits(); err != nil {
			log.Errorf("[supervisor] %v; max_duration stops without waiting for an idle session", err)
		} else if wait > 0 {
			tm.SetIdleWait(wait, maxWait, newTmuxIdleWatcher(state.ContainerName))
		}
		tm.Start()
		defer tm.Stop()
	}

	var stopWatch func()
	startWatch := func() {
		stopWatch = func() {}
		if state.SecretMasks != nil {
			stopWatch = startSecretMaskWatch(ctx, state.ContainerName, *state.SecretMasks, func(msg string) {
				log.Errorf("[security] %s", msg)
			})
		}
	}
	startWatch()
	defer func() { stopWatch() }()

	superviseUntilGone(ctx, state.ContainerName, "[supervisor]", supervisorPollInterval, supervisorMaxQueryFailure, log,
		func() bool {
			masks, changed := secretMasksChanged(state.ContainerName, state.SecretMasks)
			if !changed {
				return false
			}
			if state.MasksOnly {
				log.Printf("[supervisor] %s was started again, stopping", state.ContainerName)
				return true
			}
			stopWatch()
			state.SecretMasks = masks
			startWatch()
			return false
		})
	return nil
}

// superviseUntilGone polls containerGone every interval until the container is
// gone or deleted, ctx is cancelled, or Incus cannot report its state for
// maxQueryFailure straight. prefix labels each log line. onPoll runs before
// each status query; when it returns true, supervision ends; a nil onPoll
// does nothing. It returns when supervision ends.
func superviseUntilGone(ctx context.Context, name, prefix string, interval, maxQueryFailure time.Duration, log *logger.SessionLogger, onPoll func() bool) {
	log.Printf("%s supervising %s", prefix, name)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	var failingSince time.Time
	for {
		select {
		case <-ctx.Done():
			log.Printf("%s stopping (signal)", prefix)
			return
		case <-ticker.C:
			if onPoll != nil && onPoll() {
				return
			}
			gone, why, err := containerGone(name)
			if err != nil {
				if failingSince.IsZero() {
					failingSince = time.Now()
				}
				if time.Since(failingSince) > maxQueryFailure {
					log.Errorf("%s can't query %s for %s (%v), stopping", prefix, name, maxQueryFailure, err)
					return
				}
				continue
			}
			failingSince = time.Time{}
			if gone {
				log.Printf("%s %s %s, stopping", prefix, name, why)
				return
			}
		}
	}
}

// startSupervisedMonitoring starts the monitors for the supervised container.
// A supervisor always watches a session's container, whose tool starts right
// after the monitor, so the monitor's start-up I/O window opens (see
// Detector.WithIOStartupWindow).
func (a *App) startSupervisedMonitoring(ctx context.Context, state supervisorState, log *logger.SessionLogger) session.Teardown {
	var mon monitor.MonitorDaemon
	var nft nftmonitor.NFTMonitorDaemon
	return a.startSessionMonitoring(ctx, state.ContainerName, state.WorkspacePath, true, log, &mon, &nft)
}

// containerGone reports whether the container was deleted or stopped. A
// frozen (auto-paused) container is still supervised. An incus error is
// returned rather than read as "gone": stopping the monitor on a transient
// failure would leave the container unwatched.
func containerGone(name string) (gone bool, why string, err error) {
	status, listed, err := container.ListedStatus(name)
	if err != nil {
		return false, "", err
	}
	gone, why = containerGoneFromStatus(status, listed)
	return gone, why, nil
}

// containerGoneFromStatus interprets one container's listed status and
// whether Incus lists it at all (split out so it can be tested without incus).
func containerGoneFromStatus(status string, listed bool) (bool, string) {
	if !listed {
		return true, "was deleted"
	}
	if container.StatusIsStopped(status) {
		return true, "stopped"
	}
	return false, ""
}
