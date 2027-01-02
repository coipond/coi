package session

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/container"
	"github.com/coipond/coi/internal/flock"
	"github.com/coipond/coi/internal/logger"
	"github.com/coipond/coi/internal/network"
	"github.com/coipond/coi/internal/tool"
)

// CleanupOptions contains options for cleaning up a session
type CleanupOptions struct {
	ContainerName  string
	SessionID      string    // Coi session ID for saving tool config data
	Persistent     bool      // If true, stop but don't delete container
	ProfileName    string    // Profile used for this session (saved in metadata for --resume)
	SessionsDir    string    // e.g., ~/.coi/sessions-claude
	SaveSession    bool      // Whether to save tool config directory
	Workspace      string    // Workspace directory path
	Tool           tool.Tool // AI coding tool being used
	NetworkManager network.NetworkManager
	SessionLogger  *logger.SessionLogger
	Logger         func(string)
	// ShutdownTimeout is how long (seconds) to wait for an in-progress guest
	// shutdown (`close`/poweroff) to finish before forcing the stop; <=0
	// uses config.DefaultShutdownTimeoutSeconds (callers should pass
	// cfg.Container.ShutdownTimeoutSeconds()).
	ShutdownTimeout int
	// ProfileFromDefault is set when ProfileName came only from [defaults]
	// profile; it is saved in metadata for --resume.
	ProfileFromDefault bool
	// ProfileFromResume is set when ProfileName came only from the resumed
	// session's metadata; a later resume re-derives it, so printed resume
	// commands leave it out.
	ProfileFromResume bool
	// KeepOnFailedSave keeps a stopped non-persistent container whose session
	// save failed instead of deleting it ([container] keep_on_failed_save).
	KeepOnFailedSave bool
}

// profileFlag renders the --profile flag repeating profile, shell-quoted.
func profileFlag(profile string) string {
	return "--profile " + container.ShellQuoteArgs([]string{profile})
}

// ResumeCommand renders the command that resumes sessionID. A profile the
// session ran under is repeated when the next launch would not re-derive it
// on its own: the profile may select the tool, and with it the sessions
// directory the resume reads. A [defaults] profile (fromDefault) and one
// remembered in the session's metadata (fromResume) are re-derived, and a
// remembered one may predate the profile_from_default mark, so repeating it
// could point the resume at the wrong sessions directory.
func ResumeCommand(sessionID, profile string, fromDefault, fromResume bool) string {
	cmd := "coi shell --resume=" + sessionID
	if profile != "" && !fromDefault && !fromResume {
		cmd += " " + profileFlag(profile)
	}
	return cmd
}

// guestProber is the manager slice the shutdown-detection helpers need;
// narrow so unit tests can fake it.
type guestProber interface {
	ExecCommand(command string, opts container.ExecCommandOptions) (string, error)
	Running() (bool, error)
	Stopped() (bool, error)
}

// probeExecTimeout bounds one guest probe: cleanup must never hang, and the
// exec transport CAN wedge against a dying (or responder-frozen) container.
const probeExecTimeout = 10 * time.Second

// Synthetic states probeGuestState derives from the probe's failure shape,
// distinct from anything `systemctl is-system-running` prints itself.
const (
	guestStateBusDown   = "coi:bus-down"   // guest answered: its D-Bus is gone (systemd tearing down)
	guestStateNoSystemd = "coi:no-systemd" // systemctl missing: this image can never answer
	guestStateNoAnswer  = "coi:no-answer"  // transport error or timeout: no evidence either way
	// guestStateShutdownRequested: the guest itself says a shutdown was asked
	// for — the coi power wrappers (close/stop/poweroff/...) left a fresh
	// marker, or a poweroff/halt/reboot job is queued in systemd.
	guestStateShutdownRequested = "coi:shutdown-requested"
)

// ShutdownMarkerPath is the marker the image's power wrappers (close, stop,
// poweroff, halt, reboot, shutdown) touch right before `systemctl --force
// poweroff`. It lives on /run (tmpfs, cleared every boot). Keep in sync with
// internal/image/build.sh.
const ShutdownMarkerPath = "/run/coi-shutdown-requested"

// guestProbeScript asks the guest everything the shutdown detector needs in ONE
// exec: systemd's manager state, whether a coi power wrapper just requested a
// shutdown (marker younger than a minute, so a stale one from a failed
// poweroff can't misfire), whether a poweroff-type job is queued (a graceful
// `systemctl poweroff`), and whether this image's wrappers write the marker at
// all. Only on an image whose wrappers write the marker is a single healthy
// answer trustworthy: every `close` there leaves positive evidence BEFORE the
// session ends, so "healthy, no marker, no queued job" can only be an exit.
const guestProbeScript = `systemctl is-system-running
[ -n "$(find ` + ShutdownMarkerPath + ` -newermt '60 seconds ago' 2>/dev/null)" ] && echo coi:marker
systemctl list-jobs --no-legend --no-pager 2>/dev/null | grep -Eq '(poweroff|halt|reboot|kexec)\.target' && echo coi:queued
grep -qs ` + ShutdownMarkerPath + ` /usr/local/libexec/coi-power && echo coi:marker-capable
systemctl is-system-running >/dev/null 2>&1`

// guestProbe is one answer from the guest.
type guestProbe struct {
	state string
	// markerCapable: the image's power wrappers write ShutdownMarkerPath, so a
	// single healthy answer already rules out a close.
	markerCapable bool
}

// probeGuestState runs guestProbeScript in the guest with a hard deadline and
// returns systemd's manager state ("stopping", "running", "degraded", ...) or
// one of the synthetic coi: states above. The script's exit status is
// is-system-running's, which is non-zero for every state except "running", so
// classification uses stdout first and the stderr of the ExitError second (the
// #588/#590 lesson: an incus-level failure and an in-guest failure arrive as
// the same error shape and MUST be told apart before deciding a container's
// fate).
func probeGuestState(mgr guestProber) guestProbe {
	type result struct {
		out string
		err error
	}
	ch := make(chan result, 1)
	go func() {
		out, err := mgr.ExecCommand(guestProbeScript, container.ExecCommandOptions{Capture: true})
		ch <- result{out, err}
	}()
	select {
	case r := <-ch:
		return classifyGuestProbe(r.out, r.err)
	case <-time.After(probeExecTimeout):
		// Abandon the wedged exec goroutine; the process is exiting soon
		// anyway, and blocking teardown forever is the one forbidden outcome.
		return guestProbe{state: guestStateNoAnswer}
	}
}

// classifyGuestProbe turns the probe's output into a guestProbe.
func classifyGuestProbe(out string, err error) guestProbe {
	var p guestProbe
	state := ""
	requested := false
	for _, line := range strings.Split(out, "\n") {
		switch line = strings.TrimSpace(line); line {
		case "":
		case "coi:marker", "coi:queued":
			requested = true
		case "coi:marker-capable":
			p.markerCapable = true
		default:
			if state == "" {
				state = line
			}
		}
	}
	switch {
	case requested:
		p.state = guestStateShutdownRequested
		return p
	case state != "":
		p.state = state
		return p
	}
	var exitErr *container.ExitError
	if errors.As(err, &exitErr) {
		switch stderr := exitErr.Stderr; {
		case strings.Contains(stderr, "Failed to connect to bus"):
			// systemctl ran but systemd's bus is gone — on a container
			// that still reports Running, that IS the shutdown tail.
			p.state = guestStateBusDown
			return p
		case strings.Contains(stderr, "command not found"):
			p.state = guestStateNoSystemd
			return p
		}
	}
	p.state = guestStateNoAnswer
	return p
}

// Shutdown-detection timing. A `close`/poweroff transitions the container to
// stopped within seconds; a normal `exit` never does. We OBSERVE that from
// outside incus (Running()) rather than predict it from a racy in-guest probe.
const (
	shutdownProbeInterval = 500 * time.Millisecond
	// shutdownDetectWindow bounds how long we observe the container before
	// concluding a normal exit. It must outlast a `close`'s stop time (the guest
	// exec transport can go dark mid-`--force poweroff` while incus still reports
	// Running for a few seconds) without hanging teardown indefinitely.
	shutdownDetectWindow = 10 * time.Second
	// healthyConfirmChecks is how many consecutive healthy systemd answers rule
	// out a normal exit on an image whose power wrappers do NOT leave a marker.
	// A `close` briefly passes through a healthy "running" answer in the window
	// between the poweroff being requested and systemd flipping to "stopping",
	// so there a SINGLE healthy probe cannot be trusted — that single-probe
	// trust was the issue #616 misdetection ("Container kept running" printed
	// over a container that was actually powering off). On a marker-capable
	// image the close leaves positive evidence first, so one answer suffices.
	healthyConfirmChecks = 3
	// stoppedConfirmChecks is how many consecutive error-free stopped answers
	// waitForStopped needs before it accepts the stop. A single one can be
	// stale: a status read queued on the LXC monitor while it runs the stop
	// hook gets ECONNRESET, which liblxc reports as stopped, and Incus then
	// lists Running again until the hook ends.
	stoppedConfirmChecks = 2
)

// stopConfirmTimeout bounds how long Cleanup waits for a container it first
// read as not running to confirm that stop before deciding to keep or remove
// it. A powering-off container can be listed stopped or failed while Incus'
// stop hook runs, then Running again for a moment; waiting lets the decision
// act on the final state. An error-free RUNNING answer ends the wait at once,
// and a stop that never confirms within this window is not acted on.
// A seam so tests shorten it.
var stopConfirmTimeout = 10 * time.Second

// guestShutdownInProgress reports whether the session ended because the container
// is shutting down (`close`/poweroff) rather than the user leaving the shell
// (`exit`). See shutdownInProgress; this is the production entry point.
func guestShutdownInProgress(mgr guestProber) bool {
	return shutdownInProgress(mgr, shutdownProbeInterval, shutdownDetectWindow, healthyConfirmChecks)
}

// shutdownInProgress decides shutdown-vs-exit from the OUTSIDE container state as
// the reliable signal, using the in-guest probe only as an accelerator that can
// ADD a positive detection but never veto one. Each poll, in order:
//
//   - container observed stopped (incus) -> shutdown (definitive; wins)
//   - guest reports a requested shutdown (coi wrapper marker / queued poweroff
//     job), systemd stopping, or bus down -> shutdown (fast positive)
//   - guest healthy N polls in a row -> normal exit (N in a row rules out the
//     brief pre-"stopping" window a close passes through; N is 1 on images
//     whose power wrappers leave a marker, since a close there is always
//     positively signalled before the session ends)
//   - image has no systemd -> normal exit (a close needs systemctl to fire)
//   - offline/unknown/no-answer -> ambiguous; keep observing
//
// If the container is still running with no positive signal when the window
// elapses, it was a normal exit. The function never returns true without
// positive evidence (an observed stop, or the guest itself saying it is
// shutting down), so it can never force-stop a container the user meant to keep.
func shutdownInProgress(mgr guestProber, interval, window time.Duration, healthyToExit int) bool {
	deadline := time.Now().Add(window)
	healthy := 0
	for {
		// Definitive, from outside incus: the container actually stopped. Checked
		// first each poll so a stop observed at any point wins immediately.
		if running, err := mgr.Running(); err == nil && !running {
			return true
		}

		probe := probeGuestState(mgr)
		switch probe.state {
		case "stopping", guestStateBusDown, guestStateShutdownRequested:
			return true
		case "running", "degraded", "maintenance", "initializing", "starting":
			healthy++
			if healthy >= healthyToExit || probe.markerCapable {
				return false
			}
		case guestStateNoSystemd:
			// This image can never answer, and a `close` needs systemctl to fire
			// in the first place — treat as a normal exit (the outside-state check
			// above still catches an externally-stopped container).
			return false
		default: // "offline", "unknown", coi:no-answer, anything unforeseen
			healthy = 0 // ambiguous — a healthy streak must be consecutive
		}

		if !time.Now().Before(deadline) {
			return false
		}
		time.Sleep(interval)
	}
}

// containerRunning reports the container's state and whether it could be
// determined at all. A daemon hiccup must not read as "stopped" — that is
// what would route an ephemeral cleanup into force-delete of a live
// container, or print "kept (stopped)" over a running one.
func containerRunning(mgr guestProber) (running, ok bool) {
	var err error
	for i := 0; i < 3; i++ {
		if running, err = mgr.Running(); err == nil {
			return running, true
		}
		time.Sleep(300 * time.Millisecond)
	}
	return false, false
}

// waitForStopped polls until the container verifiably stops:
// stoppedConfirmChecks error-free "stopped" or "gone" answers in a row
// (daemon errors and transient states such as Stopping or Error don't
// count, and neither does a single stopped answer: Incus reports Running
// again while its stop hook runs), the timeout elapses, or the user
// interrupts. Ctrl+C must not be a no-op here: this wait can hold the
// terminal for the whole graceful-shutdown window, and the shell's own
// signal plumbing is already disarmed by the time the deferred teardown
// runs.
func waitForStopped(mgr guestProber, timeout time.Duration) (stopped, interrupted bool) {
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sig)
	deadline := time.Now().Add(timeout)
	confirms := 0
	for time.Now().Before(deadline) {
		if stopped, err := mgr.Stopped(); err == nil && stopped {
			confirms++
			if confirms >= stoppedConfirmChecks {
				return true, false
			}
		} else {
			confirms = 0
		}
		select {
		case <-sig:
			return false, true
		case <-time.After(500 * time.Millisecond):
		}
	}
	return false, false
}

// confirmResult is confirmStopped's verdict on a container Cleanup first
// read as not running.
type confirmResult int

const (
	stopConfirmed confirmResult = iota // verifiably stopped: act on it
	stopStale                          // a RUNNING answer proved the first read stale
	stopFrozen                         // paused: decided as-is, no wait
	stopAmbiguous                      // timed out without a decisive answer
)

// String names the verdict for logs and test output.
func (r confirmResult) String() string {
	switch r {
	case stopConfirmed:
		return "confirmed"
	case stopStale:
		return "stale"
	case stopFrozen:
		return "frozen"
	default:
		return "ambiguous"
	}
}

// confirmStopped decides whether a container Cleanup first read as not
// running is verifiably stopped, by re-reading its listed status (poll)
// until the timeout. A single such answer can be stale: a status read queued
// on the LXC monitor while it runs the stop hook gets ECONNRESET, which
// liblxc reports as stopped, and Incus then lists Running again until the
// hook ends. Each poll decides:
//
//   - stoppedConfirmChecks consecutive stopped-or-gone answers -> stopConfirmed
//   - an error-free RUNNING answer -> stopStale at once: the first read was
//     stale and the container is alive (a liblxc monitor timeout answers
//     Stopped even for a running one), so waiting further could only waste
//     the window
//   - FROZEN -> stopFrozen: a paused container is not powering off and never
//     lists Stopped, so a wait could only expire
//   - transient states (Stopping, Error) and daemon errors answer neither;
//     an interrupt or the timeout ends it as stopAmbiguous
func confirmStopped(poll func() (status string, listed bool, err error), timeout time.Duration) confirmResult {
	// Ctrl+C must not be a no-op here (see waitForStopped for why the
	// shell's own plumbing cannot be relied on during teardown): an
	// interrupted wait is no confirmation.
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sig)
	deadline := time.Now().Add(timeout)
	confirms := 0
	for time.Now().Before(deadline) {
		status, listed, err := poll()
		switch {
		case err != nil:
			confirms = 0
		case !listed || container.StatusIsStopped(status):
			confirms++
			if confirms >= stoppedConfirmChecks {
				return stopConfirmed
			}
		case container.StatusIsRunning(status):
			return stopStale
		case container.StatusIsFrozen(status):
			return stopFrozen
		default: // Stopping, Error, READY: ambiguous, keep watching
			confirms = 0
		}
		select {
		case <-sig:
			return stopAmbiguous
		case <-time.After(500 * time.Millisecond):
		}
	}
	return stopAmbiguous
}

// cleanupPersistentMark decides whether a session that launched
// non-persistent still has a persistent container: `coi persist` may have
// marked it since launch, so the container key decides. An unreadable key
// could say persistent just the same: its error travels to the delete
// decision, which keeps the container rather than delete a kept one.
func cleanupPersistentMark(exists, launchedPersistent bool, containerName string) (persistent bool, markErr error) {
	if !exists || launchedPersistent {
		return launchedPersistent, nil
	}
	marked, err := container.IsPersistent(context.Background(), containerName)
	if err != nil {
		return false, err
	}
	return marked, nil
}

// Cleanup stops and deletes a container, optionally saving session data
func Cleanup(opts CleanupOptions) error {
	// Default logger
	if opts.Logger == nil {
		opts.Logger = func(msg string) {
			fmt.Fprintf(os.Stderr, "[cleanup] %s\n", msg)
		}
	}

	// Clear host-side immutable bits early, before any container operations.
	// This ensures immutable bits are cleared even if the container is already
	// stopped/deleted, and must happen before container deletion so the host
	// files are writable again.
	if opts.ContainerName != "" {
		RemoveImmutable(opts.ContainerName, opts.Logger)
	}

	if opts.ContainerName == "" {
		opts.Logger("No container to clean up")
		return nil
	}

	// The address-retry sweep saves and deletes a stopped container to free
	// its network address; that is the same work this Cleanup does, and so is
	// another Cleanup of the same container (two shells attached to one
	// container end together on one poweroff). A start retry of a slot name
	// holds the same lock across its attempts and waits. For a slot name,
	// take the container's cleanup lock so these never run at once.
	releaseLock, lockTimedOut := acquireCleanupLock(opts.ContainerName, opts.Logger)
	defer releaseLock()

	mgr := container.NewManager(opts.ContainerName)

	// Check if container exists
	// Containers are always launched as non-ephemeral, so they should exist even when stopped
	exists, err := mgr.Exists()
	if err != nil {
		// Incus can't answer: the container may still exist. Fail safe as
		// the state check below does - no save, no network teardown, no
		// delete.
		resumeHint := "coi shell --resume"
		if opts.ProfileName != "" {
			resumeHint = ResumeCommand(opts.SessionID, opts.ProfileName, opts.ProfileFromDefault, opts.ProfileFromResume)
		}
		opts.Logger(fmt.Sprintf("Warning: could not check the container (incus unreachable: %v) - leaving it untouched; session data was NOT saved. When incus is back, use 'coi attach' or '%s'", err, resumeHint))
		closeSessionLogger(opts)
		return nil
	}

	reportLearnedNetwork(opts)

	// `coi persist` may have converted the session since launch: the
	// container key decides whether it is kept and what the metadata records.
	persistent, markErr := cleanupPersistentMark(exists, opts.Persistent, opts.ContainerName)

	// Save session data immediately — no pre-delay regardless of persistence mode.
	// saveSessionData handles the mid-shutdown race internally: on a transient SFTP
	// error it waits for the container to fully stop, then retries over a new
	// SFTP connection that incus serves from the stopped container's rootfs.
	var saveErr error
	if opts.SaveSession && exists && opts.SessionID != "" && opts.SessionsDir != "" && opts.Tool != nil && opts.Tool.ConfigDirName() != "" {
		if err := saveSessionData(mgr, opts.ContainerName, opts.SessionID, persistent, opts.ProfileName, opts.ProfileFromDefault, opts.Workspace, opts.SessionsDir, opts.Tool, opts.Logger, sessionDebug(opts)); err != nil {
			opts.Logger(fmt.Sprintf("Warning: Failed to save session data: %v", err))
			saveErr = err
		}
	}

	if lockTimedOut && exists {
		// The lock wait expired: a legitimate holder can outlast it — a
		// start retry holds the lock across 100 s of waits plus its start
		// attempts and sweeps, and a save by a Cleanup or a sweep can run
		// long — and a start retry's container is stopped between attempts,
		// so deleting it here would delete the container that retry is
		// about to start. The save above only read the container; its fate
		// belongs to the holder: a sweep, another Cleanup or `coi clean`
		// deletes it, a start retry starts it, and once a stuck holder
		// releases the lock `coi clean` can remove what is left. A
		// container that is already gone takes the "already removed" path
		// below, with its teardown backstop.
		opts.Logger(fmt.Sprintf("Warning: another coi is still saving, deleting or starting %s after %v: leaving the container untouched", opts.ContainerName, cleanupLockTimeout))
		closeSessionLogger(opts)
		return nil
	}

	// Determine the container's end state. `close`/poweroff powers the guest
	// off, but the shell dies at the START of that shutdown, so "running
	// right now" is ambiguous: ask the guest's systemd whether a shutdown is
	// in flight instead of guessing from a fixed wait. The old fixed ~5s
	// poll mislabeled any slower shutdown as a normal `exit`, leaking
	// ephemeral containers and printing "kept running" over a stopping one.
	running := false
	// frozen marks a paused container: not running and not stopped, its
	// processes are only suspended. confirmStopped decides it at once,
	// because a frozen container never lists Stopped.
	frozen := false
	if exists {
		var known bool
		running, known = containerRunning(mgr)
		// A container listed stopped can still be powering off: Incus
		// answers a stale Stopped, Error or Stopping while its stop hook
		// runs, then Running again. Do not act on that single answer:
		// confirmStopped decides whether the stop is real. A RUNNING
		// answer proves the first read was stale and the container is
		// alive (a liblxc monitor timeout answers Stopped even for a
		// running one): treat it as running, so the check below decides
		// shutdown-vs-exit from the guest rather than from the stale
		// listing - a live container must never be deleted or reported
		// "kept (stopped)".
		confirmation := stopConfirmed
		if known && !running {
			confirmation = confirmStopped(func() (string, bool, error) {
				return container.ListedStatus(opts.ContainerName)
			}, stopConfirmTimeout)
			if confirmation == stopStale {
				running = true
			}
			frozen = confirmation == stopFrozen
		}
		switch {
		case !known:
			// Incus can't answer right now: fail safe. Claim nothing about
			// the state and do nothing destructive.
			opts.Logger("Warning: could not determine container state (incus unreachable) - leaving the container untouched")
			running = true
		case confirmation == stopAmbiguous:
			// Incus kept answering a transient state or an error: the stop
			// is neither confirmed nor contradicted. Fail safe like the
			// unreadable state above - the shutdown check would read the
			// same Stopping or Error answer as an observed stop and
			// force-stop a container the user wanted kept.
			opts.Logger("Warning: could not confirm the container stopped (incus keeps answering Stopping, Error or nothing) - leaving the container untouched")
			running = true
		case running && guestShutdownInProgress(mgr):
			timeout := opts.ShutdownTimeout
			if timeout <= 0 {
				timeout = config.DefaultShutdownTimeoutSeconds
			}
			opts.Logger("Container is shutting down, waiting for it to stop...")
			stopped, interrupted := waitForStopped(mgr, time.Duration(timeout)*time.Second)
			if !stopped {
				// The shutdown is positively known at this point — finish the
				// job rather than relapse into "kept running" (stock systemd
				// units get 90s stop budgets, longer than our default window;
				// this is the same escalation `coi shutdown` applies after
				// its graceful window).
				if interrupted {
					opts.Logger("Interrupted - forcing the stop...")
				} else {
					opts.Logger(fmt.Sprintf("Still shutting down after %ds - forcing the stop...", timeout))
				}
				if err := mgr.Stop(true); err != nil {
					opts.Logger(fmt.Sprintf("Warning: force stop failed: %v", err))
				}
			}
			// Re-read the final state; if incus can't answer, the shutdown we
			// positively detected is the best evidence — treat as stopped.
			if r, ok := containerRunning(mgr); ok {
				running = r
			} else {
				running = false
			}
		}
	}

	// Handle container based on persistence mode
	if persistent {
		// Persistent mode: keep the container — and report its ACTUAL state,
		// so a `close` doesn't get answered with "use 'coi attach'".
		switch {
		case !exists:
			opts.Logger("Container no longer exists - nothing to keep")
		case running:
			opts.Logger(fmt.Sprintf("Container kept running - use 'coi attach' to reconnect, 'coi container stop %[1]s' to stop, or 'coi container stop --force %[1]s' to force stop", opts.ContainerName))
		case frozen:
			opts.Logger(fmt.Sprintf("Container kept (frozen) - run 'coi unfreeze %s' to resume it", opts.ContainerName))
		default:
			opts.Logger(persistentStoppedReport(opts, saveErr))
		}
	} else {
		// Non-persistent mode: behavior depends on how user exited.
		// - Container still running (user typed 'exit' or detached): keep it running.
		// - Container stopped or shutting down (user ran 'close'/'sudo poweroff'): delete it.
		if exists {
			if running {
				// Container still running - user exited normally, keep it for potential re-attach.
				opts.Logger("Container kept running - use 'coi attach' to reconnect, 'coi shutdown' to stop, or 'coi kill' to force stop")
			} else {
				// The container is stopped. A concurrent `coi image publish`
				// stops it and reads its rootfs into an image; deleting it
				// then loses both the image and the container. Take the
				// publish lock and hold it across the delete below: busy
				// means a publish (or a `coi clean` or address sweep that
				// takes it too) is working on this container, so leave it to
				// that operation. Take it before the failed-save keep below:
				// that branch's "kept" text would be false, because the
				// publish deletes the container.
				publishRelease, publishBusy := holdPublishLock(opts)
				if publishRelease != nil {
					defer publishRelease()
				}
				switch {
				case publishBusy:
					teardownStoppedNetwork(opts)
					if saveErr != nil {
						opts.Logger(fmt.Sprintf("Another coi is publishing %s as an image or deleting it, so it is left alone; if it stays, 'coi clean' removes it. Session data could NOT be saved (%v): the conversation since the last saved copy is at risk", opts.ContainerName, saveErr))
					} else {
						opts.Logger(fmt.Sprintf("Another coi is publishing %s as an image or deleting it, so it is left alone; if it stays, 'coi clean' removes it", opts.ContainerName))
					}
				case saveErr != nil && opts.KeepOnFailedSave:
					// The stopped container holds the only copy of the
					// conversation since the last save. Its firewall rules
					// are not needed while it is stopped; a later launch
					// sets them up again.
					teardownStoppedNetwork(opts)
					opts.Logger(keptAfterFailedSaveReport(opts, saveErr, frozen))
				case markErr != nil:
					// The unreadable mark could say persistent: keep the
					// container rather than delete a kept one. The session
					// save above still ran.
					opts.Logger(fmt.Sprintf("Warning: %v - keeping the container; nothing was deleted", markErr))
				case container.DeleteProtected(context.Background(), opts.ContainerName):
					// Protected: keep it and name the override — without the
					// pre-check the delete below would stop the container, get
					// Incus' refusal back, and report the cleanup as a failure.
					opts.Logger(container.DeleteProtectedRefusal(opts.ContainerName))
				default:
					// Container stopped (user ran 'sudo poweroff') or frozen -
					// delete it. delete --force ends a frozen container too:
					// Incus force-stops it (SIGKILL, then unfreeze) first.
					if frozen {
						opts.Logger("Container was frozen, removing...")
					} else {
						opts.Logger("Container was stopped, removing...")
					}

					// Clean up network FIRST while container still exists
					// This ensures we can get the container IP to remove firewall rules
					teardownStoppedNetwork(opts)

					// Now delete container
					if err := mgr.Delete(true); err != nil {
						opts.Logger(fmt.Sprintf("Warning: Failed to delete container: %v", err))
					} else if saveErr != nil {
						// Don't claim the data is safe when the save above failed —
						// with the container gone it is unrecoverable.
						opts.Logger(fmt.Sprintf("Container removed - session data could NOT be saved (%v): the conversation since the last saved copy is lost. Set [container] keep_on_failed_save = true to keep the container when a save fails", saveErr))
					} else {
						opts.Logger("Container removed (session data saved for --resume)")
					}
				}
			}
		} else {
			opts.Logger("Container was already removed")
			// The container was deleted out from under us — typically the threat
			// responder auto-killed it (it stops+deletes the container itself), or
			// it was removed externally. The block above (which runs Teardown) is
			// skipped in that case, so without this backstop the per-IP nft rules
			// would be orphaned until the next `coi clean --orphans`. Teardown uses
			// the cached setup-time IP and is idempotent, so it is safe to run here
			// even if the responder already cleaned up. (Fixes the intermittent
			// auto-kill nft-rule-cleanup flake.)
			if opts.NetworkManager != nil {
				if err := opts.NetworkManager.Teardown(context.Background(), opts.ContainerName); err != nil {
					opts.Logger(fmt.Sprintf("Warning: Failed to cleanup network after external removal: %v", err))
				}
			}
		}
	}

	closeSessionLogger(opts)

	return nil
}

// teardownStoppedNetwork removes a stopped container's per-IP firewall rules
// while it still exists; they are not needed while it is stopped and a later
// launch sets them up again. Teardown is idempotent.
func teardownStoppedNetwork(opts CleanupOptions) {
	if opts.NetworkManager == nil {
		return
	}
	if err := opts.NetworkManager.Teardown(context.Background(), opts.ContainerName); err != nil {
		opts.Logger(fmt.Sprintf("Warning: Failed to cleanup network: %v", err))
	}
}

// holdPublishLock takes a stopped container's publish lock before Cleanup
// deletes it, so a concurrent `coi image publish` cannot be reading its
// rootfs when the delete runs. It returns release (nil when the lock was not
// taken) and busy, true when a publish, `coi clean` or address sweep holds it:
// the caller then leaves the container to that operation. A lock error that is
// not busy warns and proceeds, like acquireCleanupLock: no retry fixes it.
func holdPublishLock(opts CleanupOptions) (release func(), busy bool) {
	lock, err := tryPublishLock(opts.ContainerName)
	switch {
	case err == nil:
		return func() { _ = lock.Close() }, false
	case errors.Is(err, flock.ErrBusy):
		return nil, true
	default:
		opts.Logger(fmt.Sprintf("Warning: could not take the publish lock for %s: %v", opts.ContainerName, err))
		return nil, false
	}
}

// keptAfterFailedSaveReport decides the keep-on-failed-save message. `coi
// clean` can delete a non-slot container during the save (the cleanup lock
// guards slot names only), so a stopped container is re-checked before it
// is reported kept: one missing from the listing was removed and its
// conversation since the last saved copy is lost. A frozen container is
// not re-checked: clean without --pools does not delete a frozen one, so
// its kept-report stands; an unreadable answer proves nothing and the
// kept-report stands too.
func keptAfterFailedSaveReport(opts CleanupOptions, saveErr error, frozen bool) string {
	if !frozen {
		if _, listed, err := container.ListedStatus(opts.ContainerName); err == nil && !listed {
			return fmt.Sprintf("Container was removed during the save - session data could NOT be saved (%v): the conversation since the last saved copy is lost", saveErr)
		}
	}
	keptState := "stopped"
	if frozen {
		keptState = "frozen"
	}
	resumeCommand := ResumeCommand(opts.SessionID, opts.ProfileName, opts.ProfileFromDefault, opts.ProfileFromResume)
	return fmt.Sprintf("Container kept (%s) - session data could NOT be saved (%v). Fix the cause (e.g. free disk space), then run '%s' to save it and continue, or remove it with 'coi kill %s' or 'coi clean'", keptState, saveErr, resumeCommand, opts.ContainerName)
}

// persistentStoppedReport decides what a stopped persistent container is
// reported as when the session ends. `coi clean --include-persistent` can
// delete it between the save and this report (the cleanup lock guards slot
// names only), so the listing is re-checked: a container that is gone is
// reported as removed, not kept, and the save outcome says whether the
// conversation survived. A frozen container never reaches this helper: clean
// without --pools does not delete a frozen one, so its kept-report stands.
// An unreadable re-check keeps the kept-report rather than claiming a
// removal it did not see. A resume command is not used here: with
// `persistent = false` in the config against the kept mark a resume deletes
// the container (the config wins and the leftover is deleted), and the tool
// refuses a resume of a session that never held a conversation.
//
// A launch that repeats the profile names the container, and so does any
// launch of a container whose name is not of the slot form. A plain
// `coi shell` restarts the lowest stopped container marked persistent in the
// workspace, and only while [container] persistent is not false: with false
// it allocates the next free slot and leaves the kept one stopped, and with
// two kept containers it restarts the lower slot, which may be another
// session's. A --container launch starts the container it names whatever the
// config says, yet it still runs from a workspace: the protected paths, the
// project config and the profiles are read from the directory it starts in,
// so every form of this command keeps the workspace wording.
func persistentStoppedReport(opts CleanupOptions, saveErr error) string {
	if _, listed, err := container.ListedStatus(opts.ContainerName); err == nil && !listed {
		if saveErr != nil {
			return fmt.Sprintf("Container was removed during the save - session data could NOT be saved (%v): the conversation since the last saved copy is lost", saveErr)
		}
		return "Container was removed during the session - session data was saved for --resume or there was nothing to save"
	}
	// A [defaults] profile applies to the next launch on its own; a profile
	// remembered from a resumed session is not: only a resume re-derives it,
	// and a resume is not what this message prints.
	if opts.ProfileName != "" && !opts.ProfileFromDefault {
		return fmt.Sprintf("Container kept (stopped) - run 'coi shell --container %s %s' in this workspace to start it again", opts.ContainerName, profileFlag(opts.ProfileName))
	}
	if !IsContainerName(opts.ContainerName) {
		return fmt.Sprintf("Container kept (stopped) - run 'coi shell --container %s' in this workspace to start it again", opts.ContainerName)
	}
	return "Container kept (stopped) - run 'coi shell' in this workspace to start it again"
}

// sessionDebug returns a debug sink that writes to the session log, if any
func sessionDebug(opts CleanupOptions) func(string) {
	return func(msg string) {
		if opts.SessionLogger != nil {
			opts.SessionLogger.Println("[cleanup] " + msg)
		}
	}
}

// closeSessionLogger closes the session log, if any, and logs a close error
func closeSessionLogger(opts CleanupOptions) {
	if opts.SessionLogger != nil {
		if err := opts.SessionLogger.Close(); err != nil && opts.Logger != nil {
			opts.Logger(fmt.Sprintf("Warning: failed to close session log: %v", err))
		}
	}
}

// saveSessionData saves the tool config directory from the container. A pull
// that stops early still replaces the saved copy with what it got, and a
// container without the directory is no error.
func saveSessionData(mgr container.ContainerManager, containerName string, sessionID string, persistent bool, profileName string, profileFromDefault bool, workspace string, sessionsDir string, t tool.Tool, logger, debug func(string)) error {
	return pullSessionData(mgr, containerName, sessionID, persistent, profileName, profileFromDefault, workspace, sessionsDir, t, logger, debug, false)
}

// saveWholeSessionData is saveSessionData for a caller that deletes the
// container's copy next: only a complete pull replaces the saved copy, and
// anything less, a skipped regular file or directory included, is an error
// that leaves the saved copy, an interrupted swap of it and the metadata as
// they were. A metadata write that fails after a
// complete pull is an error too; the new saved copy stays.
func saveWholeSessionData(mgr container.ContainerManager, containerName string, sessionID string, persistent bool, profileName string, profileFromDefault bool, workspace string, sessionsDir string, t tool.Tool, logger, debug func(string)) error {
	err := pullSessionData(mgr, containerName, sessionID, persistent, profileName, profileFromDefault, workspace, sessionsDir, t, logger, debug, true)
	if err != nil {
		// Drops only empty dirs: coi clean would count them as a session.
		// A nested config dir (.config/goose) has a parent of its own.
		sessionDir := filepath.Join(sessionsDir, sessionID)
		for dir := filepath.Dir(filepath.Join(sessionDir, t.ConfigDirName())); len(dir) >= len(sessionDir); dir = filepath.Dir(dir) {
			_ = os.Remove(dir)
		}
	}
	return err
}

// pullSessionData is the save behind saveSessionData and, with whole set,
// saveWholeSessionData.
func pullSessionData(mgr container.ContainerManager, containerName string, sessionID string, persistent bool, profileName string, profileFromDefault bool, workspace string, sessionsDir string, t tool.Tool, logger, debug func(string), whole bool) error {
	// Determine home directory
	// For coi images, we always use /home/code
	// For other images, we use /root
	// Since we currently only support coi images, always use /home/code
	homeDir := "/home/" + container.CodeUser

	configDirName := t.ConfigDirName()
	stateDir := filepath.Join(homeDir, configDirName)

	// Create local session directory
	localSessionDir := filepath.Join(sessionsDir, sessionID)
	if err := os.MkdirAll(localSessionDir, 0o755); err != nil {
		return fmt.Errorf("failed to create session directory: %w", err)
	}

	logger(fmt.Sprintf("Saving session data to %s", localSessionDir))

	// Pull into a fresh sibling first and only replace the previous copy once
	// the new one is complete: deleting the old copy up front lost the only
	// backup whenever the pull then failed.
	localConfigDir := filepath.Join(localSessionDir, configDirName)
	if !whole {
		if err := finishSavedConfigSwap(localConfigDir); err != nil {
			return fmt.Errorf("failed to recover interrupted save: %w", err)
		}
	}
	stagingDir := localConfigDir + pullingSuffix
	if err := os.RemoveAll(stagingDir); err != nil {
		return fmt.Errorf("failed to clear staging directory: %w", err)
	}

	// The moment the saved copy would match the container, if the pull
	// completes: taken before any pull starts, because a tool that outlives
	// coi (it keeps running in tmux) can write turns while the pull walks
	// the tree, and those turns must count as newer than the copy that
	// missed them.
	matchedAt := getCurrentTime()

	// Fast path: one tar stream from the running container (seconds faster
	// than a file-by-file SFTP walk of a busy config dir). It needs a running
	// container; anything else falls back to `incus file pull` below.
	pulled := false
	partial := false
	if tp, ok := mgr.(tarPuller); ok {
		if err := tp.PullDirectoryTar(stateDir, stagingDir); err == nil {
			pulled = true
		} else {
			_ = os.RemoveAll(stagingDir)
			if !strings.Contains(strings.ToLower(err.Error()), "no such file") {
				logger(fmt.Sprintf("Fast session save unavailable (%v); using file pull", err))
			}
		}
	}

	// Pull config directory from container.
	//
	// On the normal exit path the container is running and SFTP is healthy —
	// the first attempt succeeds immediately.
	//
	// On the poweroff path, cleanup may start while the container's SFTP subsystem
	// is still mid-teardown (sshd killed by init, container not yet fully stopped).
	// On a transient SFTP/connection error we wait up to 5 s for the container to
	// fully stop, then retry. A stopped container's pull still uses SFTP:
	// once stopped, incus serves it from the mounted rootfs, not from inside
	// the stopping container, so the retry does not race the shutdown (if the
	// container is still not stopped after 5 s, the retry can race it). On a
	// stopped container the bounded pull skips a socket only because its SFTP
	// open fails with a status reply.
	var pullErr error
	for attempt := 0; attempt < 3 && !pulled; attempt++ {
		if attempt > 0 {
			// SFTP failed — wait for the container to fully stop so the
			// next attempt gets an SFTP server on the stopped rootfs.
			waitForStopped(mgr, 5*time.Second)
			_ = os.RemoveAll(stagingDir)
		}
		pullErr = pullConfigDir(mgr, stateDir, stagingDir, whole, logger, debug)
		if pullErr == nil {
			pulled = true
			break
		}
		if whole && (errors.Is(pullErr, container.ErrPullStopped) || configDirMissing(mgr, pullErr)) {
			break
		}
		if errors.Is(pullErr, container.ErrPullStopped) {
			logger(fmt.Sprintf("Warning: session save stopped (%v); keeping what was pulled", pullErr))
			pulled = pathExists(stagingDir)
			partial = true
			break
		}
		if configDirMissing(mgr, pullErr) {
			logger(fmt.Sprintf("No %s directory found in container", configDirName))
			return nil
		}
		msg := strings.ToLower(pullErr.Error())
		if !strings.Contains(msg, "sftp") &&
			!strings.Contains(msg, "unexpected eof") &&
			!strings.Contains(msg, "bad file descriptor") &&
			!strings.Contains(msg, "server unexpectedly closed") &&
			!strings.Contains(msg, "error receiving version packet") {
			break
		}
	}
	if !pulled {
		_ = os.RemoveAll(stagingDir)
		return fmt.Errorf("failed to pull %s directory: %w", configDirName, pullErr)
	}

	if te, ok := t.(tool.ToolWithSessionExcludes); ok {
		for _, f := range te.SessionExcludedFiles() {
			if err := os.RemoveAll(filepath.Join(stagingDir, f)); err != nil {
				_ = os.RemoveAll(stagingDir)
				return fmt.Errorf("failed to drop %s from saved session: %w", f, err)
			}
		}
	}

	if whole {
		if err := finishSavedConfigSwap(localConfigDir); err != nil {
			_ = os.RemoveAll(stagingDir)
			return fmt.Errorf("failed to recover interrupted save: %w", err)
		}
	}

	// Swap the new copy in.
	if err := os.Rename(stagingDir, localConfigDir+completeSuffix); err != nil {
		_ = os.RemoveAll(stagingDir)
		return fmt.Errorf("failed to store pulled %s directory: %w", configDirName, err)
	}
	if err := finishSavedConfigSwap(localConfigDir); err != nil {
		return fmt.Errorf("failed to store pulled %s directory: %w", configDirName, err)
	}

	// Save metadata
	metadata := SessionMetadata{
		SessionID:          sessionID,
		ContainerName:      containerName,
		Persistent:         persistent,
		ProfileName:        profileName,
		Workspace:          workspace,
		SavedAt:            getCurrentTime(),
		ProfileFromDefault: profileFromDefault,
	}

	metadataPath := filepath.Join(localSessionDir, "metadata.json")
	// The session start recorded the provenance; the save keeps it, and so
	// it keeps the match time when the pull stopped early: a partial copy
	// matched nothing, so the match time must not move - the next resume
	// then weighs the container against the last real match and keeps the
	// fuller memory instead of replacing it with the partial copy. A
	// session that never saved in full or restored has no earlier match:
	// its previous saved_at (the session start, or the last full save's)
	// is the newest moment its copy can claim, so turns written since
	// then stay newer than the partial copy too.
	if prev, err := LoadSessionMetadata(metadataPath); err == nil {
		metadata.Provenance = prev.Provenance
		metadata.MemoryMatchedAt = prev.MemoryMatchedAt
		if metadata.MemoryMatchedAt == "" {
			metadata.MemoryMatchedAt = prev.SavedAt
		}
	}
	if !partial {
		metadata.MemoryMatchedAt = matchedAt
	}
	if err := saveMetadata(metadataPath, metadata); err != nil {
		if whole {
			return fmt.Errorf("failed to save metadata: %w", err)
		}
		// Non-fatal - session data is already saved
		logger(fmt.Sprintf("Warning: Failed to save metadata: %v", err))
	}

	logger("Session data saved successfully")
	return nil
}

// containerPullStallTimeout is how long the file pull fallback of a session
// save, or a tool data copy (copyContainerDataDir), may make no progress
// before it skips the entry it is stuck on, so a FIFO in the container dir
// cannot hang the host-side coi.
var containerPullStallTimeout = 15 * time.Second

// pullConfigDir is the file pull fallback of a session save. It prefers the
// bounded pull that skips special files; whole is passed on to it (see
// PullDirectoryBounded).
func pullConfigDir(mgr container.ContainerManager, stateDir, stagingDir string, whole bool, logger, debug func(string)) error {
	if bp, ok := mgr.(boundedPuller); ok {
		return bp.PullDirectoryBounded(stateDir, stagingDir, containerPullStallTimeout, whole, debug, func(msg string) {
			logger("Warning: " + msg)
		})
	}
	return mgr.PullDirectory(stateDir, stagingDir)
}

// configDirMissing reports whether a failed config dir pull means the
// container has no config dir. A bounded pull says so with a sentinel: its
// errors can name a single entry that vanished mid-pull as "not found".
func configDirMissing(mgr container.ContainerManager, err error) bool {
	if _, ok := mgr.(boundedPuller); ok {
		return errors.Is(err, container.ErrPullSourceMissing)
	}
	return container.IsNotFoundText(err.Error())
}

// boundedPuller is implemented by *container.Manager: a stall-bounded
// directory pull that skips special files (see PullDirectoryBounded).
type boundedPuller interface {
	PullDirectoryBounded(containerPath, localPath string, stall time.Duration, whole bool, debug, warn func(string)) error
}

// tarPuller is implemented by *container.Manager: a one-stream directory pull
// from a running container (see PullDirectoryTar).
type tarPuller interface {
	PullDirectoryTar(containerPath, localPath string) error
}

// SessionMetadata contains information about a saved session
type SessionMetadata struct {
	SessionID     string `json:"session_id"`
	ContainerName string `json:"container_name"`
	Persistent    bool   `json:"persistent"`
	ProfileName   string `json:"profile_name"`
	Workspace     string `json:"workspace"`
	SavedAt       string `json:"saved_at"`
	// MemoryMatchedAt is when the container's tool memory and this saved copy
	// last matched: a full save or a restore stamps it, a resume that keeps
	// the container's memory carries it across; a save whose pull stopped
	// early keeps the previous value, because its partial copy matched
	// nothing. saved_at is no such thing -
	// SaveMetadataEarly rewrites it at every session start, including a resume
	// that changed nothing - so the fresh-resume newer-memory check weighs
	// against this instead. Empty on sessions saved before coi
	// tracked it; saved_at is the fallback for those.
	MemoryMatchedAt string `json:"memory_matched_at,omitempty"`
	// ProfileFromDefault is set when ProfileName came only from [defaults]
	// profile.
	ProfileFromDefault bool `json:"profile_from_default,omitempty"`
	Provenance
}

// Provenance records what produced a session: the coi build, the tool and
// the image the container was created from. A field is empty when unknown,
// e.g. in metadata written by an older coi.
type Provenance struct {
	CoiVersion string `json:"coi_version,omitempty"`
	Tool       string `json:"tool,omitempty"`
	// ImageAlias is the alias coi created the container from (user.coi.image),
	// ImageFingerprint the image it was created from (volatile.base_image):
	// the alias can name a newer image after a rebuild.
	ImageAlias       string `json:"image_alias,omitempty"`
	ImageFingerprint string `json:"image_fingerprint,omitempty"`
}

// ContainerProvenance returns the provenance of a session run by t with coi
// coiVersion in containerName. An image key it cannot read stays empty. It
// reads the expanded config: Setup's applied-state read leaves it cached, so
// a session start costs no Incus call here.
func ContainerProvenance(ctx context.Context, containerName, coiVersion string, t tool.Tool) Provenance {
	p := Provenance{CoiVersion: coiVersion}
	if t != nil {
		p.Tool = t.Name()
	}
	p.ImageAlias, _ = container.ConfigGetExpanded(ctx, containerName, container.ImageAliasConfigKey)
	p.ImageFingerprint, _ = container.ConfigGetExpanded(ctx, containerName, container.BaseImageConfigKey)
	return p
}

// saveMetadata saves session metadata to a JSON file
func saveMetadata(path string, metadata SessionMetadata) error {
	data, err := json.MarshalIndent(metadata, "", "  ")
	if err != nil {
		return fmt.Errorf("failed to marshal metadata: %w", err)
	}
	return os.WriteFile(path, append(data, '\n'), 0o644)
}

// getCurrentTime returns the current time for saved_at, with sub-second
// precision so the newer of two saves in one second is the latest session.
func getCurrentTime() string {
	return time.Now().Format(time.RFC3339Nano)
}

// DisplaySavedAt returns savedAt at whole seconds, as coi prints saved_at;
// a value it cannot parse is returned as is.
func DisplaySavedAt(savedAt string) string {
	t, err := time.Parse(time.RFC3339, savedAt)
	if err != nil {
		return savedAt
	}
	return t.Format(time.RFC3339)
}

// SaveMetadataEarly saves session metadata at session start so coi list can show correct status
func SaveMetadataEarly(sessionsDir, sessionID, containerName, workspace string, persistent bool, profileName string, profileFromDefault bool, provenance Provenance) error {
	// Create session directory if it doesn't exist
	sessionDir := filepath.Join(sessionsDir, sessionID)
	if err := os.MkdirAll(sessionDir, 0o755); err != nil {
		return fmt.Errorf("failed to create session directory: %w", err)
	}

	metadata := SessionMetadata{
		SessionID:          sessionID,
		ContainerName:      containerName,
		Persistent:         persistent,
		ProfileName:        profileName,
		Workspace:          workspace,
		SavedAt:            getCurrentTime(),
		ProfileFromDefault: profileFromDefault,
		Provenance:         provenance,
	}

	metadataPath := filepath.Join(sessionDir, "metadata.json")
	// The session start records the provenance and carries the memory match
	// time across: this launch has not made the container's memory and the
	// saved copy match or part, a save or a restore is what stamps that. A
	// session that never saved in full has no match time yet: its previous
	// saved_at is the newest moment its copy can claim (as in
	// saveSessionData), so turns written before a later start stay newer
	// than a save that stops early.
	if prev, err := LoadSessionMetadata(metadataPath); err == nil {
		metadata.MemoryMatchedAt = prev.MemoryMatchedAt
		if metadata.MemoryMatchedAt == "" {
			metadata.MemoryMatchedAt = prev.SavedAt
		}
	}
	return saveMetadata(metadataPath, metadata)
}

// stampMemoryMatched sets metadata's memory_matched_at to now: a restore just
// made the container's memory and the saved copy match at this moment. A
// failure is the caller's to log: without the stamp the next resume may keep
// the restored files as if newer (same content, a warning), never lose them.
func stampMemoryMatched(sessionsDir, sessionID string) error {
	return rewriteMemoryMatched(sessionsDir, sessionID, getCurrentTime())
}

// carryMemoryMatched materializes metadata's memory_matched_at from saved_at,
// the fallback a fresh-resume keep weighed against: a session saved before
// coi tracked the match time gets it recorded, so the next resume compares
// against the same moment instead of against a saved_at that a keeping resume
// has since moved on. An existing value is left alone.
func carryMemoryMatched(sessionsDir, sessionID string, matched time.Time) error {
	md, err := LoadSessionMetadata(filepath.Join(sessionsDir, sessionID, "metadata.json"))
	if err != nil || md.MemoryMatchedAt != "" {
		return err
	}
	return rewriteMemoryMatched(sessionsDir, sessionID, matched.Format(time.RFC3339Nano))
}

// rewriteMemoryMatched writes memory_matched_at into the session's metadata,
// keeping every other field as it is.
func rewriteMemoryMatched(sessionsDir, sessionID, matchedAt string) error {
	path := filepath.Join(sessionsDir, sessionID, "metadata.json")
	md, err := LoadSessionMetadata(path)
	if err != nil {
		return err
	}
	md.MemoryMatchedAt = matchedAt
	return saveMetadata(path, *md)
}

// SessionExists checks if a session with the given ID exists and is valid
func SessionExists(sessionsDir, sessionID string) bool {
	metadataPath := filepath.Join(sessionsDir, sessionID, "metadata.json")
	info, err := os.Stat(metadataPath)
	return err == nil && !info.IsDir()
}

// ListSavedSessions lists all saved sessions in the sessions directory
func ListSavedSessions(sessionsDir string) ([]string, error) {
	entries, err := os.ReadDir(sessionsDir)
	if err != nil {
		if os.IsNotExist(err) {
			return []string{}, nil
		}
		return nil, err
	}

	var sessions []string
	for _, entry := range entries {
		if entry.IsDir() {
			// Check if it contains a metadata.json file (tool-agnostic indicator)
			metadataPath := filepath.Join(sessionsDir, entry.Name(), "metadata.json")
			if info, err := os.Stat(metadataPath); err == nil && !info.IsDir() {
				sessions = append(sessions, entry.Name())
			}
		}
	}

	return sessions, nil
}

// GetLatestSession returns the most recently saved session ID
func GetLatestSession(sessionsDir string) (string, error) {
	sessions, err := ListSavedSessions(sessionsDir)
	if err != nil {
		return "", err
	}

	if len(sessions) == 0 {
		return "", fmt.Errorf("no saved sessions found")
	}

	// Find the most recent session by reading metadata
	var latestSession string
	var latestTime time.Time

	for _, sessionID := range sessions {
		metadataPath := filepath.Join(sessionsDir, sessionID, "metadata.json")
		metadata, err := LoadSessionMetadata(metadataPath)
		if err != nil {
			continue // Skip sessions without valid metadata
		}

		savedTime, err := time.Parse(time.RFC3339, metadata.SavedAt)
		if err != nil {
			continue
		}

		if latestSession == "" || savedTime.After(latestTime) {
			latestSession = sessionID
			latestTime = savedTime
		}
	}

	if latestSession == "" {
		return "", fmt.Errorf("no valid sessions found")
	}

	return latestSession, nil
}

// GetLatestSessionForWorkspace returns the most recent session ID for a specific workspace
func GetLatestSessionForWorkspace(sessionsDir, workspacePath, sessionName string) (string, error) {
	sessions, err := ListSavedSessions(sessionsDir)
	if err != nil {
		return "", err
	}

	if len(sessions) == 0 {
		return "", fmt.Errorf("no saved sessions found")
	}

	// Get the identity hash to match against. Saved sessions embed it in
	// their container name, so sessions saved under one session_name match
	// from ANY workspace — that is what lets --resume continue a named
	// session after the workspace moved. Sessions saved BEFORE a name was
	// adopted are path-keyed, so this workspace's path hash is a FALLBACK,
	// consulted only when NO session matches the named identity: adding
	// session_name must not orphan history, but a newer path-keyed session
	// (this path's pre-adoption life, or an unrelated project that once used
	// the path) must never shadow the named session's own history.
	identityHash := IdentityHash(workspacePath, sessionName)
	legacyHash := ""
	if sessionName != "" {
		legacyHash = WorkspaceHash(workspacePath)
	}

	// Find the most recent session for this identity, tracking the legacy
	// path-keyed candidate separately so it can never outrank a named match.
	var latestSession, latestLegacy string
	var latestTime, latestLegacyTime time.Time

	for _, sessionID := range sessions {
		metadataPath := filepath.Join(sessionsDir, sessionID, "metadata.json")
		metadata, err := LoadSessionMetadata(metadataPath)
		if err != nil {
			continue // Skip sessions without valid metadata
		}

		// Extract workspace hash from container name (format: claude-<hash>-<slot>)
		sessionHash, _, err := ParseContainerName(metadata.ContainerName)
		if err != nil {
			continue
		}

		savedTime, err := time.Parse(time.RFC3339, metadata.SavedAt)
		if err != nil {
			continue
		}

		switch sessionHash {
		case identityHash:
			if latestSession == "" || savedTime.After(latestTime) {
				latestSession = sessionID
				latestTime = savedTime
			}
		case legacyHash:
			if legacyHash != "" && (latestLegacy == "" || savedTime.After(latestLegacyTime)) {
				latestLegacy = sessionID
				latestLegacyTime = savedTime
			}
		}
	}

	if latestSession == "" {
		latestSession = latestLegacy
	}

	if latestSession == "" {
		return "", fmt.Errorf("no saved sessions found for workspace %s", workspacePath)
	}

	return latestSession, nil
}

// LoadSessionMetadata loads session metadata from a JSON file
func LoadSessionMetadata(path string) (*SessionMetadata, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	var metadata SessionMetadata
	if err := json.Unmarshal(data, &metadata); err != nil {
		return nil, fmt.Errorf("failed to parse metadata: %w", err)
	}

	if metadata.SessionID == "" {
		return nil, fmt.Errorf("invalid metadata: missing session_id")
	}

	return &metadata, nil
}
