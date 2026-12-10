package limits

import (
	"context"
	"fmt"
	"strings"
	"sync/atomic"
	"time"

	"github.com/coipond/coi/internal/container"
	"github.com/coipond/coi/internal/logger"
)

// TimeoutMonitor monitors a container's runtime and stops it when max duration is reached
type TimeoutMonitor struct {
	ContainerName string
	MaxDuration   time.Duration
	AutoStop      bool
	StopGraceful  bool
	Project       string
	Logger        *logger.SessionLogger

	// IdleWait, when set with an IdleWatcher, delays the stop at
	// MaxDuration until the session had no user input for this long, but
	// never by more than IdleMaxWait.
	IdleWait    time.Duration
	IdleMaxWait time.Duration
	idle        IdleWatcher

	ctx    context.Context
	cancel context.CancelFunc
	done   chan struct{}
	fired  atomic.Bool

	// now and after are the clock; package defaults, replaced in tests.
	now   func() time.Time
	after func(time.Duration) <-chan time.Time
}

// IdleWatcher tells the timeout monitor whether someone is using the session.
type IdleWatcher interface {
	// IdleFor is how long the session has been without user input. A
	// session nobody is attached to counts as idle.
	IdleFor(ctx context.Context) (time.Duration, error)
	// Notify shows msg to whoever is attached; best effort.
	Notify(ctx context.Context, msg string)
}

// idleRetryInterval is how long the monitor waits before asking the
// IdleWatcher again after it failed.
var idleRetryInterval = 5 * time.Second

// minIdlePoll keeps the idle polling from spinning: tmux reports activity in
// whole seconds.
const minIdlePoll = time.Second

// NewTimeoutMonitor creates a new timeout monitor.
// The monitor's internal context is derived from ctx, so cancelling ctx also
// stops the monitor (in addition to calling Stop explicitly).
func NewTimeoutMonitor(ctx context.Context, containerName string, maxDuration time.Duration, autoStop, stopGraceful bool, project string, log *logger.SessionLogger) *TimeoutMonitor {
	monCtx, cancel := context.WithCancel(ctx)
	return &TimeoutMonitor{
		ContainerName: containerName,
		MaxDuration:   maxDuration,
		AutoStop:      autoStop,
		StopGraceful:  stopGraceful,
		Project:       project,
		Logger:        log,
		ctx:           monCtx,
		cancel:        cancel,
		done:          make(chan struct{}),
		now:           time.Now,
		after:         time.After,
	}
}

// SetIdleWait makes the stop at MaxDuration wait until the session had no
// user input for wait, or until maxWait passed since the limit was reached,
// whichever comes first. Call it before Start.
func (tm *TimeoutMonitor) SetIdleWait(wait, maxWait time.Duration, w IdleWatcher) {
	tm.IdleWait = wait
	tm.IdleMaxWait = maxWait
	tm.idle = w
}

// Start starts the timeout monitor in a background goroutine
// Returns immediately - the monitor runs in the background
func (tm *TimeoutMonitor) Start() {
	if tm.MaxDuration == 0 {
		// No limit configured
		close(tm.done)
		return
	}

	if tm.AutoStop {
		tm.Logger.Printf("[limits] Container will auto-stop after %s", tm.MaxDuration)
	} else {
		tm.Logger.Printf("[limits] Runtime limit is %s; auto_stop is disabled, the container will not be stopped", tm.MaxDuration)
	}

	go tm.run()
}

// run is the main monitoring loop (runs in background goroutine)
func (tm *TimeoutMonitor) run() {
	defer close(tm.done)

	// Create a timer for the max duration
	timer := time.NewTimer(tm.MaxDuration)
	defer timer.Stop()

	select {
	case <-timer.C:
		// Timer expired - stop container if auto-stop is enabled
		if !tm.AutoStop {
			tm.Logger.Printf("[limits] Runtime limit reached (%s) but auto_stop is disabled", tm.MaxDuration)
			return
		}
		if tm.waitForIdle() {
			tm.handleTimeout()
		}
	case <-tm.ctx.Done():
		// Monitor was cancelled before timeout
		return
	}
}

// waitForIdle holds the stop at MaxDuration until the session had no user
// input for IdleWait, or IdleMaxWait passed. It returns false only when the
// monitor was stopped meanwhile. A failing IdleWatcher is asked again until
// the ceiling, so an error alone neither stops a session in use nor lets one
// outlive the limit.
func (tm *TimeoutMonitor) waitForIdle() bool {
	if tm.IdleWait <= 0 || tm.idle == nil {
		return true
	}
	deadline := tm.now().Add(tm.IdleMaxWait)
	tm.Logger.Printf("[limits] Runtime limit reached (%s); stopping after %s without input, at the latest in %s",
		tm.MaxDuration, tm.IdleWait, tm.IdleMaxWait)
	tm.idle.Notify(tm.ctx, fmt.Sprintf("coi: max_duration reached - the container stops after %s without input (at the latest in %s)",
		tm.IdleWait, tm.IdleMaxWait))
	for {
		wait := idleRetryInterval
		idleFor, err := tm.idle.IdleFor(tm.ctx)
		switch {
		case tm.ctx.Err() != nil:
			return false
		case err != nil:
			tm.Logger.Errorf("[limits] Could not read session activity: %v", err)
		case idleFor >= tm.IdleWait:
			tm.Logger.Printf("[limits] No input for %s", tm.IdleWait)
			return true
		default:
			// The session cannot be idle long enough any sooner.
			wait = max(tm.IdleWait-idleFor, minIdlePoll)
		}
		remaining := deadline.Sub(tm.now())
		if remaining <= 0 {
			tm.Logger.Printf("[limits] Session still in use after %s, stopping anyway", tm.IdleMaxWait)
			return true
		}
		select {
		case <-tm.ctx.Done():
			return false
		case <-tm.after(min(wait, remaining)):
		}
	}
}

// handleTimeout handles the timeout event by stopping the container
func (tm *TimeoutMonitor) handleTimeout() {
	stopType := "gracefully"
	if !tm.StopGraceful {
		stopType = "forcefully"
	}
	tm.Logger.Printf("[limits] Runtime limit reached (%s), stopping container %s...", tm.MaxDuration, stopType)

	// Recorded before the stop: an attached coi shell reads it as soon as
	// the stop ends its tmux attach (restart_on_max_duration), while a
	// graceful stop is still being verified here.
	tm.recordStopReason()

	mgr := container.NewManager(tm.ContainerName)

	if tm.StopGraceful {
		// Graceful: try non-force first, escalate to force if needed
		// StopGraceful=true means graceful shutdown (force=false)
		if err := tm.stopContainerQuietly(false); err != nil {
			tm.Logger.Errorf("[limits] Graceful stop failed: %v, forcing...", err)
			if ferr := tm.stopContainerQuietly(true); ferr != nil {
				tm.Logger.Errorf("[limits] Force stop after graceful failure also failed: %v", ferr)
			}
		}

		// Verify the container actually stopped, force again if it is still
		// running. A failed status check is treated as "state unknown" and we
		// force to be safe rather than assume it stopped.
		time.Sleep(5 * time.Second)
		running, rerr := mgr.Running()
		if rerr != nil {
			tm.Logger.Errorf("[limits] Could not determine container state after graceful stop: %v, forcing...", rerr)
		}
		if running || rerr != nil {
			tm.Logger.Println("[limits] Container still running after graceful stop, forcing...")
			if ferr := tm.stopContainerQuietly(true); ferr != nil {
				tm.Logger.Errorf("[limits] Final force stop failed: %v", ferr)
			}
		}
	} else {
		// StopGraceful=false means force stop immediately (force=true)
		if err := tm.stopContainerQuietly(true); err != nil {
			tm.Logger.Errorf("[limits] Error force-stopping container: %v", err)
			tm.clearStopReason()
			return
		}
	}

	// Only claim success if the container is confirmed stopped, so the log does
	// not report enforcement that did not happen.
	if running, rerr := mgr.Running(); rerr == nil && running {
		tm.Logger.Errorf("[limits] Container still running after stop attempts; runtime limit may not be enforced")
		tm.clearStopReason()
		return
	}
	tm.fired.Store(true)
	tm.Logger.Println("[limits] Container stopped due to runtime limit")
}

// recordStopReason records max_duration as the stop reason. An ephemeral
// container already gone is not an error; other failures are only logged.
func (tm *TimeoutMonitor) recordStopReason() {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := container.SetStateReason(ctx, tm.ContainerName, container.StateReasonMaxDuration); err != nil && !container.IsNotFoundErr(err) {
		tm.Logger.Errorf("[limits] Could not record the stop reason: %v", err)
	}
}

// clearStopReason removes the max_duration reason from a container the stop
// did not stop, so nothing reads it as stopped by the limit.
func (tm *TimeoutMonitor) clearStopReason() {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	keys := []string{container.StateReasonConfigKey, container.StateReasonAtConfigKey}
	if err := container.UnsetStateReasonKeys(ctx, tm.ContainerName, keys); err != nil && !container.IsNotFoundErr(err) {
		tm.Logger.Errorf("[limits] Could not clear the stop reason: %v", err)
	}
}

// stopContainerQuietly stops the container without streaming the incus
// subprocess output to the terminal. handleTimeout runs in a background
// goroutine while the AI tool session is attached, so container.Manager.Stop
// (which wires the incus subprocess stdio to os.Stdout/os.Stderr) would corrupt
// the user's TUI (issue #372 class). We capture the subprocess output and send
// it to the session log instead. A fresh timeout context is used so the stop
// completes even if the session's context is being cancelled concurrently.
func (tm *TimeoutMonitor) stopContainerQuietly(force bool) error {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	out, err := container.StopContainerQuiet(ctx, tm.ContainerName, force)
	if s := strings.TrimSpace(out); s != "" {
		tm.Logger.Printf("[limits] incus stop output: %s", s)
	}
	return err
}

// Stop stops the timeout monitor
// This should be called when the session ends normally (before timeout)
func (tm *TimeoutMonitor) Stop() {
	tm.cancel()
	// Wait for the background goroutine to finish
	<-tm.done
}

// Fired reports whether the monitor stopped the container at max_duration.
// It is final only after Stop returned.
func (tm *TimeoutMonitor) Fired() bool {
	return tm.fired.Load()
}
