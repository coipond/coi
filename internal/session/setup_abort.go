package session

import (
	"context"
	"fmt"
	"time"

	"github.com/coipond/coi/internal/network"
)

// signalGrace is how long a failed Setup waits for a signal to cancel ctx
// before it tears down, so the teardown can tell an interrupted launch from a
// failed one. A terminal Ctrl+C reaches coi's incus children (same process
// group) as well as coi, so a phase can fail from the signal before
// signal.NotifyContext has cancelled ctx.
const signalGrace = 200 * time.Millisecond

// runSetupPipeline runs Setup's phases. When a phase fails or ctx is cancelled
// (SIGINT or SIGTERM), it runs the teardowns the phases registered, so a
// failed or interrupted launch does not leave the container it started, or
// the host-side immutable flags it set, behind. When a phase fails after a
// teardown is registered, it first waits up to signalGrace for a cancellation.
// On success it stores those teardowns on result.Undo, for a caller step that
// fails after Setup.
func runSetupPipeline(ctx context.Context, phases []Phase, result *SetupResult) error {
	pipe := &Pipeline{}
	err := pipe.Run(ctx, phases...)
	if err != nil && ctx.Err() == nil && pipe.HasTeardowns() {
		select {
		case <-ctx.Done():
		case <-time.After(signalGrace):
		}
	}
	if err == nil {
		err = ctx.Err()
	}
	if err != nil {
		pipe.Teardown()
		return err
	}
	result.Undo = pipe.Teardown
	return nil
}

// launchTeardown undoes the container start of a failed or interrupted
// (ctx cancelled) launch. A container this launch created is removed unless
// it is delete-protected; a protected one, or an existing container this
// launch restarted, is stopped and kept. The boot isolation applied at start
// is lifted once the container is gone or positively stopped — by this
// teardown or by an interrupted restart before it — so no launch leaves
// stale chains; a container still up, or whose state cannot be read, keeps
// them.
func (st *setupState) launchTeardown(ctx context.Context, created bool) Teardown {
	return func() {
		how := "failed"
		if ctx.Err() != nil {
			how = "interrupted"
		}
		name := st.result.ContainerName
		RemoveImmutable(name, st.opts.Logger)
		mgr := st.result.Manager
		exists, err := retryCheck(mgr.Exists)
		if err != nil {
			st.opts.Logger(fmt.Sprintf("Warning: could not check container %s after the %s launch: %v", name, how, err))
			return
		}
		if !exists {
			// Gone: the chains are host state keyed by name and would
			// outlive it.
			liftBootIsolation(st.opts.Logger, name)
			return
		}
		if created && !st.opts.DeleteProtection {
			st.opts.Logger(fmt.Sprintf("Launch %s, removing the container...", how))
			if st.result.NetworkManager != nil {
				if err := st.result.NetworkManager.Teardown(context.Background(), name); err != nil {
					st.opts.Logger(fmt.Sprintf("Warning: Failed to cleanup network: %v", err))
				}
			}
			if err := retryOnce(func() error { return mgr.Delete(true) }); err != nil {
				st.opts.Logger(fmt.Sprintf("Warning: Failed to delete container: %v", err))
				st.liftIfDown()
				return
			}
			liftBootIsolation(st.opts.Logger, name)
			return
		}
		running, err := retryCheck(mgr.Running)
		if err != nil {
			st.opts.Logger(fmt.Sprintf("Warning: could not check container %s after the %s launch: %v", name, how, err))
			return
		}
		if !running {
			st.liftIfDown()
			return
		}
		st.opts.Logger(fmt.Sprintf("Launch %s, stopping the container (kept)...", how))
		if err := retryOnce(func() error { return mgr.Stop(true) }); err != nil {
			st.opts.Logger(fmt.Sprintf("Warning: Failed to stop container: %v", err))
			st.liftIfDown()
			return
		}
		liftBootIsolation(st.opts.Logger, name)
	}
}

// liftIfDown lifts the boot isolation of a container the teardown did not take
// down itself, if Incus positively says it is stopped or gone: an interrupted
// wait restart stops it before unwinding, and a stop or delete whose incus
// child was killed can still have taken effect. A Stopping or Error state can
// come back up, and a failed check cannot tell: both keep the chains.
func (st *setupState) liftIfDown() {
	if stopped, err := retryCheck(st.result.Manager.Stopped); err == nil && stopped {
		liftBootIsolation(st.opts.Logger, st.result.ContainerName)
	}
}

// liftBootIsolation removes the boot block and the bridge isolation chain
// after the teardown deleted or stopped the container: they are host nft
// state keyed by name and outlive it. A container the teardown could not
// stop or delete keeps them — running without isolation is the worse
// failure.
func liftBootIsolation(logf func(string), name string) {
	if err := network.RemoveBootIsolation(name); err != nil {
		logf(fmt.Sprintf("Warning: failed to lift the boot isolation for %s: %v", name, err))
	}
}

// retryOnce runs fn again if it fails: a second Ctrl+C also kills the
// teardown's own incus child.
func retryOnce(fn func() error) error {
	if err := fn(); err != nil {
		return fn()
	}
	return nil
}

// retryCheck is retryOnce for a check that returns a value.
func retryCheck[T any](fn func() (T, error)) (T, error) {
	if v, err := fn(); err == nil {
		return v, nil
	}
	return fn()
}
