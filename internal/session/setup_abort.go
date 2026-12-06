package session

import (
	"context"
	"fmt"
)

// runSetupPipeline runs Setup's phases. When ctx is cancelled (SIGINT or
// SIGTERM) it runs the teardowns they registered, so an interrupted launch
// does not leave the container it started behind. A phase that fails on its
// own leaves the container as it is.
func runSetupPipeline(ctx context.Context, phases []Phase) error {
	pipe := &Pipeline{}
	err := pipe.Run(ctx, phases...)
	if ctx.Err() != nil {
		pipe.Teardown()
		if err == nil {
			err = ctx.Err()
		}
	}
	return err
}

// launchTeardown undoes the container start of an interrupted launch. A
// container this launch created is removed unless the session is persistent;
// a persistent one, or an existing container this launch restarted, is
// stopped and kept.
func (st *setupState) launchTeardown(created bool) Teardown {
	return func() {
		name := st.result.ContainerName
		RemoveImmutable(name, st.opts.Logger)
		mgr := st.result.Manager
		exists, err := mgr.Exists()
		if err != nil {
			st.opts.Logger(fmt.Sprintf("Warning: could not check container %s after the interrupted launch: %v", name, err))
			return
		}
		if !exists {
			return
		}
		if created && !st.opts.Persistent {
			st.opts.Logger("Launch interrupted, removing the container...")
			if st.result.NetworkManager != nil {
				if err := st.result.NetworkManager.Teardown(context.Background(), name); err != nil {
					st.opts.Logger(fmt.Sprintf("Warning: Failed to cleanup network: %v", err))
				}
			}
			if err := mgr.Delete(true); err != nil {
				st.opts.Logger(fmt.Sprintf("Warning: Failed to delete container: %v", err))
			}
			return
		}
		running, err := mgr.Running()
		if err != nil {
			st.opts.Logger(fmt.Sprintf("Warning: could not check container %s after the interrupted launch: %v", name, err))
			return
		}
		if !running {
			return
		}
		st.opts.Logger("Launch interrupted, stopping the container (kept)...")
		if err := mgr.Stop(true); err != nil {
			st.opts.Logger(fmt.Sprintf("Warning: Failed to stop container: %v", err))
		}
	}
}
