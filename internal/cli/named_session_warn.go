package cli

import (
	"context"
	"fmt"
	"os"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/container"
	"github.com/coipond/coi/internal/session"
)

// warnNamedSessionFork tells the user when a launch of a NAMED session lands
// on a fresh slot while the name already has containers on other slots — for
// a path-keyed workspace that is ordinary parallel-session behavior, but for
// a named session it FORKS the identity into a container with none of the
// session's state. The message distinguishes a merely-existing (stopped)
// container from an actively running one so the suggested remedy is real.
// The remedy for a stopped container must name a launch that restarts it:
// --slot N and --resume can delete a container the pointed launch does not
// restart (as a leftover, after saving the session), so the slot advice
// stays only where the launch restarts the container (launchReusesStopped)
// and the alternative names the container for a `coi shell --container`
// restart instead.
// A launch that names a container with --container attaches to that container
// instead of forking, so it gets no warning.
func warnNamedSessionFork(workspacePath, sessionName string, allocatedSlot int, cfg config.ContainerConfig) {
	if sessionName == "" || containerName != "" {
		return
	}
	others, err := session.ListWorkspaceSessions(workspacePath, sessionName)
	if err != nil {
		return
	}
	delete(others, allocatedSlot)
	if len(others) == 0 {
		return
	}
	for slot, name := range others {
		state := "a stopped"
		remedy := fmt.Sprintf("reuse it with --slot %d or --resume", slot)
		if running, err := container.ContainerRunning(name); err == nil && running {
			state = "a RUNNING"
			remedy = fmt.Sprintf("attach to it (coi attach --slot %d) or stop it first", slot)
		} else if !launchReusesStopped(name, cfg) {
			remedy = fmt.Sprintf("restart it with 'coi shell --container %s'", name)
		}
		fmt.Fprintf(os.Stderr,
			"Warning: named session %q already has %s container on slot %d; this launch creates a NEW container (slot %d) with none of that session's state — %s.\n",
			sessionName, state, slot, allocatedSlot, remedy)
	}
}

// launchReusesStopped reports whether a --slot N launch restarts the stopped
// container instead of deleting it as a leftover: an explicit [container]
// persistent decides, delete protection implies a restart when the setting
// is unset (as IsPersistentEnabled does), and otherwise only a container
// marked persistent is restarted. Where it does, --resume restarts it too;
// elsewhere --resume restarts it only when the saved session is persistent
// and the config does not say otherwise. A mark that cannot be read counts
// as not restarted: naming the container for a --container launch cannot
// delete it whatever the mark turns out to be.
func launchReusesStopped(name string, cfg config.ContainerConfig) bool {
	if cfg.Persistent != nil {
		return *cfg.Persistent
	}
	if cfg.IsDeleteProtectionEnabled() {
		return true
	}
	marked, err := container.IsPersistent(context.Background(), name)
	return err == nil && marked
}
