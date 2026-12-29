package cli

import (
	"context"
	"fmt"
	"os"

	"github.com/coipond/coi/internal/container"
	"github.com/coipond/coi/internal/session"
)

// warnNamedSessionFork tells the user when a launch of a NAMED session lands
// on a fresh slot while the name already has containers on other slots — for
// a path-keyed workspace that is ordinary parallel-session behavior, but for
// a named session it FORKS the identity into a container with none of the
// session's state. The message distinguishes a merely-existing (stopped)
// container from an actively running one so the suggested remedy is real.
// persistent is the raw [container] persistent config value: with an explicit
// false, neither --slot N nor --resume reuses a stopped container — the
// launch deletes it as a leftover (after saving the session) — so the remedy
// for one must not name the slot and must not offer --resume as reuse. With
// the setting unset the container's own persistent mark decides, so the
// warning reads it and gives the same remedy to a stopped container that
// --slot N would delete.
// A launch that names a container with --container attaches to that container
// instead of forking, so it gets no warning.
func warnNamedSessionFork(workspacePath, sessionName string, allocatedSlot int, persistent *bool) {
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
		} else if !launchReusesStopped(name, persistent) {
			remedy = fmt.Sprintf("restart it with 'coi shell --container %s'", name)
		}
		fmt.Fprintf(os.Stderr,
			"Warning: named session %q already has %s container on slot %d; this launch creates a NEW container (slot %d) with none of that session's state — %s.\n",
			sessionName, state, slot, allocatedSlot, remedy)
	}
}

// launchReusesStopped reports whether a launch pointed at the stopped
// container (with --slot N or --resume) restarts it instead of deleting it
// as a leftover: an explicit [container] persistent decides, and with the
// setting unset only a container marked persistent is restarted. A mark that
// cannot be read counts as not reused: the remedy that names the container
// keeps it whatever the mark turns out to be.
func launchReusesStopped(name string, persistent *bool) bool {
	if persistent != nil {
		return *persistent
	}
	marked, err := container.IsPersistent(context.Background(), name)
	return err == nil && marked
}
