package session

import (
	"context"

	"github.com/coipond/coi/internal/container"
	"github.com/coipond/coi/internal/tool"
)

// setupState is the shared state threaded through the Setup pipeline. Each
// phase reads and mutates it in place; splitting Setup's former ~600-line body
// into phase methods keeps them small without changing the sequential data
// flow (result is built up field by field; the handful of intermediate values
// the monolith kept as locals — the resolved image, the reuse decision, the
// probed user, the port plan — live here instead).
type setupState struct {
	opts   SetupOptions
	result *SetupResult

	image      string
	skipLaunch bool
	// restarted is set when a stopped persistent container was started again
	// (not for a running reuse or an explicit --container attach).
	restarted bool
	// containerStarted is set when this launch started the container —
	// created it, or restarted a stopped one (an explicit --container
	// included) — so the address wait may restart it once. A running reuse
	// leaves it false: that container was not started by this command.
	containerStarted bool
	// freshMemoryReuse caches freshMemory (it may probe the container once).
	freshMemoryChecked bool
	freshMemoryReuse   bool
	hasCodeUser        bool
	resolvedPorts      []PublishedPort

	// What setup actually granted, for the startup grants report
	// (SetupResult.Grants): the sockets forwarded, the [[credentials]] and tool
	// config files copied this launch, and the context facts the sandbox
	// context files were written from.
	forwardedSockets  []SocketEntry
	copiedCredentials []CredentialEntry
	toolFiles         []CredentialEntry
	contextInfo       tool.ContextInfo
	// leftovers are the files a reused or resumed container may still hold
	// from an earlier session, checked inside phaseInjectContext's exec.
	leftovers leftoverCheck
	// restoredFiles are the tool's login/config files put back from a saved
	// session on resume (host path: the file in the sessions dir).
	restoredFiles []CredentialEntry
	// appliedRead returns the container's applied config, read once: in the
	// background from startAppliedRead, else on first use.
	appliedRead func() *container.AppliedState

	// pendingGuestOps are small in-container steps from earlier phases that
	// ride along with phaseInjectContext's exec instead of paying their own
	// incus round trip.
	pendingGuestOps []guestOp
}

// phase adapts a setupState method to the Phase interface.
func phase(name string, fn func(context.Context) (Teardown, error)) Phase {
	return PhaseFunc{PhaseName: name, RunFn: fn}
}
