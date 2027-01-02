package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/coipond/coi/internal/container"
)

// kernelSurfaceExpandedCase is a fakeIncusCases arm answering
// `config show --expanded <name>` with the base deny list as coi writes it,
// plus security.nesting=true when nesting is set — the expanded config
// VerifyKernelSurfacePolicy reads.
func kernelSurfaceExpandedCase(name string, nesting bool) string {
	var b strings.Builder
	b.WriteString(`  *"config show --expanded "*` + name + `*) printf 'config:\n`)
	if nesting {
		b.WriteString(`  security.nesting: "true"\n`)
	}
	b.WriteString("  security.syscalls.deny: |-\\n")
	for _, s := range strings.Fields(container.KernelSurfaceDenySyscalls) {
		b.WriteString("    " + s + ` errno 1\n`)
	}
	b.WriteString("devices: {}\\n' ;;\n")
	return b.String()
}

const kernelSurfaceUserConfig = "[network]\nmode = \"open\"\nuse_sudo = false\nblock_metadata_endpoint = false\n\n[security]\nreduce_kernel_surface = true\n"

// nicConfigWithNesting is a fakeIncusCases local config whose instance carries
// security.nesting itself — a container created under a Docker-on policy.
const nicConfigWithNesting = "config:\n  security.nesting: \"true\"\ndevices:\n  eth0:\n    type: nic\n    network: incusbr0\n"

// kernelSurfaceLocalExpandedCase answers `config show --expanded <name>` with
// exactly the instance's own keys and no profile contribution: security.nesting
// when set and no syscall deny list — the expanded config of a container
// created under a different policy than the one now in effect, where nothing a
// profile supplies defeats the policy.
func kernelSurfaceLocalExpandedCase(name string, nesting bool) string {
	var b strings.Builder
	b.WriteString(`  *"config show --expanded "*` + name + `*) printf 'config:\n`)
	if nesting {
		b.WriteString(`  security.nesting: "true"\n`)
	}
	b.WriteString("devices: {}\\n' ;;\n")
	return b.String()
}

// kernelSurfaceConvergeCase models a stopped coi container whose instance-local
// config carries security.nesting and no syscall deny list (created under a
// Docker-on policy) with no profile: before Coi rewrites the keys the expanded
// config shows the stale nesting and no deny; after the `config set` that
// converges it, the expanded config is clean. This lets a test show the start
// converging such a container to a hardened policy rather than refusing it.
func kernelSurfaceConvergeCase(name string) string {
	var deny strings.Builder
	for _, s := range strings.Fields(container.KernelSurfaceDenySyscalls) {
		deny.WriteString("    " + s + ` errno 1\n`)
	}
	return `  *"config set "*` + name + `*) touch "$d/converged" ;;
  *"config show --expanded "*` + name + `*) if [ -f "$d/converged" ]; then printf 'config:\n  security.syscalls.deny: |-\n` + deny.String() + `devices: {}\n'; else printf 'config:\n  security.nesting: "true"\ndevices: {}\n'; fi ;;
`
}

// A stopped coi container is started only when its effective (profile-expanded)
// config honors the kernel-surface policy: an attached Incus profile that pins
// security.nesting cannot be overridden per-container, so `coi container start`
// refuses before booting, names the key, and leaves the container stopped and
// unchanged.
func TestContainerStart_RefusesProfilePinnedKernelSurface(t *testing.T) {
	const name = "coi-ksstart-refuse-1"
	setupProfilesHome(t, nil, kernelSurfaceUserConfig)
	logPath := fakeIncusCases(t, name, nicBareConfig, "STOPPED", kernelSurfaceExpandedCase(name, true))

	err := executeArgs(t, "container", "start", name)
	if err == nil || !strings.Contains(err.Error(), "kernel-surface policy cannot be enforced") ||
		!strings.Contains(err.Error(), "security.nesting=true") {
		t.Fatalf("err = %v, want the profile-violation refusal naming security.nesting", err)
	}
	b, _ := os.ReadFile(logPath)
	log := string(b)
	if callIndex(log, "start "+name) >= 0 {
		t.Errorf("the container must not boot; calls:\n%s", log)
	}
	if strings.Contains(log, "config set "+name) || strings.Contains(log, "config device set "+name) {
		t.Errorf("a refused start must leave the container unchanged; calls:\n%s", log)
	}
}

// With the hardening on and no profile pinning a surface key, the check passes
// and the stopped container boots.
func TestContainerStart_StartsWithCleanSurfaceUnderHardening(t *testing.T) {
	const name = "coi-ksstart-clean-1"
	setupProfilesHome(t, nil, kernelSurfaceUserConfig)
	logPath := fakeIncusCases(t, name, nicBareConfig, "STOPPED", kernelSurfaceExpandedCase(name, false))

	if err := executeArgs(t, "container", "start", name); err != nil {
		t.Fatalf("clean expanded config must start: %v", err)
	}
	b, _ := os.ReadFile(logPath)
	if callIndex(string(b), "start "+name) < 0 {
		t.Errorf("container was not started; calls:\n%s", b)
	}
}

// The default (docker-on) policy performs no expanded reads: a profile-pinned
// nesting does not refuse the start when no hardening tier is requested.
func TestContainerStart_DefaultPolicyIgnoresPinnedSurface(t *testing.T) {
	const name = "coi-ksstart-default-1"
	setupProfilesHome(t, nil, "[network]\nmode = \"open\"\nuse_sudo = false\nblock_metadata_endpoint = false\n")
	logPath := fakeIncusCases(t, name, nicBareConfig, "STOPPED", kernelSurfaceExpandedCase(name, true))

	if err := executeArgs(t, "container", "start", name); err != nil {
		t.Fatalf("default policy must start: %v", err)
	}
	b, _ := os.ReadFile(logPath)
	if callIndex(string(b), "start "+name) < 0 {
		t.Errorf("container was not started; calls:\n%s", b)
	}
}

// The check is gated on a stopped container: one already running is up, so
// starting it never runs the surface refusal, even when a profile pins a
// surface key.
func TestContainerStart_RunningContainerSkipsTheCheck(t *testing.T) {
	const name = "coi-ksstart-running-1"
	setupProfilesHome(t, nil, kernelSurfaceUserConfig)
	fakeIncusCases(t, name, nicBareConfig, "RUNNING", kernelSurfaceExpandedCase(name, true))

	if err := executeArgs(t, "container", "start", name); err != nil {
		t.Fatalf("a running container must start regardless of the pinned surface: %v", err)
	}
}

// fakeLaunchCreatesIncus is a launch fake in which the name does not exist
// until `incus init` runs: `list` reports it only after init created it, so a
// launch that fails after init can tell a container it made from one it did
// not. expandedCase and extraCase are extra `case` arms (the expanded config
// the kernel-surface check reads; a failing `start`). initFail makes `incus
// init` refuse; existsBeforeInit makes `list` report the name from the start,
// as one Incus already has.
func fakeLaunchCreatesIncus(t *testing.T, name, expandedCase, extraCase string, initFail, existsBeforeInit bool) (logPath string) {
	t.Helper()
	dir := t.TempDir()
	logPath = filepath.Join(dir, "calls")
	init := "touch " + filepath.Join(dir, "created")
	if initFail {
		init = `echo "Error: The instance already exists" >&2; exit 1`
	}
	// A name Incus already has is reported before init; one this call makes only
	// after init created it.
	report := `[ -f "$d/created" ] && echo "`
	if existsBeforeInit {
		report = `echo "`
	}
	script := `#!/bin/sh
d=` + dir + `
echo "$*" >> ` + logPath + `
case "$*" in
` + expandedCase + extraCase + `  *"init "*` + name + `*) ` + init + ` ;;
  *"config show "*` + name + `*) printf 'config: {}\ndevices: {}\n' ;;
  *"list "*"--columns=ns"*) ` + report + name + `,STOPPED" ;;
  *"list "*"--columns=n"*) ` + report + name + `" ;;
  *"query -X GET /1.0/instances/"*) echo '{"description":""}' ;;
esac
exit 0
`
	if err := os.WriteFile(filepath.Join(dir, "incus"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return logPath
}

// When the kernel-surface check refuses after `incus init` created the
// container, `coi container launch` deletes that container rather than leaving
// a stopped one for a later start to boot unhardened, as `coi run` and
// `coi shell` do.
func TestContainerLaunch_KernelSurfaceRefusalDeletesCreatedInstance(t *testing.T) {
	const name = "coi-kslaunch-refuse-1"
	setupProfilesHome(t, nil, kernelSurfaceUserConfig)
	logPath := fakeLaunchCreatesIncus(t, name, kernelSurfaceExpandedCase(name, true), "", false, false)

	err := executeArgs(t, "container", "launch", "coi-default", name)
	if err == nil || !strings.Contains(err.Error(), "kernel-surface policy cannot be enforced") {
		t.Fatalf("err = %v, want the profile-violation refusal", err)
	}
	b, _ := os.ReadFile(logPath)
	log := string(b)
	if callIndex(log, "start "+name) >= 0 {
		t.Errorf("must not start; calls:\n%s", log)
	}
	if !strings.Contains(log, "delete "+name) {
		t.Errorf("want the created instance deleted; calls:\n%s", log)
	}
}

// A fresh launch whose start fails keeps the container it created, for the
// caller to retry: only a step that refused before the start deletes it. The
// name does not exist until init creates it, so this is a container this call
// made, not a pre-existing one.
func TestContainerLaunch_StartFailureKeepsCreatedInstance(t *testing.T) {
	const name = "coi-kslaunch-startfail-1"
	setupProfilesHome(t, nil, "[network]\nmode = \"open\"\nuse_sudo = false\nblock_metadata_endpoint = false\n")
	startFail := `  *" start "*` + name + `*) echo "Error: start failed" >&2; exit 1 ;;` + "\n"
	logPath := fakeLaunchCreatesIncus(t, name, "", startFail, false, false)

	err := executeArgs(t, "container", "launch", "coi-default", name)
	if err == nil {
		t.Fatal("want the failed start to fail the launch")
	}
	b, _ := os.ReadFile(logPath)
	if strings.Contains(string(b), "delete "+name) {
		t.Errorf("a failed start must keep the created container for a retry; calls:\n%s", b)
	}
}

// A launch that fails at `incus init` because the name already exists must not
// delete that pre-existing container: only one this call created is removed.
func TestContainerLaunch_ExistingNameNotDeletedOnFailure(t *testing.T) {
	const name = "coi-kslaunch-exist-1"
	setupProfilesHome(t, nil, kernelSurfaceUserConfig)
	logPath := fakeLaunchCreatesIncus(t, name, "", "", true, true)

	err := executeArgs(t, "container", "launch", "coi-default", name)
	if err == nil {
		t.Fatal("want the init failure to fail the launch")
	}
	b, _ := os.ReadFile(logPath)
	if strings.Contains(string(b), "delete "+name) {
		t.Errorf("a pre-existing container must not be deleted; calls:\n%s", b)
	}
}

// A stopped coi container created under a Docker-on policy carries its own
// security.nesting; when the policy is later hardened it is converged to the
// policy (as `coi shell` and `coi run` do) and started, not refused: the stale
// instance-local key is Coi's own to rewrite, and no profile defeats it.
func TestContainerStart_ConvergesOwnDockerKeysNoProfile(t *testing.T) {
	const name = "coi-ksstart-converge-1"
	setupProfilesHome(t, nil, kernelSurfaceUserConfig)
	logPath := fakeIncusCases(t, name, nicConfigWithNesting, "STOPPED", kernelSurfaceConvergeCase(name))

	if err := executeArgs(t, "container", "start", name); err != nil {
		t.Fatalf("a coi container with its own Docker keys and no profile key must converge and start: %v", err)
	}
	b, _ := os.ReadFile(logPath)
	if callIndex(string(b), "start "+name) < 0 {
		t.Errorf("container was not started; calls:\n%s", b)
	}
}

// A non-coi container that carries security.nesting in its own config is not
// refused: Coi does not write to a foreign container, and its own settings are
// not a profile defeating Coi's policy.
func TestContainerStart_NonCoiOwnNestingNoProfileBoots(t *testing.T) {
	const name = "webserver-nest"
	setupProfilesHome(t, nil, "[network]\nmode = \"open\"\nuse_sudo = false\nblock_metadata_endpoint = false\n\n[container]\ndocker = false\n")
	logPath := fakeIncusCases(t, name, nicConfigWithNesting, "STOPPED", kernelSurfaceLocalExpandedCase(name, true))

	if err := executeArgs(t, "container", "start", name); err != nil {
		t.Fatalf("a non-coi container carrying its own nesting must not be refused: %v", err)
	}
	b, _ := os.ReadFile(logPath)
	if callIndex(string(b), "start "+name) < 0 {
		t.Errorf("container was not started; calls:\n%s", b)
	}
}

// A non-coi container with an empty config is not refused for a missing syscall
// deny list: that gap is the container's own (an instance-local deny overrides
// a profile's), not a profile defeating the policy, and Coi will not write to
// it.
func TestContainerStart_NonCoiEmptyConfigBoots(t *testing.T) {
	const name = "webserver-empty"
	setupProfilesHome(t, nil, kernelSurfaceUserConfig)
	logPath := fakeIncusCases(t, name, nicBareConfig, "STOPPED", kernelSurfaceLocalExpandedCase(name, false))

	if err := executeArgs(t, "container", "start", name); err != nil {
		t.Fatalf("a non-coi container with an empty config must not be refused for a missing deny list: %v", err)
	}
	b, _ := os.ReadFile(logPath)
	if callIndex(string(b), "start "+name) < 0 {
		t.Errorf("container was not started; calls:\n%s", b)
	}
}

// With a kernel-surface policy in effect, a container whose state Incus will
// not report cannot be shown to be stopped, so it is refused rather than booted
// unchecked — the same fail-closed rule the egress cap applies.
func TestContainerStart_RefusesUnreadableState(t *testing.T) {
	const name = "webserver-listfail"
	setupProfilesHome(t, nil, kernelSurfaceUserConfig)
	listFail := `  *"list "*) echo "Error: daemon busy" >&2; exit 1 ;;` + "\n"
	fakeIncusCases(t, name, nicBareConfig, "STOPPED", listFail+kernelSurfaceExpandedCase(name, true))

	err := executeArgs(t, "container", "start", name)
	if err == nil || !strings.Contains(err.Error(), "state cannot be read") {
		t.Fatalf("err = %v, want the unreadable-state refusal", err)
	}
}

// A remote-qualified name is never in the local `incus list`, so its state
// cannot be verified before boot: with a policy in effect it is refused, not
// booted.
func TestContainerStart_RefusesUnlistedRemoteName(t *testing.T) {
	const name = "rem:webserver-remote"
	setupProfilesHome(t, nil, kernelSurfaceUserConfig)
	fakeIncusCases(t, name, nicBareConfig, "", kernelSurfaceExpandedCase(name, true))

	err := executeArgs(t, "container", "start", name)
	if err == nil || !strings.Contains(err.Error(), "not a local instance") {
		t.Fatalf("err = %v, want the unlisted-name refusal", err)
	}
}

// The kernel-surface check runs before reconcileNICBeforeStart: with an egress
// cap configured, a refused start must not have applied the cap first — the
// refusal happens before any change to the container.
func TestContainerStart_CheckRunsBeforeNICReconcile(t *testing.T) {
	const name = "coi-ksstart-order-1"
	cfg := "[network]\nmode = \"open\"\nuse_sudo = false\nblock_metadata_endpoint = false\n\n[limits.network]\negress = \"10Mbit\"\n\n[security]\nreduce_kernel_surface = true\n"
	setupProfilesHome(t, nil, cfg)
	logPath := fakeIncusCases(t, name, nicBareConfig, "STOPPED", kernelSurfaceExpandedCase(name, true)+egressCases(t, false))

	err := executeArgs(t, "container", "start", name)
	if err == nil || !strings.Contains(err.Error(), "kernel-surface policy cannot be enforced") {
		t.Fatalf("err = %v, want the profile-violation refusal", err)
	}
	b, _ := os.ReadFile(logPath)
	if strings.Contains(string(b), "config device set "+name+" eth0 limits.egress") {
		t.Errorf("the check must refuse before the egress cap is applied; calls:\n%s", b)
	}
}

// The check is gated on a stopped container: a frozen one is left for the
// frozen resume path's own gate, so the start check neither refuses it nor
// reconciles (writes to) it, even when it carries stale instance-local keys.
func TestContainerStart_FrozenContainerNotChecked(t *testing.T) {
	const name = "coi-ksstart-frozen-1"
	setupProfilesHome(t, nil, kernelSurfaceUserConfig)
	logPath := fakeIncusCases(t, name, nicConfigWithNesting, "FROZEN", kernelSurfaceLocalExpandedCase(name, true))

	err := executeArgs(t, "container", "start", name)
	b, _ := os.ReadFile(logPath)
	if strings.Contains(string(b), "config set "+name+" security.nesting") {
		t.Errorf("a frozen container must not be reconciled by the start check; calls:\n%s", b)
	}
	if err != nil && strings.Contains(err.Error(), "kernel-surface policy cannot be enforced") {
		t.Errorf("the start check must not refuse a frozen container: %v", err)
	}
}

// The launch deletes a created instance whenever a check refuses it, not only
// the kernel-surface one: a privilege refusal (security.privileged from the
// default profile) after `incus init` also leaves a stopped corpse to delete.
func TestContainerLaunch_PrivilegeRefusalDeletesCreatedInstance(t *testing.T) {
	const name = "coi-kslaunch-priv-1"
	setupProfilesHome(t, nil, "[network]\nmode = \"open\"\nuse_sudo = false\nblock_metadata_endpoint = false\n")
	priv := `  *"profile get default security.privileged"*) echo true ;;` + "\n"
	logPath := fakeLaunchCreatesIncus(t, name, "", priv, false, false)

	err := executeArgs(t, "container", "launch", "coi-default", name)
	if err == nil || !strings.Contains(err.Error(), "security.privileged") {
		t.Fatalf("err = %v, want the privilege refusal", err)
	}
	b, _ := os.ReadFile(logPath)
	if !strings.Contains(string(b), "delete "+name) {
		t.Errorf("a refused privilege check must delete the created instance; calls:\n%s", b)
	}
}

// When the check refuses and the created instance cannot be deleted, the error
// says so rather than silently leaving it behind.
func TestContainerLaunch_DeleteFailureIsReported(t *testing.T) {
	const name = "coi-kslaunch-delfail-1"
	setupProfilesHome(t, nil, kernelSurfaceUserConfig)
	delFail := `  *"delete "*` + name + `*) echo "delete failed" >&2; exit 1 ;;` + "\n"
	fakeLaunchCreatesIncus(t, name, kernelSurfaceExpandedCase(name, true), delFail, false, false)

	err := executeArgs(t, "container", "launch", "coi-default", name)
	if err == nil || !strings.Contains(err.Error(), "could not be deleted") {
		t.Fatalf("err = %v, want the created-instance-could-not-be-deleted report", err)
	}
}

// A name another process created between the pre-launch list and `incus init`
// is not this call's to delete: init fails with "already exists", so the
// launch never claims it and never deletes it — even though a later list would
// find it running.
func TestContainerLaunch_ExistingNameWithFailingFirstListNotDeleted(t *testing.T) {
	const name = "coi-kslaunch-listfail-1"
	setupProfilesHome(t, nil, kernelSurfaceUserConfig)
	dir := t.TempDir()
	logPath := filepath.Join(dir, "calls")
	// The first `incus list` fails (as a daemon hiccup); `incus init` then fails
	// because the name already exists; a later list finds it running. The
	// launch must not delete a container it did not create, so it must not
	// guess from list.
	script := `#!/bin/sh
d=` + dir + `
echo "$*" >> ` + logPath + `
case "$*" in
  *"init "*` + name + `*) echo "Error: This instances entry already exists" >&2; exit 1 ;;
  *"list "*) if [ ! -f "$d/listed" ]; then touch "$d/listed"; echo "Error: daemon busy" >&2; exit 1; fi; echo "` + name + `,RUNNING" ;;
  *"config show "*` + name + `*) printf 'config: {}\ndevices: {}\n' ;;
  *"query -X GET /1.0/instances/"*) echo '{"description":""}' ;;
esac
exit 0
`
	if err := os.WriteFile(filepath.Join(dir, "incus"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))

	err := executeArgs(t, "container", "launch", "coi-default", name)
	if err == nil {
		t.Fatal("want the init failure to fail the launch")
	}
	b, _ := os.ReadFile(logPath)
	if strings.Contains(string(b), "delete "+name) {
		t.Errorf("a running container this call did not create must not be deleted; calls:\n%s", b)
	}
}
