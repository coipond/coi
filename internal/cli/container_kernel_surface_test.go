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

// nicConfigHardened is a fakeIncusCases local config whose instance already
// carries the hardened policy's own keys: the full syscall deny list and no
// surface key the policy unsets. A start against it converges nothing, so the
// gate neither writes nor prints the reconcile notice.
func nicConfigHardened() string {
	var deny strings.Builder
	for _, s := range strings.Fields(container.KernelSurfaceDenySyscalls) {
		deny.WriteString("    " + s + " errno 1\n")
	}
	return "config:\n  security.syscalls.deny: |-\n" + deny.String() + "devices:\n  eth0:\n    type: nic\n    network: incusbr0\n"
}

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
// unchanged. The container's own config already matches the policy here, so the
// refusal happens with no write at all.
func TestContainerStart_RefusesProfilePinnedKernelSurface(t *testing.T) {
	const name = "coi-ksstart-refuse-1"
	setupProfilesHome(t, nil, kernelSurfaceUserConfig)
	logPath := fakeIncusCases(t, name, nicConfigHardened(), "STOPPED", kernelSurfaceExpandedCase(name, true))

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

// With the hardening on, no profile pinning a surface key, and the container's
// own keys already at the policy, the check passes with no write and no
// reconcile notice, and the stopped container boots.
func TestContainerStart_StartsWithCleanSurfaceUnderHardening(t *testing.T) {
	const name = "coi-ksstart-clean-1"
	setupProfilesHome(t, nil, kernelSurfaceUserConfig)
	logPath := fakeIncusCases(t, name, nicConfigHardened(), "STOPPED", kernelSurfaceExpandedCase(name, false))

	var err error
	out := captureOutput(t, &os.Stderr, func() { err = executeArgs(t, "container", "start", name) })
	if err != nil {
		t.Fatalf("clean expanded config must start: %v", err)
	}
	if strings.Contains(out, container.KernelSurfaceReconcileNotice) {
		t.Errorf("a start that changed nothing must not print the reconcile notice; stderr:\n%s", out)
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
// instance-local key is Coi's own to rewrite, and no profile defeats it. The
// rewrite is never silent — the same reconcile notice the restart paths print.
func TestContainerStart_ConvergesOwnDockerKeysNoProfile(t *testing.T) {
	const name = "coi-ksstart-converge-1"
	setupProfilesHome(t, nil, kernelSurfaceUserConfig)
	logPath := fakeIncusCases(t, name, nicConfigWithNesting, "STOPPED", kernelSurfaceConvergeCase(name))

	var err error
	out := captureOutput(t, &os.Stderr, func() { err = executeArgs(t, "container", "start", name) })
	if err != nil {
		t.Fatalf("a coi container with its own Docker keys and no profile key must converge and start: %v", err)
	}
	if !strings.Contains(out, container.KernelSurfaceReconcileNotice) {
		t.Errorf("a start that rewrote the container's keys must print the reconcile notice; stderr:\n%s", out)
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
// booted. It is not a missing local container, so it does not take the
// not-found exit code.
func TestContainerStart_RefusesUnlistedRemoteName(t *testing.T) {
	const name = "rem:webserver-remote"
	setupProfilesHome(t, nil, kernelSurfaceUserConfig)
	fakeIncusCases(t, name, nicBareConfig, "", kernelSurfaceExpandedCase(name, true))

	err := executeArgs(t, "container", "start", name)
	if err == nil || !strings.Contains(err.Error(), "not a local instance") {
		t.Fatalf("err = %v, want the unlisted-name refusal", err)
	}
	if ExitCodeFor(err) == ExitContainerNotFound {
		t.Errorf("a remote-qualified name is not a missing local container; err = %v", err)
	}
}

// The kernel-surface check runs before reconcileNICBeforeStart: with an egress
// cap configured, a refused start must not have applied the cap first — the
// refusal happens before any change to the container.
func TestContainerStart_CheckRunsBeforeNICReconcile(t *testing.T) {
	const name = "coi-ksstart-order-1"
	cfg := "[network]\nmode = \"open\"\nuse_sudo = false\nblock_metadata_endpoint = false\n\n[limits.network]\negress = \"10Mbit\"\n\n[security]\nreduce_kernel_surface = true\n"
	setupProfilesHome(t, nil, cfg)
	logPath := fakeIncusCases(t, name, nicConfigHardened(), "STOPPED", kernelSurfaceExpandedCase(name, true)+egressCases(t, false))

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

// A name another process already has is not this call's to delete. `incus init`
// is the creation: a taken name fails it with "already exists", so
// InitSucceeded stays false and the launch deletes nothing — even a running
// container. The launch decides from init success, never from `incus list`.
func TestContainerLaunch_ExistingRunningNameNotDeleted(t *testing.T) {
	const name = "coi-kslaunch-running-1"
	setupProfilesHome(t, nil, kernelSurfaceUserConfig)
	dir := t.TempDir()
	logPath := filepath.Join(dir, "calls")
	// The name is reported as running and `incus init` fails because it already
	// exists: a container this call did not create. The launch must not delete
	// it, and it never consults `incus list` to decide.
	script := `#!/bin/sh
d=` + dir + `
echo "$*" >> ` + logPath + `
case "$*" in
  *"init "*` + name + `*) echo "Error: This instances entry already exists" >&2; exit 1 ;;
  *"list "*) echo "` + name + `,RUNNING" ;;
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

// kernelSurfaceDockerOffUserConfig is a user config with the kernel surface
// reduced via [container] docker = false (no syscall-deny tier).
const kernelSurfaceDockerOffUserConfig = "[network]\nmode = \"open\"\nuse_sudo = false\nblock_metadata_endpoint = false\n\n[container]\ndocker = false\n"

// kernelSurfaceLayeredIncus is a stateful start fake that keeps the
// instance-local kernel-surface keys as files under $d/local and the attached
// profile's as files under $d/prof: `config set` writes the local layer (an
// empty value removes a key), `config show` reports it, and `config show
// --expanded` reports it with the profile filling the gaps — the layering the
// start gate converges against. failSecondSet makes the second `config set`
// fail, as an Incus refusal of a write-back would. It returns the call-log
// path and a state function reading the instance's own keys back as
// "key=value" pairs.
func kernelSurfaceLayeredIncus(t *testing.T, name string, local, profile map[string]string, failSecondSet bool) (logPath string, state func() string) {
	t.Helper()
	dir := t.TempDir()
	logPath = filepath.Join(dir, "calls")
	for _, sub := range []string{"local", "prof"} {
		if err := os.Mkdir(filepath.Join(dir, sub), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for k, v := range local {
		if err := os.WriteFile(filepath.Join(dir, "local", k), []byte(v), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for k, v := range profile {
		if err := os.WriteFile(filepath.Join(dir, "prof", k), []byte(v), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	set := `while [ $# -gt 0 ]; do case "$1" in *=*) k=${1%%=*}; v=${1#*=}; if [ -n "$v" ]; then printf '%s' "$v" > "$d/local/$k"; else rm -f "$d/local/$k"; fi;; esac; shift; done`
	if failSecondSet {
		set = `echo x >> $d/sets; [ $(wc -l < $d/sets) -ge 2 ] && { echo "Error: set failed" >&2; exit 1; }; ` + set
	}
	script := `#!/bin/sh
d=` + dir + `
echo "$*" >> ` + logPath + `
emit() { printf 'config:\n'; for f in $(ls $d/local $d/prof 2>/dev/null | grep -v : | sort -u); do if [ -f "$d/local/$f" ]; then s=$d/local/$f; elif [ "$1" = expanded ] && [ -f "$d/prof/$f" ]; then s=$d/prof/$f; else continue; fi; printf '  %s: |-\n' "$f"; sed 's/^/    /' "$s"; echo; done; printf 'devices: {}\n'; }
case "$*" in
  *"config set "*` + name + `*) ` + set + ` ;;
  *"config show --expanded "*` + name + `*) emit expanded ;;
  *"config show "*` + name + `*) emit local ;;
  *"list "*` + name + `*) echo "` + name + `,STOPPED" ;;
  *"query -X GET /1.0/instances/"*) echo '{"description":""}' ;;
esac
exit 0
`
	if err := os.WriteFile(filepath.Join(dir, "incus"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	state = func() string {
		es, _ := os.ReadDir(filepath.Join(dir, "local"))
		out := []string{}
		for _, e := range es {
			b, _ := os.ReadFile(filepath.Join(dir, "local", e.Name()))
			out = append(out, e.Name()+"="+strings.ReplaceAll(string(b), "\n", ","))
		}
		return strings.Join(out, " ; ")
	}
	return logPath, state
}

// ownDockerKeys is the instance-local config of a container created under the
// default (docker-on) policy.
var ownDockerKeys = map[string]string{
	"security.nesting":                                 "true",
	"security.syscalls.intercept.mknod":                "true",
	"security.syscalls.intercept.setxattr":             "true",
	"linux.sysctl.net.ipv4.ip_unprivileged_port_start": "0",
}

// A coi container created under the default policy carries the Docker keys
// itself; when an attached profile also pins security.nesting and the policy
// is hardened, convergence cannot succeed — the profile value survives the
// unset. The start is refused, and the convergence it attempted is written
// back: the container keeps the keys it had, so a user who later relaxes the
// setting gets the container they had, not one stripped of its own config.
func TestContainerStart_RefusalWritesBackWhenProfilePinsOwnKeys(t *testing.T) {
	for _, tc := range []struct{ name, container, config string }{
		{"docker off", "coi-ksstart-restore-1", kernelSurfaceDockerOffUserConfig},
		// Convergence also adds a syscall deny list the container never had, so
		// the write-back must unset it.
		{"reduced surface", "coi-ksstart-restore-2", kernelSurfaceUserConfig},
	} {
		t.Run(tc.name, func(t *testing.T) {
			name := tc.container
			setupProfilesHome(t, nil, tc.config)
			logPath, state := kernelSurfaceLayeredIncus(t, name, ownDockerKeys, map[string]string{"security.nesting": "true"}, false)
			before := state()

			err := executeArgs(t, "container", "start", name)
			if err == nil || !strings.Contains(err.Error(), "kernel-surface policy cannot be enforced") {
				t.Fatalf("err = %v, want the profile-violation refusal", err)
			}
			if state() != before {
				t.Errorf("a refused start must leave the container's own keys as found; before %q after %q", before, state())
			}
			b, _ := os.ReadFile(logPath)
			if callIndex(string(b), "start "+name) >= 0 {
				t.Errorf("the container must not boot; calls:\n%s", b)
			}
		})
	}
}

// When even the write-back fails, the error says the original settings could
// not be restored rather than leaving the user to guess whether the refused
// start changed the container.
func TestContainerStart_RefusalReportsFailedWriteBack(t *testing.T) {
	const name = "coi-ksstart-restore-fail-1"
	setupProfilesHome(t, nil, kernelSurfaceDockerOffUserConfig)
	_, _ = kernelSurfaceLayeredIncus(t, name, ownDockerKeys, map[string]string{"security.nesting": "true"}, true)

	err := executeArgs(t, "container", "start", name)
	if err == nil || !strings.Contains(err.Error(), "kernel-surface policy cannot be enforced") ||
		!strings.Contains(err.Error(), "could not be restored") {
		t.Fatalf("err = %v, want the refusal plus the failed write-back report", err)
	}
}

// With a policy in effect, a state read that fails keeps the exit code and the
// cause a plain start gives: Incus unreachable exits 3, naming the cause.
func TestContainerStart_UnreadableStateKeepsIncusExitCode(t *testing.T) {
	const name = "webserver-down"
	setupProfilesHome(t, nil, kernelSurfaceUserConfig)
	fakeIncusCases(t, name, nicBareConfig, "STOPPED", incusFailCase("list ", "Failed to connect to Incus"))

	err := executeArgs(t, "container", "start", name)
	if err == nil {
		t.Fatal("want the unreadable-state refusal")
	}
	if got := ExitCodeFor(err); got != ExitIncusUnavailable {
		t.Errorf("exit code = %d, want %d (incus unavailable)", got, ExitIncusUnavailable)
	}
	if !strings.Contains(err.Error(), "Failed to connect to Incus") {
		t.Errorf("the refusal must carry the state read's cause: %v", err)
	}
}

// A local name `incus list` does not find keeps the not-found exit code a
// plain start gives, for a coi name and a foreign one alike.
func TestContainerStart_MissingNameKeepsNotFoundExitCode(t *testing.T) {
	for _, name := range []string{"coi-ksstart-missing-1", "webserver-missing"} {
		t.Run(name, func(t *testing.T) {
			setupProfilesHome(t, nil, kernelSurfaceUserConfig)
			fakeIncusCases(t, name, nicBareConfig, "", "")

			err := executeArgs(t, "container", "start", name)
			if err == nil {
				t.Fatal("want the missing container to be refused")
			}
			if got := ExitCodeFor(err); got != ExitContainerNotFound {
				t.Errorf("exit code = %d, want %d (container not found)", got, ExitContainerNotFound)
			}
		})
	}
}

// fakeEphemeralRecreate is a launch fake for an ephemeral container whose
// start always fails and which Incus then deletes (`start` removes it, `list`
// reports it only while it exists), so the launch's start fallbacks recreate
// it. initTaken makes every `incus init` after the first fail with "already
// exists", as a name someone else took would. The extra arms are injected
// first (the expanded config that changes with the second creation, a failing
// egress cap on it, ...). Returns the call-log path.
func fakeEphemeralRecreate(t *testing.T, name, extraCase string, initTaken bool) string {
	t.Helper()
	dir := t.TempDir()
	logPath := filepath.Join(dir, "calls")
	init := `echo x >> $d/inits; touch $d/exists`
	if initTaken {
		init = `echo x >> $d/inits; if [ $(wc -l < $d/inits) -ge 2 ]; then echo "Error: The instance already exists" >&2; exit 1; fi; touch $d/exists`
	}
	script := `#!/bin/sh
d=` + dir + `
echo "$*" >> ` + logPath + `
case "$*" in
` + extraCase + `  *" init "*` + name + `*) ` + init + ` ;;
  *" start "*` + name + `*) rm -f $d/exists; echo "Error: start failed" >&2; exit 1 ;;
  *" delete "*` + name + `*) rm -f $d/exists ;;
  *"config show "*` + name + `*) printf 'config: {}\ndevices:\n  eth0:\n    type: nic\n    network: incusbr0\n'; [ $(wc -l < $d/inits 2>/dev/null) -ge 2 ] || echo '    limits.egress: 10Mbit' ;;
  *"list "*` + name + `*) [ -f $d/exists ] && echo "` + name + `,STOPPED" ;;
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

// requireRecreated fails the test unless the call log shows a second `incus
// init` after a start: a launch refused on its first creation exercises no
// recreate.
func requireRecreated(t *testing.T, log string) {
	t.Helper()
	if inits, starts := strings.Count(log, " init "), strings.Count(log, " start "); inits != 2 || starts != 1 {
		t.Fatalf("got %d inits and %d starts, want 2 and 1; calls:\n%s", inits, starts, log)
	}
}

// An ephemeral launch whose start fails and whose container Incus deletes is
// recreated by the start fallbacks. When a step on the recreated container
// refuses before its start — here the egress cap the NIC setup applies — the
// launch must delete that recreated container: the delete judges the creation
// that exists, not the first one whose pre-start had already cleared.
func TestContainerLaunch_EphemeralRecreateNICFailureDeletes(t *testing.T) {
	const name = "coi-kslaunch-recreate-1"
	setupProfilesHome(t, nil, "[network]\nmode = \"open\"\nuse_sudo = false\nblock_metadata_endpoint = false\n\n[limits.network]\negress = \"10Mbit\"\n")
	capFail := `  *"limits.egress"*) [ $(wc -l < $d/inits) -ge 2 ] && { echo "Error: device set failed" >&2; exit 1; } ;;` + "\n"
	logPath := fakeEphemeralRecreate(t, name, capFail, false)

	err := executeArgs(t, "container", "launch", "--ephemeral", "coi-default", name)
	if err == nil {
		t.Fatal("want the failed launch to fail")
	}
	b, _ := os.ReadFile(logPath)
	requireRecreated(t, string(b))
	if !strings.Contains(string(b), "delete "+name) {
		t.Errorf("the recreated container must be deleted when its NIC setup refuses; calls:\n%s", b)
	}
}

// The same for a check that refuses the recreated container: the fake's
// expanded config carries a profile-pinned security.nesting only from the
// second creation on, so the first creation started and the kernel-surface
// refusal belongs to the recreated container — which must be deleted.
func TestContainerLaunch_EphemeralRecreateCheckRefusalDeletes(t *testing.T) {
	const name = "coi-kslaunch-recreate-2"
	setupProfilesHome(t, nil, kernelSurfaceDockerOffUserConfig)
	expanded := `  *"config show --expanded "*` + name + `*) if [ $(wc -l < $d/inits) -ge 2 ]; then printf 'config:\n  security.nesting: "true"\ndevices: {}\n'; else printf 'config: {}\ndevices: {}\n'; fi ;;` + "\n"
	logPath := fakeEphemeralRecreate(t, name, expanded, false)

	err := executeArgs(t, "container", "launch", "--ephemeral", "coi-default", name)
	if err == nil || !strings.Contains(err.Error(), "kernel-surface policy cannot be enforced") ||
		!strings.Contains(err.Error(), "security.nesting=true") {
		t.Fatalf("err = %v, want the profile-violation refusal on the recreated container", err)
	}
	b, _ := os.ReadFile(logPath)
	requireRecreated(t, string(b))
	if !strings.Contains(string(b), "delete "+name) {
		t.Errorf("the recreated container must be deleted when a check refuses it; calls:\n%s", b)
	}
}

// A recreate whose `incus init` fails — the name taken by someone else in the
// meantime — must not delete that container either: the recreate did not
// create it, and the first creation's init success must not carry over.
func TestContainerLaunch_EphemeralRecreateInitFailureDeletesNothing(t *testing.T) {
	const name = "coi-kslaunch-recreate-3"
	setupProfilesHome(t, nil, "[network]\nmode = \"open\"\nuse_sudo = false\nblock_metadata_endpoint = false\n")
	logPath := fakeEphemeralRecreate(t, name, "", true)

	err := executeArgs(t, "container", "launch", "--ephemeral", "coi-default", name)
	if err == nil {
		t.Fatal("want the failed launch to fail")
	}
	b, _ := os.ReadFile(logPath)
	requireRecreated(t, string(b))
	if strings.Contains(string(b), "delete "+name) {
		t.Errorf("a container the recreate did not create must not be deleted; calls:\n%s", b)
	}
}
