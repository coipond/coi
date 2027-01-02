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
// surface key. Removing the stopped-only gate would make this running
// container refuse.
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
// not. initFail makes `incus init` refuse (e.g. the name already exists).
func fakeLaunchCreatesIncus(t *testing.T, name, expandedCase string, initFail bool) (logPath string) {
	t.Helper()
	dir := t.TempDir()
	logPath = filepath.Join(dir, "calls")
	init := "touch " + filepath.Join(dir, "created")
	if initFail {
		init = `echo "Error: The instance already exists" >&2; exit 1`
	}
	script := `#!/bin/sh
d=` + dir + `
echo "$*" >> ` + logPath + `
case "$*" in
` + expandedCase + `  *"init "*` + name + `*) ` + init + ` ;;
  *"config show "*` + name + `*) printf 'config: {}\ndevices: {}\n' ;;
  *"list "*"--columns=ns"*) [ -f "$d/created" ] && echo "` + name + `,STOPPED" ;;
  *"list "*"--columns=n"*) [ -f "$d/created" ] && echo "` + name + `" ;;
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
	logPath := fakeLaunchCreatesIncus(t, name, kernelSurfaceExpandedCase(name, true), false)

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
	dir := t.TempDir()
	logPath := filepath.Join(dir, "calls")
	script := `#!/bin/sh
d=` + dir + `
echo "$*" >> ` + logPath + `
case "$*" in
  *"init "*` + name + `*) touch "$d/created" ;;
  *" start "*` + name + `*) echo "Error: start failed" >&2; exit 1 ;;
  *"config show "*` + name + `*) printf 'config: {}\ndevices: {}\n' ;;
  *"list "*"--columns=ns"*) [ -f "$d/created" ] && echo "` + name + `,STOPPED" ;;
  *"list "*"--columns=n"*) [ -f "$d/created" ] && echo "` + name + `" ;;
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
	// The name exists before init (list reports it) and init is refused.
	dir := t.TempDir()
	logPath := filepath.Join(dir, "calls")
	script := `#!/bin/sh
echo "$*" >> ` + logPath + `
case "$*" in
  *"init "*` + name + `*) echo "Error: The instance already exists" >&2; exit 1 ;;
  *"config show "*` + name + `*) printf 'config: {}\ndevices: {}\n' ;;
  *"list "*"--columns=ns"*) echo "` + name + `,STOPPED" ;;
  *"list "*"--columns=n"*) echo "` + name + `" ;;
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
		t.Errorf("a pre-existing container must not be deleted; calls:\n%s", b)
	}
}
