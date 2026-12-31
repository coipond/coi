package installer_test

// Scenario tests for install-macos.sh that run on Linux (and on a Mac).
//
// The script runs end to end, as a user would run it, with:
//   - tests/installer/macos-shims first on PATH, so uname/sw_vers/sysctl
//     answer like a Mac;
//   - a fake limactl that keeps VM state in a folder and records every call;
//   - fake brew, sudo and df, so no test touches the real machine;
//   - a temporary HOME and COI_BIN_DIR.
//
// The real-VM counterpart is .github/workflows/install-macos.yml, which uses
// the same shims with the real Lima.

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"
)

const fakeLimactl = `#!/usr/bin/env bash
# Fake limactl: instances are files in $FAKE_LIMA_DIR/instances holding the status.
set -u
D="$FAKE_LIMA_DIR"
mkdir -p "$D/instances"
{ printf '%s ' "$@" | tr '\n' ' '; echo; } >>"$D/calls.log"
last() { eval "echo \${$#}"; }
cmd="$1"; shift
case "$cmd" in
    --version) echo "limactl version 2.1.4" ;;
    list)
        if [ "${1:-}" = "-q" ]; then
            ls "$D/instances"
            # Many more instances after the match: a "grep -q" reader exits
            # early, and under pipefail the SIGPIPE here would read as "no".
            # exec: like the real limactl, this process writes the output, so
            # it dies of SIGPIPE (exit 141) when the reader has gone.
            [ -z "${FAKE_LIMA_LONG_OUTPUT:-}" ] || exec seq -f 'other-%g' 1 200000
            exit 0
        fi
        name="$(last "$@")"
        if [ -f "$D/instances/$name" ]; then cat "$D/instances/$name"; exit 0; fi
        echo "No instance matching $name found." >&2
        exit 1
        ;;
    start)
        name="" pos=""
        for a in "$@"; do
            case "$a" in
                --name=*) name="${a#--name=}" ;;
                --tty=*) ;;
                *) pos="$a" ;;
            esac
        done
        if [ -n "$name" ]; then
            cp "$pos" "$D/template-$name.yaml"
        else
            name="$pos"
        fi
        echo Stopped >"$D/instances/$name"
        if [ -n "${FAKE_LIMA_SLOW_START:-}" ]; then
            echo $$ >"$D/start.pid"
            sleep "$FAKE_LIMA_SLOW_START"
            touch "$D/start-finished"
        fi
        if [ -n "${FAKE_LIMA_FAIL_START:-}" ]; then
            echo 'time="x" level=info msg="Attempting to download the image"'
            echo 'time="x" level=fatal msg="failed to convert image: no space left on device"'
            exit 1
        fi
        echo Running >"$D/instances/$name"
        ;;
    stop) echo Stopped >"$D/instances/$(last "$@")" ;;
    delete) rm -f "$D/instances/$(last "$@")" ;;
    shell)
        if [ "${1:-}" = "--help" ]; then
            [ -n "${FAKE_LIMA_NO_PRESERVE_ENV:-}" ] || echo "      --preserve-env   Propagate environment variables to the shell"
            echo "      --workdir string   Working directory"
            [ -z "${FAKE_LIMA_LONG_OUTPUT:-}" ] || exec seq -f '  help line %g' 1 200000
            exit 0
        fi
        workdir=""
        while :; do
            case "$1" in
                --workdir) workdir="$2"; shift 2 ;;
                --preserve-env) echo yes >"$D/last-preserve-env"; shift ;;
                *) break ;;
            esac
        done
        name="$1"; shift
        if [ ! -f "$D/instances/$name" ]; then echo "instance $name not found" >&2; exit 1; fi
        echo "$workdir" >"$D/last-workdir"
        echo "${COI_HOST_DISK_FREE_KIB:-}" >"$D/last-host-disk-free"
        case "$1" in
            id) if [ -n "${FAKE_LIMA_NO_GROUP:-}" ]; then echo "user"; else echo "user incus-admin"; fi ;;
            coi)
                printf '%s\n' "$@" >"$D/last-coi-args"
                case "${2:-}" in
                    version) echo "coi version 0.0.0-fake" ;;
                    build) [ -z "${FAKE_LIMA_FAIL_BUILD:-}" ] || { echo "build broke"; exit 1; } ;;
                esac
                ;;
            env | bash)
                printf '%s\n' "$@" >"$D/guest-install-args"
                if [ -n "${FAKE_LIMA_GUEST_PROGRESS:-}" ]; then
                    printf 'Reading package lists...\n'
                    printf 'Get:7 http://ports.ubuntu.com noble/main arm64 incus 6.0 [42 MB] \xe2\x9c\x85 \033[1mdone\033[0m\n'
                    sleep 2
                fi
                if [ -n "${FAKE_LIMA_SLOW_GUEST:-}" ]; then
                    sleep "$FAKE_LIMA_SLOW_GUEST"
                    touch "$D/guest-finished"
                fi
                if [ -n "${FAKE_LIMA_FAIL_GUEST:-}" ]; then
                    echo "E: Unable to locate package incus"
                    exit 100
                fi
                ;;
        esac
        ;;
esac
`

const fakeBrew = `#!/usr/bin/env bash
echo "brew $*" >>"$FAKE_LIMA_DIR/brew.log"
if [ "$1 $2" = "install lima" ]; then
    cp "$FAKE_LIMACTL_SRC" "$FAKE_BIN/limactl"
    chmod +x "$FAKE_BIN/limactl"
fi
`

// Fake sudo: records the call and runs it as the current user, giving the
// target folder write access for the duration (the test's stand-in for root).
const fakeSudo = `#!/usr/bin/env bash
echo "sudo $*" >>"$FAKE_LIMA_DIR/sudo.log"
[ "$1" = "-n" ] && shift
[ "$1" = "-v" ] && exit 0
chmod u+w "$COI_BIN_DIR" 2>/dev/null
"$@"; rc=$?
chmod u-w "$COI_BIN_DIR" 2>/dev/null
exit $rc
`

// Fake df: FAKE_DF_AVAIL_KB free; with FAKE_DF_LOW_AFTER=N, only 0.5 GiB
// free from the (N+1)th call on (the disk filling up during the install).
const fakeDf = `#!/bin/sh
n=$(cat "$FAKE_LIMA_DIR/df.calls" 2>/dev/null || echo 0)
n=$((n + 1))
echo "$n" >"$FAKE_LIMA_DIR/df.calls"
avail="${FAKE_DF_AVAIL_KB:-104857600}"
if [ -n "${FAKE_DF_LOW_AFTER:-}" ] && [ "$n" -gt "$FAKE_DF_LOW_AFTER" ]; then
    avail=524288
fi
echo "Filesystem 1024-blocks Used Available Capacity Mounted on"
echo "/dev/disk3s5 482797652 1 $avail 1% /System/Volumes/Data"
`

type macEnv struct {
	t       *testing.T
	home    string // resolved (no symlinks), as `pwd -P` sees it
	fakeBin string
	lima    string // FAKE_LIMA_DIR
	binDir  string // COI_BIN_DIR
	logFile string
	extra   []string
}

func repoRoot(t *testing.T) string {
	t.Helper()
	return filepath.Dir(installShPath(t))
}

func installMacosShPath(t *testing.T) string {
	t.Helper()
	return filepath.Join(repoRoot(t), "install-macos.sh")
}

func writeExec(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o755); err != nil {
		t.Fatal(err)
	}
}

// newMacEnv sets up a fake Mac. withLima puts the fake limactl on PATH (as if
// Lima were installed); without it, only `brew install lima` provides it.
func newMacEnv(t *testing.T, withLima bool) *macEnv {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	e := &macEnv{
		t:       t,
		home:    filepath.Join(root, "Users", "tester"),
		fakeBin: filepath.Join(root, "fakebin"),
		lima:    filepath.Join(root, "lima"),
		binDir:  filepath.Join(root, "usr-local-bin"),
		logFile: filepath.Join(root, "install.log"),
	}
	for _, d := range []string{e.home, e.fakeBin, e.lima, e.binDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	writeExec(t, filepath.Join(e.lima, "limactl.src"), fakeLimactl)
	if withLima {
		writeExec(t, filepath.Join(e.fakeBin, "limactl"), fakeLimactl)
	}
	writeExec(t, filepath.Join(e.fakeBin, "brew"), fakeBrew)
	writeExec(t, filepath.Join(e.fakeBin, "sudo"), fakeSudo)
	writeExec(t, filepath.Join(e.fakeBin, "df"), fakeDf)
	return e
}

func (e *macEnv) env() []string {
	shims := filepath.Join(repoRoot(e.t), "tests", "installer", "macos-shims")
	return append([]string{
		"HOME=" + e.home,
		"USER=tester",
		"PATH=" + e.fakeBin + ":" + shims + ":/usr/bin:/bin:/usr/sbin:/sbin",
		"FAKE_LIMA_DIR=" + e.lima,
		"FAKE_LIMACTL_SRC=" + filepath.Join(e.lima, "limactl.src"),
		"FAKE_BIN=" + e.fakeBin,
		"COI_BIN_DIR=" + e.binDir,
		"COI_LOG_FILE=" + e.logFile,
		"FAKE_MAC_NCPU=10",
		"FAKE_MAC_MEMSIZE=17179869184", // 16 GiB
	}, e.extra...)
}

// testBash is the bash that runs the installer: COI_TEST_BASH (e.g. a bash
// 3.2 build, as macOS ships) or /bin/bash.
func testBash() string {
	if b := os.Getenv("COI_TEST_BASH"); b != "" {
		return b
	}
	return "/bin/bash"
}

type runResult struct {
	out  string // stdout + stderr
	code int
	raw  string // terminal runs: the output before the spinner frames are collapsed
}

func (e *macEnv) runCmd(cmd *exec.Cmd) runResult {
	e.t.Helper()
	cmd.Env = e.env()
	out, err := cmd.CombinedOutput()
	code := 0
	if err != nil {
		exitErr, ok := err.(*exec.ExitError)
		if !ok {
			e.t.Fatalf("run %v: %v", cmd.Args, err)
		}
		code = exitErr.ExitCode()
	}
	return runResult{out: string(out), code: code}
}

// install runs install-macos.sh with args, without a terminal.
func (e *macEnv) install(args ...string) runResult {
	e.t.Helper()
	cmd := exec.Command(testBash(), append([]string{installMacosShPath(e.t)}, args...)...)
	cmd.Dir = e.home
	return e.runCmd(cmd)
}

// wrapper runs the installed Mac-side `coi` from dir.
func (e *macEnv) wrapper(dir string, args ...string) runResult {
	e.t.Helper()
	cmd := exec.Command(filepath.Join(e.binDir, "coi"), args...)
	cmd.Dir = dir
	return e.runCmd(cmd)
}

func (e *macEnv) read(name string) string {
	b, err := os.ReadFile(filepath.Join(e.lima, name))
	if err != nil {
		return ""
	}
	return string(b)
}

func (e *macEnv) calls() []string {
	return strings.Split(strings.TrimSpace(e.read("calls.log")), "\n")
}

func (e *macEnv) callsMatching(prefix string) []string {
	var m []string
	for _, c := range e.calls() {
		if strings.HasPrefix(c, prefix) {
			m = append(m, c)
		}
	}
	return m
}

func (e *macEnv) vmStatus(name string) string {
	return strings.TrimSpace(e.read(filepath.Join("instances", name)))
}

func (e *macEnv) setVM(name, status string) {
	e.t.Helper()
	dir := filepath.Join(e.lima, "instances")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		e.t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, name), []byte(status+"\n"), 0o644); err != nil {
		e.t.Fatal(err)
	}
}

func (e *macEnv) wrapperPath() string { return filepath.Join(e.binDir, "coi") }

func requireOK(t *testing.T, r runResult) {
	t.Helper()
	if r.code != 0 {
		t.Fatalf("exit %d, output:\n%s", r.code, r.out)
	}
}

func requireFail(t *testing.T, r runResult, want string) {
	t.Helper()
	if r.code == 0 {
		t.Fatalf("expected failure, got exit 0, output:\n%s", r.out)
	}
	if !strings.Contains(r.out, want) {
		t.Fatalf("expected output to contain %q, got:\n%s", want, r.out)
	}
}

func requireContains(t *testing.T, s, want string) {
	t.Helper()
	if !strings.Contains(s, want) {
		t.Fatalf("expected to contain %q, got:\n%s", want, s)
	}
}

// ---------------------------------------------------------------- install

func TestInstallMacos_FreshInstall(t *testing.T) {
	e := newMacEnv(t, true)
	r := e.install("--yes")
	requireOK(t, r)

	requireContains(t, r.out, "==> This script will install:")
	requireContains(t, r.out, "==> The following Lima VM will be created:")
	requireContains(t, r.out, "5 CPUs, 4 GiB RAM, 60 GiB disk")
	requireContains(t, r.out, "Installation successful!")

	if got := e.vmStatus("coi"); got != "Running" {
		t.Errorf("VM status = %q, want Running", got)
	}

	tmpl := e.read("template-coi.yaml")
	for _, want := range []string{"vmType: vz", "cpus: 5", `memory: "4GiB"`, `disk: "60GiB"`, "mountType: virtiofs", `location: "~"`, "writable: true", "system: false"} {
		requireContains(t, tmpl, want)
	}

	// The order matters: install in the guest, restart (incus-admin), build.
	var order []string
	for _, c := range e.calls() {
		switch {
		case strings.HasPrefix(c, "start --tty=false --name=coi"):
			order = append(order, "create")
		case strings.HasPrefix(c, "shell --workdir / coi env NONINTERACTIVE=1 COI_ASSUME_YES=1"),
			strings.HasPrefix(c, "shell --workdir / coi bash -c"):
			order = append(order, "guest-install")
		case strings.HasPrefix(c, "stop coi"):
			order = append(order, "stop")
		case c == "start --tty=false coi ":
			order = append(order, "start")
		case strings.HasPrefix(c, "shell --workdir / coi coi build"):
			order = append(order, "build")
		}
	}
	want := "create guest-install stop start build"
	if got := strings.Join(order, " "); got != want {
		t.Errorf("call order = %q, want %q\ncalls:\n%s", got, want, e.read("calls.log"))
	}

	w, err := os.ReadFile(e.wrapperPath())
	if err != nil {
		t.Fatalf("wrapper not installed: %v", err)
	}
	requireContains(t, string(w), "# coi-macos-wrapper")
	requireContains(t, e.read("../install.log"), "==> Creating Lima VM 'coi'")
}

func TestInstallMacos_VMResourcesAreClampedAndOverridable(t *testing.T) {
	e := newMacEnv(t, true)
	e.extra = []string{"FAKE_MAC_NCPU=32", "FAKE_MAC_MEMSIZE=137438953472"} // 128 GiB
	requireOK(t, e.install("--yes", "--skip-build"))
	tmpl := e.read("template-coi.yaml")
	requireContains(t, tmpl, "cpus: 8")
	requireContains(t, tmpl, `memory: "16GiB"`)

	e2 := newMacEnv(t, true)
	e2.extra = []string{"COI_VM_CPUS=3", "COI_VM_MEMORY=6", "COI_VM_DISK=30", "COI_VM_TYPE=qemu"}
	requireOK(t, e2.install("--yes", "--skip-build"))
	tmpl = e2.read("template-coi.yaml")
	for _, w := range []string{"cpus: 3", `memory: "6GiB"`, `disk: "30GiB"`, "vmType: qemu"} {
		requireContains(t, tmpl, w)
	}
}

func TestInstallMacos_ArchFollowsTheMac(t *testing.T) {
	for _, tc := range []struct{ mac, lima, img string }{
		{"arm64", "aarch64", "arm64"},
		{"x86_64", "x86_64", "amd64"},
	} {
		e := newMacEnv(t, true)
		e.extra = []string{"FAKE_MAC_ARCH=" + tc.mac}
		requireOK(t, e.install("--yes", "--skip-build"))
		tmpl := e.read("template-coi.yaml")
		requireContains(t, tmpl, "arch: "+tc.lima)
		requireContains(t, tmpl, "ubuntu-24.04-server-cloudimg-"+tc.img+".img")
	}
}

func TestInstallMacos_RerunReusesRunningVM(t *testing.T) {
	e := newMacEnv(t, true)
	e.setVM("coi", "Running")
	r := e.install("--yes")
	requireOK(t, r)
	requireContains(t, r.out, "The existing Lima VM 'coi' will be reused")
	if c := e.callsMatching("start --tty=false --name="); len(c) != 0 {
		t.Errorf("re-run created a VM: %v", c)
	}
	if e.read("guest-install-args") == "" {
		t.Error("re-run did not update coi in the VM")
	}
}

func TestInstallMacos_RerunStartsStoppedVM(t *testing.T) {
	e := newMacEnv(t, true)
	e.setVM("coi", "Stopped")
	requireOK(t, e.install("--yes", "--skip-build"))
	calls := e.calls()
	// First call that changes state must be the plain start, before the guest install.
	firstStart, firstShell := -1, -1
	for i, c := range calls {
		if firstStart < 0 && c == "start --tty=false coi " {
			firstStart = i
		}
		if firstShell < 0 && strings.HasPrefix(c, "shell ") {
			firstShell = i
		}
	}
	if firstStart < 0 || firstShell < 0 || firstStart > firstShell {
		t.Errorf("stopped VM not started before use; calls:\n%s", e.read("calls.log"))
	}
}

func TestInstallMacos_SkipBuild(t *testing.T) {
	e := newMacEnv(t, true)
	r := e.install("--yes", "--skip-build")
	requireOK(t, r)
	if c := e.callsMatching("shell --workdir / coi coi build"); len(c) != 0 {
		t.Errorf("--skip-build still built: %v", c)
	}
	requireContains(t, r.out, "Build the image first")
}

// A failed image build leaves a VM and a coi command that work, but no image:
// say so (not "Installation successful!") and say how to finish.
func TestInstallMacos_BuildFailureIsNotSuccess(t *testing.T) {
	e := newMacEnv(t, true)
	e.extra = []string{"FAKE_LIMA_FAIL_BUILD=1"}
	r := e.install("--yes")
	requireFail(t, r, "Building the Coi image failed")
	if strings.Contains(r.out, "Installation successful!") {
		t.Error("reported success although the image build failed")
	}
	requireContains(t, r.out, "build broke") // the build's own output
	requireContains(t, r.out, "coi build")   // how to finish
	if _, err := os.Stat(e.wrapperPath()); err != nil {
		t.Error("coi command should still be installed, to run coi build with")
	}
}

// ---------------------------------------------------------------- Lima / Homebrew

func TestInstallMacos_InstallsLimaWithBrew(t *testing.T) {
	e := newMacEnv(t, false)
	r := e.install("--yes", "--skip-build")
	requireOK(t, r)
	requireContains(t, r.out, "The following new formula will be installed by Homebrew:")
	requireContains(t, e.read("brew.log"), "brew install lima")
	if e.vmStatus("coi") != "Running" {
		t.Error("VM not created after installing Lima")
	}
}

func TestInstallMacos_NoLimaNoBrew(t *testing.T) {
	e := newMacEnv(t, false)
	if err := os.Remove(filepath.Join(e.fakeBin, "brew")); err != nil {
		t.Fatal(err)
	}
	r := e.install("--yes")
	requireFail(t, r, "Homebrew is missing")
	if e.read("calls.log") != "" {
		t.Error("limactl was called without Lima installed")
	}
}

// ---------------------------------------------------------------- checks

func TestInstallMacos_RefusesNonMac(t *testing.T) {
	e := newMacEnv(t, true)
	writeExec(t, filepath.Join(e.fakeBin, "uname"), "#!/bin/sh\necho Linux\n")
	requireFail(t, e.install("--yes"), "This installer is for macOS")
}

func TestInstallMacos_RefusesOldMacOS(t *testing.T) {
	e := newMacEnv(t, true)
	e.extra = []string{"FAKE_MAC_VERSION=12.7.6"}
	requireFail(t, e.install("--yes"), "macOS 12.7.6 is too old")
}

func TestInstallMacos_LowDisk(t *testing.T) {
	e := newMacEnv(t, true)
	e.extra = []string{"FAKE_DF_AVAIL_KB=2936012"} // 2.8 GiB
	r := e.install("--yes")
	requireFail(t, r, "Only 2 GiB free on this Mac")
	if c := e.callsMatching("start"); len(c) != 0 {
		t.Errorf("VM creation attempted on a full disk: %v", c)
	}

	e.extra = append(e.extra, "COI_SKIP_DISK_CHECK=1")
	r = e.install("--yes", "--skip-build")
	requireOK(t, r)
	requireContains(t, r.out, "continuing because COI_SKIP_DISK_CHECK=1")
}

func TestInstallMacos_LowDiskIgnoredForExistingVM(t *testing.T) {
	e := newMacEnv(t, true)
	e.setVM("coi", "Running")
	e.extra = []string{"FAKE_DF_AVAIL_KB=2936012"}
	requireOK(t, e.install("--yes", "--skip-build"))
}

// ---------------------------------------------------------------- failures

func TestInstallMacos_CreateFailureShowsLimaErrorAndCleansUp(t *testing.T) {
	e := newMacEnv(t, true)
	e.extra = []string{"FAKE_LIMA_FAIL_START=1"}
	r := e.install("--yes")
	requireFail(t, r, "failed to convert image: no space left on device")
	requireContains(t, r.out, "Error: Could not create the VM")
	if s := e.vmStatus("coi"); s != "" {
		t.Errorf("half-created VM left behind (status %q)", s)
	}
	if _, err := os.Stat(e.wrapperPath()); err == nil {
		t.Error("wrapper installed although the VM could not be created")
	}
	requireContains(t, e.read("../install.log"), "level=fatal")
}

func TestInstallMacos_GuestInstallFailure(t *testing.T) {
	e := newMacEnv(t, true)
	e.extra = []string{"FAKE_LIMA_FAIL_GUEST=1"}
	r := e.install("--yes")
	requireFail(t, r, "Installing Coi in the VM failed")
	requireContains(t, r.out, "E: Unable to locate package incus")
	if c := e.callsMatching("shell --workdir / coi coi build"); len(c) != 0 {
		t.Error("built the image after the guest install failed")
	}
}

// ---------------------------------------------------------------- consent

func TestInstallMacos_NoTerminalNeedsYes(t *testing.T) {
	e := newMacEnv(t, true)
	r := e.install()
	requireFail(t, r, "No terminal to confirm on: re-run with --yes")
	requireContains(t, r.out, "==> This script will install:")
	if e.read("calls.log") != "" && len(e.callsMatching("start")) != 0 {
		t.Error("changed the machine without consent")
	}
}

func TestInstallMacos_UnknownArgument(t *testing.T) {
	e := newMacEnv(t, true)
	requireFail(t, e.install("--bogus"), "Unknown argument: --bogus")
}

// ---------------------------------------------------------------- installer source

func TestInstallMacos_UsesCheckoutInstallerUnderHome(t *testing.T) {
	e := newMacEnv(t, true)
	checkout := filepath.Join(e.home, "src", "coi")
	if err := os.MkdirAll(checkout, 0o755); err != nil {
		t.Fatal(err)
	}
	src, err := os.ReadFile(installMacosShPath(t))
	if err != nil {
		t.Fatal(err)
	}
	writeExec(t, filepath.Join(checkout, "install-macos.sh"), string(src))
	writeExec(t, filepath.Join(checkout, "install.sh"), "#!/bin/sh\n")

	cmd := exec.Command(testBash(), filepath.Join(checkout, "install-macos.sh"), "--yes", "--skip-build")
	cmd.Dir = e.home
	requireOK(t, e.runCmd(cmd))
	args := e.read("guest-install-args")
	requireContains(t, args, filepath.Join(checkout, "install.sh"))
	requireContains(t, args, "NONINTERACTIVE=1")
	requireContains(t, args, "COI_ASSUME_YES=1")
}

func TestInstallMacos_CurlPipeBash(t *testing.T) {
	e := newMacEnv(t, true)
	src, err := os.Open(installMacosShPath(t))
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	cmd := exec.Command(testBash(), "-s", "--", "--yes", "--skip-build")
	cmd.Dir = e.home
	cmd.Stdin = src // the script arrives on stdin, as with curl | bash
	r := e.runCmd(cmd)
	requireOK(t, r)
	requireContains(t, r.out, "Installation successful!")
	requireContains(t, e.read("guest-install-args"), "https://raw.githubusercontent.com/coipond/coi/master/install.sh")
}

func TestInstallMacos_InstallURLOverride(t *testing.T) {
	e := newMacEnv(t, true)
	e.extra = []string{"COI_INSTALL_URL=https://example.test/install.sh", "COI_VERSION=v1.2.3"}
	requireOK(t, e.install("--yes", "--skip-build"))
	args := e.read("guest-install-args")
	requireContains(t, args, "https://example.test/install.sh")
	requireContains(t, args, "VERSION=v1.2.3")
}

// ---------------------------------------------------------------- wrapper

func TestInstallMacos_WrapperForwardsFolderAndArgs(t *testing.T) {
	e := newMacEnv(t, true)
	requireOK(t, e.install("--yes", "--skip-build"))
	proj := filepath.Join(e.home, "projects", "my app")
	if err := os.MkdirAll(proj, 0o755); err != nil {
		t.Fatal(err)
	}
	r := e.wrapper(proj, "run", "--", "bash", "-c", "echo 'a b' > /workspace/x")
	requireOK(t, r)
	if got := strings.TrimSpace(e.read("last-workdir")); got != proj {
		t.Errorf("workdir = %q, want %q", got, proj)
	}
	want := "coi\nrun\n--\nbash\n-c\necho 'a b' > /workspace/x\n"
	if got := e.read("last-coi-args"); got != want {
		t.Errorf("args reached the VM as %q, want %q", got, want)
	}
}

func TestInstallMacos_WrapperRefusesOutsideHome(t *testing.T) {
	e := newMacEnv(t, true)
	requireOK(t, e.install("--yes", "--skip-build"))
	outside := t.TempDir()
	r := e.wrapper(outside, "shell")
	requireFail(t, r, "is outside your home folder")
	if e.read("last-coi-args") != "" {
		t.Error("coi ran in the VM from a folder the VM cannot see")
	}
}

func TestInstallMacos_WrapperStartsStoppedVM(t *testing.T) {
	e := newMacEnv(t, true)
	requireOK(t, e.install("--yes", "--skip-build"))
	e.setVM("coi", "Stopped")
	r := e.wrapper(e.home, "list")
	requireOK(t, r)
	requireContains(t, r.out, "starting Lima VM 'coi'")
	if e.vmStatus("coi") != "Running" {
		t.Error("wrapper did not start the VM")
	}
}

func TestInstallMacos_WrapperWithoutVM(t *testing.T) {
	e := newMacEnv(t, true)
	requireOK(t, e.install("--yes", "--skip-build"))
	if err := os.Remove(filepath.Join(e.lima, "instances", "coi")); err != nil {
		t.Fatal(err)
	}
	requireFail(t, e.wrapper(e.home, "list"), "Lima VM 'coi' not found; run install-macos.sh")
}

func TestInstallMacos_KeepsForeignCoi(t *testing.T) {
	e := newMacEnv(t, true)
	foreign := "#!/bin/sh\necho mine\n"
	writeExec(t, e.wrapperPath(), foreign)
	r := e.install("--yes", "--skip-build")
	requireOK(t, r)
	requireContains(t, r.out, "was not written by this installer; leaving it alone")
	if b, _ := os.ReadFile(e.wrapperPath()); string(b) != foreign {
		t.Error("overwrote a coi the installer did not write")
	}

	requireOK(t, e.install("uninstall", "--yes"))
	if b, _ := os.ReadFile(e.wrapperPath()); string(b) != foreign {
		t.Error("uninstall removed a coi the installer did not write")
	}
}

func TestInstallMacos_WrapperNeedsSudoForProtectedBinDir(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can write anywhere; the sudo path is not taken")
	}
	e := newMacEnv(t, true)
	if err := os.Chmod(e.binDir, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(e.binDir, 0o755) })
	start := time.Now()
	r := e.install("--yes", "--skip-build")
	// The sudo keepalive (default 60s interval) must not hold the output open after the installer ends: a pipe
	// such as `| tee install.log` would wait for it.
	if took := time.Since(start); took > 30*time.Second {
		t.Errorf("installer output stayed open %s after a sudo install; the keepalive must not hold it", took.Round(time.Second))
	}
	requireOK(t, r)
	requireContains(t, r.out, "Checking for `sudo` access")
	sudo := e.read("sudo.log")
	requireContains(t, sudo, "sudo -v")
	requireContains(t, sudo, "sudo install -m 0755")
	if _, err := os.Stat(e.wrapperPath()); err != nil {
		t.Error("wrapper not installed via sudo")
	}
}

// ---------------------------------------------------------------- status / uninstall

func TestInstallMacos_Status(t *testing.T) {
	e := newMacEnv(t, true)
	r := e.install("status")
	requireOK(t, r)
	requireContains(t, r.out, "Lima VM 'coi' does not exist")

	requireOK(t, e.install("--yes", "--skip-build"))
	r = e.install("status")
	requireOK(t, r)
	requireContains(t, r.out, "Lima VM 'coi': Running")
	requireContains(t, r.out, "coi version 0.0.0-fake")
	requireContains(t, r.out, "Wrapper: "+e.wrapperPath())
}

func TestInstallMacos_Uninstall(t *testing.T) {
	e := newMacEnv(t, true)
	requireOK(t, e.install("--yes", "--skip-build"))

	r := e.install("uninstall")
	requireFail(t, r, "re-run with --yes")
	if e.vmStatus("coi") == "" {
		t.Fatal("uninstall without consent deleted the VM")
	}

	r = e.install("uninstall", "--yes")
	requireOK(t, r)
	requireContains(t, r.out, "Uninstall successful!")
	if e.vmStatus("coi") != "" {
		t.Error("VM not deleted")
	}
	if _, err := os.Stat(e.wrapperPath()); err == nil {
		t.Error("wrapper not removed")
	}
}

// ---------------------------------------------------------------- terminal UI

var ansi = regexp.MustCompile(`\x1b\[[0-9;?]*[a-zA-Z]`)

// runInPTY runs the installer under script(1), which gives it a terminal, and
// types input into it.
func (e *macEnv) runInPTY(input string, args ...string) runResult {
	e.t.Helper()
	return e.runInPTYKeys([]timedKey{{0, input, ""}}, args...)
}

// timedKey is input typed into the terminal after a delay.
type timedKey struct {
	after time.Duration
	keys  string
	// waitFor, when set, names a file in FAKE_LIMA_DIR that must exist before
	// `after` starts counting, so a key aimed at a step lands in that step
	// however slow the machine is.
	waitFor string
}

func (e *macEnv) runInPTYKeys(keys []timedKey, args ...string) runResult {
	e.t.Helper()
	if _, err := exec.LookPath("script"); err != nil {
		e.t.Skip("script(1) not available")
	}
	line := testBash() + " " + installMacosShPath(e.t) + " " + strings.Join(args, " ")
	var cmd *exec.Cmd
	if runtime.GOOS == "darwin" {
		cmd = exec.Command("script", "-q", "/dev/null", testBash(), installMacosShPath(e.t))
		cmd.Args = append(cmd.Args, args...)
	} else {
		cmd = exec.Command("script", "-qefc", line, "/dev/null")
	}
	cmd.Dir = e.home
	// Type the keys into a pipe that stays open until the installer exits,
	// like a keyboard. A reader that hits EOF makes script(1) send ^D into the
	// terminal, which the installer would read as a key press.
	pipeR, typist, err := os.Pipe()
	if err != nil {
		e.t.Fatal(err)
	}
	go func() {
		for _, k := range keys {
			if k.waitFor != "" {
				path := filepath.Join(e.lima, k.waitFor)
				for deadline := time.Now().Add(60 * time.Second); !fileExists(path) && time.Now().Before(deadline); {
					time.Sleep(50 * time.Millisecond)
				}
			}
			time.Sleep(k.after)
			_, _ = typist.WriteString(k.keys)
		}
	}()
	cmd.Stdin = pipeR
	r := e.runCmd(cmd)
	r.raw = r.out
	_ = typist.Close()
	_ = pipeR.Close()
	// Keep what a person would end up seeing: the last frame of each
	// spinner line, no colour codes.
	var lines []string
	for _, l := range strings.Split(strings.ReplaceAll(r.out, "\r\n", "\n"), "\n") {
		if i := strings.LastIndex(strings.TrimRight(l, "\r"), "\r"); i >= 0 {
			l = l[i+1:]
		}
		lines = append(lines, ansi.ReplaceAllString(l, ""))
	}
	r.out = strings.Join(lines, "\n")
	return r
}

func TestInstallMacos_TerminalReturnContinues(t *testing.T) {
	e := newMacEnv(t, true)
	r := e.runInPTY("\r")
	requireOK(t, r)
	requireContains(t, r.out, "Press RETURN/ENTER to continue or any other key to abort:")
	for _, step := range []string{
		"✔ Creating Lima VM 'coi'",
		"✔ Installing Incus and Coi in the VM",
		"✔ Restarting the VM to activate the incus-admin group",
		"✔ Building the Coi image",
		"==> Installation successful!",
	} {
		requireContains(t, r.out, step)
	}
}

func TestInstallMacos_TerminalOtherKeyAborts(t *testing.T) {
	e := newMacEnv(t, true)
	r := e.runInPTY("n")
	requireFail(t, r, "Aborted.")
	if len(e.callsMatching("start")) != 0 {
		t.Error("created the VM after the user aborted")
	}
}

func TestInstallMacos_TerminalFailureShowsStepOutput(t *testing.T) {
	e := newMacEnv(t, true)
	e.extra = []string{"FAKE_LIMA_FAIL_GUEST=1"}
	r := e.runInPTY("\r")
	requireFail(t, r, "✘ Installing Incus and Coi in the VM")
	requireContains(t, r.out, "--- last lines of the output ---")
	requireContains(t, r.out, "E: Unable to locate package incus")
}

// ---------------------------------------------------------------- lifecycle

// The whole life of a Mac setup: install, use, uninstall, install again.
func TestInstallMacos_InstallUseUninstallReinstall(t *testing.T) {
	e := newMacEnv(t, false) // no Lima yet: brew provides it
	proj := filepath.Join(e.home, "projects", "app")
	if err := os.MkdirAll(proj, 0o755); err != nil {
		t.Fatal(err)
	}

	requireOK(t, e.install("--yes"))
	requireContains(t, e.read("brew.log"), "brew install lima")
	requireOK(t, e.wrapper(proj, "shell"))
	if got := strings.TrimSpace(e.read("last-workdir")); got != proj {
		t.Fatalf("workdir = %q, want %q", got, proj)
	}

	r := e.install("uninstall", "--yes")
	requireOK(t, r)
	requireContains(t, r.out, "==> This script will remove:")
	if e.vmStatus("coi") != "" {
		t.Fatal("VM survived uninstall")
	}
	if _, err := os.Stat(e.wrapperPath()); err == nil {
		t.Fatal("wrapper survived uninstall")
	}
	if _, err := os.Stat(proj); err != nil {
		t.Fatal("uninstall touched files in the home folder")
	}
	r = e.install("status")
	requireOK(t, r)
	requireContains(t, r.out, "Lima VM 'coi' does not exist")
	requireContains(t, r.out, "Wrapper not installed")

	// Lima stays installed, so the second install skips brew and creates a new VM.
	brewBefore := e.read("brew.log")
	r = e.install("--yes")
	requireOK(t, r)
	requireContains(t, r.out, "The following Lima VM will be created:")
	if e.read("brew.log") != brewBefore {
		t.Error("reinstall ran brew again although Lima was installed")
	}
	if e.vmStatus("coi") != "Running" {
		t.Error("reinstall did not create the VM")
	}
	requireOK(t, e.wrapper(proj, "list"))
}

func TestInstallMacos_UninstallWhenNothingInstalled(t *testing.T) {
	e := newMacEnv(t, true)
	r := e.install("uninstall", "--yes")
	requireOK(t, r)
	requireContains(t, r.out, "Uninstall successful!")
	if len(e.callsMatching("delete")) != 0 {
		t.Error("deleted a VM that did not exist")
	}
}

func TestInstallMacos_UninstallWithoutLima(t *testing.T) {
	e := newMacEnv(t, false)
	r := e.install("uninstall", "--yes")
	requireOK(t, r)
	requireContains(t, r.out, "Uninstall successful!")
}

func TestInstallMacos_UninstallRemovesSudoWrapper(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can write anywhere; the sudo path is not taken")
	}
	e := newMacEnv(t, true)
	requireOK(t, e.install("--yes", "--skip-build"))
	if err := os.Chmod(e.binDir, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(e.binDir, 0o755) })
	requireOK(t, e.install("uninstall", "--yes"))
	requireContains(t, e.read("sudo.log"), "sudo rm -f "+e.wrapperPath())
	if _, err := os.Stat(e.wrapperPath()); err == nil {
		t.Error("wrapper not removed from a protected folder")
	}
}

func TestInstallMacos_TerminalUninstall(t *testing.T) {
	e := newMacEnv(t, true)
	requireOK(t, e.install("--yes", "--skip-build"))

	r := e.runInPTY("n", "uninstall")
	requireFail(t, r, "Aborted.")
	if e.vmStatus("coi") == "" {
		t.Fatal("VM deleted although the user aborted")
	}

	r = e.runInPTY("\r", "uninstall")
	requireOK(t, r)
	requireContains(t, r.out, "✔ Deleting Lima VM 'coi'")
	requireContains(t, r.out, "Uninstall successful!")
	if e.vmStatus("coi") != "" {
		t.Error("VM not deleted")
	}
}

// ---------------------------------------------------------------- review fixes
// Tests written before the fixes, from an independent review of this PR.

// Review #1: Ctrl-C must stop the running step (not leave it running in the
// background) and remove a VM that was being created.
func TestInstallMacos_CtrlCStopsStepAndRemovesHalfCreatedVM(t *testing.T) {
	e := newMacEnv(t, true)
	e.extra = []string{"FAKE_LIMA_SLOW_START=4"}
	// Ctrl-C once the fake create has started (it writes start.pid), not at a
	// fixed time after Enter: on a slow runner the checks before it can take
	// longer than that, and the key then misses the step.
	r := e.runInPTYKeys([]timedKey{{0, "\r", ""}, {500 * time.Millisecond, "\x03", "start.pid"}})
	if r.code != 130 {
		t.Errorf("exit code = %d, want 130 (interrupted); output:\n%s", r.code, r.out)
	}
	requireContains(t, r.out, "Interrupted")
	// The step that was interrupted stays on screen, marked as such.
	requireContains(t, r.out, "✘ Creating Lima VM 'coi' (downloads Ubuntu 24.04, ~600 MB) (interrupted)")
	time.Sleep(4 * time.Second) // longer than the fake start
	if e.read("start-finished") != "" || fileExists(filepath.Join(e.lima, "start-finished")) {
		t.Error("the VM create kept running after Ctrl-C")
	}
	if s := e.vmStatus("coi"); s != "" {
		t.Errorf("half-created VM left behind after Ctrl-C (status %q)", s)
	}
}

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

// Review #3: sudo is asked for up front, but the wrapper is written at the
// end; the sudo timestamp must be kept fresh in between.
func TestInstallMacos_KeepsSudoAliveDuringLongSteps(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can write anywhere; the sudo path is not taken")
	}
	e := newMacEnv(t, true)
	if err := os.Chmod(e.binDir, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(e.binDir, 0o755) })
	e.extra = []string{"FAKE_LIMA_SLOW_START=3", "COI_SUDO_KEEPALIVE_INTERVAL=1"}
	requireOK(t, e.install("--yes", "--skip-build"))
	if n := strings.Count(e.read("sudo.log"), "sudo -n -v"); n < 2 {
		t.Errorf("sudo refreshed %d times during a 3s step, want >= 2; log:\n%s", n, e.read("sudo.log"))
	}
}

// Review #4: the wrapper must work with a minimal PATH (IDE, launchd, cron)
// that lacks Homebrew's bin folder.
func TestInstallMacos_WrapperFindsLimactlWithoutPATH(t *testing.T) {
	e := newMacEnv(t, true)
	requireOK(t, e.install("--yes", "--skip-build"))
	cmd := exec.Command(e.wrapperPath(), "list")
	cmd.Dir = e.home
	cmd.Env = append(e.env(), "PATH=/usr/bin:/bin")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("wrapper failed with a minimal PATH: %v\n%s", err, out)
	}
	if got := e.read("last-coi-args"); got != "coi\nlist\n" {
		t.Errorf("coi args = %q", got)
	}
}

// Review #6: the Mac's environment (COI_* settings, API keys) reaches coi in
// the VM, as it does on Linux, when Lima supports --preserve-env.
func TestInstallMacos_WrapperPreservesEnvWhenLimaCan(t *testing.T) {
	e := newMacEnv(t, true)
	requireOK(t, e.install("--yes", "--skip-build"))
	requireOK(t, e.wrapper(e.home, "list"))
	if e.read("last-preserve-env") == "" {
		t.Error("wrapper did not pass --preserve-env")
	}

	e2 := newMacEnv(t, true)
	e2.extra = []string{"FAKE_LIMA_NO_PRESERVE_ENV=1"}
	requireOK(t, e2.install("--yes", "--skip-build"))
	requireOK(t, e2.wrapper(e2.home, "list"))
	if e2.read("last-preserve-env") != "" {
		t.Error("wrapper passed --preserve-env to a Lima without it")
	}
}

// Review #7: a symlinked home folder. Lima shares $HOME at its unresolved
// path, so the wrapper must accept folders under it and send that path.
func TestInstallMacos_SymlinkedHome(t *testing.T) {
	e := newMacEnv(t, true)
	realHome := filepath.Join(filepath.Dir(e.lima), "Volumes", "Data", "tester")
	if err := os.MkdirAll(filepath.Dir(realHome), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(e.home, realHome); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(realHome, e.home); err != nil {
		t.Fatal(err)
	}
	requireOK(t, e.install("--yes", "--skip-build"))
	proj := filepath.Join(e.home, "projects", "app")
	if err := os.MkdirAll(proj, 0o755); err != nil {
		t.Fatal(err)
	}
	requireOK(t, e.wrapper(proj, "shell"))
	if got := strings.TrimSpace(e.read("last-workdir")); got != proj {
		t.Errorf("workdir = %q, want the path the VM shares, %q", got, proj)
	}

	// The checkout's own install.sh is still found under a symlinked home.
	checkout := filepath.Join(e.home, "src", "coi")
	if err := os.MkdirAll(checkout, 0o755); err != nil {
		t.Fatal(err)
	}
	src, _ := os.ReadFile(installMacosShPath(t))
	writeExec(t, filepath.Join(checkout, "install-macos.sh"), string(src))
	writeExec(t, filepath.Join(checkout, "install.sh"), "#!/bin/sh\n")
	cmd := exec.Command(testBash(), filepath.Join(checkout, "install-macos.sh"), "--yes", "--skip-build")
	cmd.Dir = checkout
	requireOK(t, e.runCmd(cmd))
	requireContains(t, e.read("guest-install-args"), "/src/coi/install.sh")
}

// Review #9: a generic VERSION in the environment must not pick the coi
// release; COI_VERSION does.
func TestInstallMacos_IgnoresGenericVERSION(t *testing.T) {
	e := newMacEnv(t, true)
	e.extra = []string{"VERSION=9.9.9-something-else"}
	requireOK(t, e.install("--yes", "--skip-build"))
	args := e.read("guest-install-args")
	requireContains(t, args, "VERSION=latest")
	if strings.Contains(args, "9.9.9") {
		t.Error("a generic VERSION variable chose the coi release")
	}
}

// Review #10: --help works under curl | bash too.
func TestInstallMacos_HelpUnderCurlPipeBash(t *testing.T) {
	e := newMacEnv(t, true)
	src, err := os.Open(installMacosShPath(t))
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	cmd := exec.Command(testBash(), "-s", "--", "--help")
	cmd.Stdin = src
	r := e.runCmd(cmd)
	requireOK(t, r)
	requireContains(t, r.out, "Usage:")
	requireContains(t, r.out, "install-macos.sh uninstall")
	requireContains(t, r.out, "COI_VM_MEMORY    memory in GiB                      (default: a quarter of the Mac's, 4..16)")
}

// Review #11: when the wrapper cannot start the VM, say why.
func TestInstallMacos_WrapperShowsStartFailure(t *testing.T) {
	e := newMacEnv(t, true)
	requireOK(t, e.install("--yes", "--skip-build"))
	e.setVM("coi", "Stopped")
	e.extra = []string{"FAKE_LIMA_FAIL_START=1"}
	r := e.wrapper(e.home, "list")
	requireFail(t, r, "could not start Lima VM 'coi'")
	requireContains(t, r.out, "no space left on device")
}

// Review #12 (fake fidelity): the group check can actually fail.
func TestInstallMacos_WarnsWhenIncusAdminGroupInactive(t *testing.T) {
	e := newMacEnv(t, true)
	e.extra = []string{"FAKE_LIMA_NO_GROUP=1"}
	r := e.install("--yes", "--skip-build")
	requireOK(t, r)
	requireContains(t, r.out, "Warning: The incus-admin group is not active in the VM")
}

// Review #13: with a foreign coi in the way, the closing advice must name a
// command that reaches the VM, not the foreign coi.
func TestInstallMacos_ForeignCoiChangesNextSteps(t *testing.T) {
	e := newMacEnv(t, true)
	writeExec(t, e.wrapperPath(), "#!/bin/sh\necho mine\n")
	r := e.install("--yes", "--skip-build")
	requireOK(t, r)
	if strings.Contains(r.out, "cd ~/projects/my-app && coi shell") {
		t.Error("tells the user to run coi, which is not the installer's coi")
	}
	requireContains(t, r.out, "limactl shell --workdir \"$PWD\" coi coi shell")
}

// Review #2: share less than the whole home folder.
func TestInstallMacos_ShareOnlyAFolder(t *testing.T) {
	e := newMacEnv(t, true)
	share := filepath.Join(e.home, "projects")
	if err := os.MkdirAll(filepath.Join(share, "app"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(e.home, "Documents"), 0o755); err != nil {
		t.Fatal(err)
	}
	e.extra = []string{"COI_VM_SHARE=" + share}
	r := e.install("--yes", "--skip-build")
	requireOK(t, r)
	requireContains(t, r.out, "Shares "+share+" read-write")
	requireContains(t, e.read("template-coi.yaml"), `location: "`+share+`"`)

	requireOK(t, e.wrapper(filepath.Join(share, "app"), "shell"))
	r = e.wrapper(filepath.Join(e.home, "Documents"), "shell")
	requireFail(t, r, "is outside "+share)

	e2 := newMacEnv(t, true)
	e2.extra = []string{"COI_VM_SHARE=" + filepath.Join(e2.home, "missing")}
	requireFail(t, e2.install("--yes"), "COI_VM_SHARE")
}

// Review #17: numbers are numbers.
func TestInstallMacos_RejectsNonNumericSizes(t *testing.T) {
	for _, v := range []string{"COI_VM_CPUS=abc", "COI_VM_MEMORY=8G", "COI_VM_DISK=-1"} {
		e := newMacEnv(t, true)
		e.extra = []string{v}
		name := strings.SplitN(v, "=", 2)[0]
		requireFail(t, e.install("--yes"), name+" must be a whole number")
	}
}

// ---------------------------------------------------------------- running out of disk
// A real run filled the Mac's disk during `coi build` (the VM grew, and macOS
// swapped for the VM's memory); the VM's disk broke and the installer spun on
// with no word to the user. Written before the fix.

func TestInstallMacos_DiskWatchdogStopsVMCreate(t *testing.T) {
	e := newMacEnv(t, true)
	e.extra = []string{"FAKE_LIMA_SLOW_START=6", "FAKE_DF_LOW_AFTER=2", "COI_DISK_WATCH_INTERVAL=1"}
	start := time.Now()
	r := e.install("--yes")
	requireFail(t, r, "Your Mac is almost out of disk space")
	if time.Since(start) > 5*time.Second {
		t.Errorf("took %v: the step was not stopped when the disk ran low", time.Since(start))
	}
	time.Sleep(2 * time.Second)
	if fileExists(filepath.Join(e.lima, "start-finished")) {
		t.Error("the VM create kept running")
	}
	if s := e.vmStatus("coi"); s != "" {
		t.Errorf("half-created VM left behind (status %q)", s)
	}
	requireContains(t, r.out, "Free some space")
}

func TestInstallMacos_DiskWatchdogStopsLaterStepAndSaysWhatNext(t *testing.T) {
	e := newMacEnv(t, true)
	e.setVM("coi", "Running") // an existing VM: the guest install is the long step
	e.extra = []string{"FAKE_LIMA_SLOW_GUEST=6", "FAKE_DF_LOW_AFTER=2", "COI_DISK_WATCH_INTERVAL=1"}
	r := e.install("--yes", "--skip-build")
	requireFail(t, r, "Your Mac is almost out of disk space")
	requireContains(t, r.out, "re-run install-macos.sh")
	requireContains(t, r.out, "install-macos.sh uninstall")
	time.Sleep(6 * time.Second)
	if fileExists(filepath.Join(e.lima, "guest-finished")) {
		t.Error("the guest install kept running")
	}
}

func TestInstallMacos_DiskWatchdogOnEvenWhenCheckSkipped(t *testing.T) {
	e := newMacEnv(t, true)
	e.extra = []string{
		"COI_SKIP_DISK_CHECK=1", "FAKE_DF_AVAIL_KB=2936012",
		"FAKE_LIMA_SLOW_START=6", "FAKE_DF_LOW_AFTER=2", "COI_DISK_WATCH_INTERVAL=1",
	}
	r := e.install("--yes")
	requireFail(t, r, "Your Mac is almost out of disk space")
}

func TestInstallMacos_DiskWatchdogInTerminal(t *testing.T) {
	e := newMacEnv(t, true)
	e.extra = []string{"FAKE_LIMA_SLOW_START=6", "FAKE_DF_LOW_AFTER=2", "COI_DISK_WATCH_INTERVAL=1"}
	r := e.runInPTY("\r")
	requireFail(t, r, "Your Mac is almost out of disk space")
	requireContains(t, r.out, "✘ Creating Lima VM 'coi'")
}

// Every failure after the VM exists ends with what to do next.
func TestInstallMacos_FailureSaysWhatNext(t *testing.T) {
	e := newMacEnv(t, true)
	e.extra = []string{"FAKE_LIMA_FAIL_GUEST=1"}
	r := e.install("--yes")
	requireFail(t, r, "Installing Coi in the VM failed")
	requireContains(t, r.out, "re-run install-macos.sh")
	requireContains(t, r.out, "install-macos.sh uninstall")
}

// The VM's memory defaults to a quarter of the Mac's (4..16 GiB), so macOS
// does not have to swap to disk for it.
func TestInstallMacos_MemoryDefaultIsAQuarter(t *testing.T) {
	for _, tc := range []struct{ macGiB, want string }{
		{"8589934592", "4GiB"},    // 8 GiB Mac: floor
		{"17179869184", "4GiB"},   // 16 GiB
		{"34359738368", "8GiB"},   // 32 GiB
		{"137438953472", "16GiB"}, // 128 GiB: cap
	} {
		e := newMacEnv(t, true)
		e.extra = []string{"FAKE_MAC_MEMSIZE=" + tc.macGiB}
		requireOK(t, e.install("--yes", "--skip-build"))
		requireContains(t, e.read("template-coi.yaml"), `memory: "`+tc.want+`"`)
	}
}

// While a step spins, its latest output line shows dimmed after the label,
// as ASCII (no double-width emoji, no colour codes), cut to the terminal width.
func TestInstallMacos_TerminalShowsLatestOutputLine(t *testing.T) {
	e := newMacEnv(t, true)
	e.extra = []string{"FAKE_LIMA_GUEST_PROGRESS=1", "COLUMNS=100"}
	r := e.runInPTY("\r", "--skip-build")
	requireOK(t, r)
	want := "Get:7 http://ports.ubuntu.com noble/main arm64 incus 6.0 [42 MB]  done"
	frames := regexp.MustCompile(`Installing Incus and Coi in the VM\x1b\[0m \x1b\[2m\d+s\x1b\[0m  \x1b\[2m([^\x1b]*)\x1b\[0m`).FindAllStringSubmatch(r.raw, -1)
	var seen bool
	for _, f := range frames {
		if strings.Contains(want, strings.TrimSpace(f[1])) && strings.HasPrefix(f[1], "Get:7") {
			seen = true
		}
		if strings.ContainsAny(f[1], "\u2705\r") {
			t.Errorf("latest-line text not plain ASCII: %q", f[1])
		}
	}
	if !seen {
		t.Fatalf("the step's latest output line was not shown next to the spinner; raw:\n%q", r.raw)
	}
	// The finished line is clean: no leftover log text.
	requireContains(t, r.out, "✔ Installing Incus and Coi in the VM")
	for _, l := range strings.Split(r.out, "\n") {
		if strings.HasPrefix(l, "✔ Installing Incus") && strings.Contains(l, "Get:7") {
			t.Errorf("log text left on the finished line: %q", l)
		}
	}
}

// The spinner line never wraps: frame + label + time + log fit the width.
func TestInstallMacos_TerminalLatestLineFitsWidth(t *testing.T) {
	e := newMacEnv(t, true)
	e.extra = []string{"FAKE_LIMA_GUEST_PROGRESS=1", "COLUMNS=60"}
	r := e.runInPTY("\r", "--skip-build")
	requireOK(t, r)
	ansiRe := regexp.MustCompile(`\x1b\[[0-9;?]*[a-zA-Z]`)
	for _, frame := range strings.Split(r.raw, "\r") {
		if !strings.Contains(frame, "Installing Incus and Coi in the VM") || strings.Contains(frame, "\n") {
			continue
		}
		if w := len([]rune(ansiRe.ReplaceAllString(frame, ""))); w >= 60 {
			t.Errorf("spinner line is %d columns wide on a 60-column terminal: %q", w, frame)
		}
	}
}

// coi health runs in the VM and sees only the VM's sparse disk; the coi
// command passes the Mac's free space so it can report the real limit.
func TestInstallMacos_WrapperPassesHostDiskFree(t *testing.T) {
	e := newMacEnv(t, true)
	requireOK(t, e.install("--yes", "--skip-build"))
	e.extra = []string{"FAKE_DF_AVAIL_KB=8283750"}
	requireOK(t, e.wrapper(e.home, "health"))
	if got := strings.TrimSpace(e.read("last-host-disk-free")); got != "8283750" {
		t.Errorf("COI_HOST_DISK_FREE_KIB in the VM = %q, want the Mac's 8283750", got)
	}
}

// shellcheck SC2337: "cmd | grep -q" under pipefail fails at random when grep
// exits before cmd has written everything (SIGPIPE). Long output forces it.
func TestInstallMacos_NoGrepQPipefailRace(t *testing.T) {
	e := newMacEnv(t, true)
	e.setVM("coi", "Running")
	e.extra = []string{"FAKE_LIMA_LONG_OUTPUT=1"}
	r := e.install("--yes", "--skip-build")
	requireOK(t, r)
	requireContains(t, r.out, "The existing Lima VM 'coi' will be reused")
	if c := e.callsMatching("start --tty=false --name="); len(c) != 0 {
		t.Error("an existing VM was not seen: the installer tried to create it")
	}
	requireOK(t, e.wrapper(e.home, "list"))
	if e.read("last-preserve-env") == "" {
		t.Error("--preserve-env support was not seen in long help output")
	}
}
