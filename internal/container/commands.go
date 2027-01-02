package container

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/bits"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/coipond/coi/internal/timing"
	"golang.org/x/sys/unix"
	"gopkg.in/yaml.v3"
)

// incusBinary is the incus executable name, resolved from $PATH by exec.Command.
const incusBinary = "incus"

// Package-level Incus settings, overridden from user config via Configure:
// the in-container user's UID and name, and the Incus project to operate in.
var (
	CodeUID      = 1000
	CodeUser     = "code"
	IncusProject = "default"
)

// Configure sets the package-level Incus configuration variables.
// This should be called after loading the config file to apply user settings.
func Configure(project, codeUser string, codeUID int) {
	IncusProject = project
	CodeUser = codeUser
	CodeUID = codeUID
}

// execIncusCommand creates an exec.Cmd that runs the incus binary directly with
// the given argv (no intermediate shell). The user must be in the incus-admin
// group in their current session (log out / log back in after usermod -aG).
func execIncusCommand(argv []string) *exec.Cmd {
	return exec.Command(incusBinary, argv...)
}

// execIncusCommandContext creates a context-aware exec.Cmd that runs the incus
// binary directly with the given argv (no intermediate shell).
//
// WaitDelay is set so that when the context is cancelled, cmd.Wait returns
// promptly instead of blocking until all child-process pipes are closed.
func execIncusCommandContext(ctx context.Context, argv []string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, incusBinary, argv...)
	cmd.WaitDelay = time.Second
	return cmd
}

// runIncus runs an incus subprocess, recording its wall time when COI_TIMING_DEBUG is
// set. Every incus invocation in this package goes through here (or
// outputIncus) so the timing report accounts for all subprocess time without
// each call site having to opt in.
func runIncus(cmd *exec.Cmd) error {
	defer noteIncusCommand(incusArgv(cmd))()
	defer timing.Start(timing.CatIncus, incusLabel(cmd))()
	return cmd.Run()
}

// outputIncus is runIncus for the CombinedOutput form.
func outputIncus(cmd *exec.Cmd) ([]byte, error) {
	defer noteIncusCommand(incusArgv(cmd))()
	defer timing.Start(timing.CatIncus, incusLabel(cmd))()
	return cmd.CombinedOutput()
}

// incusArgv is cmd's argv without the binary.
func incusArgv(cmd *exec.Cmd) []string {
	if len(cmd.Args) == 0 {
		return nil
	}
	return cmd.Args[1:]
}

// incusLabel is the timing label for a command built by buildIncusCommand: the
// argv joined with spaces and the constant "incus --project <project>" prefix
// stripped, so the report shows "init <image> <name>" rather than the noise.
// An --env value is replaced with redactedEnvValue: the report goes to stderr
// and into bug reports.
func incusLabel(cmd *exec.Cmd) string {
	if !timing.Enabled() || len(cmd.Args) == 0 {
		return ""
	}
	return incusArgsLabel(cmd.Args)
}

// incusArgsLabel is incusLabel for the argv args, binary included.
func incusArgsLabel(args []string) string {
	// Drop the leading "incus --project <project>" that buildIncusCommand adds;
	// anything else (a direct exec.Command) keeps its full argv.
	if len(args) >= 3 && args[0] == incusBinary && args[1] == "--project" && args[2] == IncusProject {
		args = args[3:]
	}
	label := make([]string, len(args))
	for i, a := range args {
		switch {
		case i > 0 && args[i-1] == "--env":
			label[i] = redactEnvValue(a)
		case strings.HasPrefix(a, "--env="):
			label[i] = "--env=" + redactEnvValue(strings.TrimPrefix(a, "--env="))
		default:
			label[i] = a
		}
	}
	return strings.Join(label, " ")
}

// redactedEnvValue stands for an env value in a timing label.
const redactedEnvValue = "<redacted>"

// redactEnvValue returns the KEY=VALUE pair kv with its value redacted.
func redactEnvValue(kv string) string {
	k, _, ok := strings.Cut(kv, "=")
	if !ok {
		return kv
	}
	return k + "=" + redactedEnvValue
}

// IncusExecContext executes an Incus command with context support
func IncusExecContext(ctx context.Context, args ...string) error {
	return incusExecInput(ctx, nil, args...)
}

// incusExecInput is IncusExecContext with in as the command's stdin.
func incusExecInput(ctx context.Context, in io.Reader, args ...string) error {
	cmdArgs := buildIncusCommand(args...)
	cmd := execIncusCommandContext(ctx, cmdArgs)
	cmd.Stdin = in
	cmd.Stdout = os.Stderr
	cmd.Stderr = os.Stderr
	return runIncus(cmd)
}

// incusExecWithCause is IncusExec that also puts Incus's message in the
// error, so a caller that reports the error says why the command failed. A
// recognized Incus failure additionally matches its sentinel with errors.Is.
func incusExecWithCause(args ...string) error {
	stderr, err := runIncusStreaming(args...)
	if err == nil {
		return nil
	}
	if msg := strings.TrimSpace(stderr); msg != "" {
		return classifyKeepText(fmt.Errorf("%w: %s", err, msg), msg)
	}
	return classifyKeepText(err, stderr)
}

// incusExecClassified is IncusExec whose failure additionally matches a
// sentinel with errors.Is, so the CLI can map a recognized Incus failure to
// its exit code. Like IncusExec it streams stdout and stderr to the terminal
// and returns the bare "exit status N" error, so what a caller prints does not
// change.
func incusExecClassified(args ...string) error {
	stderr, err := runIncusStreaming(args...)
	if err != nil {
		return classifyKeepText(err, stderr)
	}
	return nil
}

// runIncusStreaming runs an incus command with stdout on the terminal and
// stderr streamed to the terminal while a copy is captured for classification.
// It returns the captured stderr and the command's error.
func runIncusStreaming(args ...string) (string, error) {
	return runIncusStreamingInput(context.Background(), nil, args...)
}

// runIncusStreamingInput is runIncusStreaming with in as the command's stdin.
func runIncusStreamingInput(ctx context.Context, in io.Reader, args ...string) (string, error) {
	cmd := execIncusCommandContext(ctx, buildIncusCommand(args...))
	var stderr bytes.Buffer
	cmd.Stdin = in
	cmd.Stdout = os.Stderr
	cmd.Stderr = io.MultiWriter(os.Stderr, &stderr)
	if err := runIncus(cmd); err != nil {
		return stderr.String(), err
	}
	return "", nil
}

// seenWriter is an io.Writer that only records whether any non-whitespace
// byte was written to it, for callers that must know stderr was used but
// must not hold it: an exec's stderr is the command's own output and can be
// unbounded.
type seenWriter bool

// Write records the first chunk holding a non-whitespace byte and drops
// everything.
func (w *seenWriter) Write(p []byte) (int, error) {
	if !*w && len(bytes.TrimSpace(p)) > 0 {
		*w = true
	}
	return len(p), nil
}

// runIncusStreamingSeen streams an incus command's stdout and stderr to the
// terminal and reports only whether stderr saw any non-whitespace byte. The
// exec path uses it instead of runIncusStreaming because the command's
// stderr is unbounded and only its emptiness matters there.
func runIncusStreamingSeen(in io.Reader, args ...string) (bool, error) {
	cmd := execIncusCommand(buildIncusCommand(args...))
	var seen seenWriter
	cmd.Stdin = in
	cmd.Stdout = os.Stderr
	cmd.Stderr = io.MultiWriter(os.Stderr, &seen)
	err := runIncus(cmd)
	return bool(seen), err
}

// IncusExec executes an Incus command
func IncusExec(args ...string) error {
	return IncusExecContext(context.Background(), args...)
}

// IncusExecInteractive executes an Incus command with stdin/stdout/stderr attached
func IncusExecInteractive(args ...string) error {
	cmdArgs := buildIncusCommand(args...)
	cmd := execIncusCommand(cmdArgs)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return runIncus(cmd)
}

// IncusExecQuietContext runs an Incus command without writing to the terminal,
// but still reports WHY it failed.
//
// "Quiet" previously meant discarding stderr outright, so a failure surfaced as
// a bare "exit status 1" with the cause thrown away — `coi kill` could only tell
// you "Failed to delete <container>: exit status 1", which is not something
// anyone can act on. Incus's message is captured and attached to the error
// instead; callers that want silence get silence, callers that hit an error get
// the reason.
func IncusExecQuietContext(ctx context.Context, args ...string) error {
	cmdArgs := buildIncusCommand(args...)
	cmd := execIncusCommandContext(ctx, cmdArgs)

	var stderr bytes.Buffer
	cmd.Stdout = nil
	cmd.Stderr = &stderr

	if err := runIncus(cmd); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg != "" {
			err = fmt.Errorf("%w: %s", err, msg)
		}
		return ClassifyIncusErr(err, msg)
	}
	return nil
}

// IncusExecQuiet executes an Incus command silently (suppress stdout/stderr)
func IncusExecQuiet(args ...string) error {
	return IncusExecQuietContext(context.Background(), args...)
}

// ImportImage imports a container image into Incus from a metadata tarball and
// a rootfs squashfs file, assigning the given alias.
// Equivalent to: incus --project <project> image import <lxdTar> <squashfs> --alias <alias>
func ImportImage(lxdTar, squashfs, alias string) error {
	cmdStr := buildIncusCommand("image", "import", lxdTar, squashfs, "--alias", alias)
	cmd := execIncusCommand(cmdStr)
	if out, err := outputIncus(cmd); err != nil {
		return fmt.Errorf("incus image import failed: %w (output: %s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// toExitError wraps a failed incus command's error as *ExitError when it is an
// *exec.ExitError (capturing the exit code and the given stderr), and returns
// the original error unchanged otherwise. Pass "" for stderr when none was
// captured separately (e.g. combined stdout+stderr, or streamed output).
func toExitError(err error, stderr string) error {
	if err == nil {
		return nil
	}
	if exitErr, ok := err.(*exec.ExitError); ok {
		return ClassifyIncusErr(&ExitError{ExitCode: exitErr.ExitCode(), Err: err, Stderr: stderr}, stderr)
	}
	return ClassifyIncusErr(err, stderr)
}

// IncusOutputContext executes an Incus command with context support and returns the output (trimmed).
// Simple instance-config reads are answered from the config cache (see
// config_cache.go).
func IncusOutputContext(ctx context.Context, args ...string) (string, error) {
	if out, ok := cachedConfigRead(ctx, args); ok {
		return out, nil
	}
	return incusOutputUncached(ctx, args...)
}

// IncusOutputInputContext is IncusOutputContext with in as the command's stdin
// and without the config cache.
func IncusOutputInputContext(ctx context.Context, in io.Reader, args ...string) (string, error) {
	return incusOutputInput(ctx, in, args...)
}

// incusOutputUncached is IncusOutputContext without the config cache.
func incusOutputUncached(ctx context.Context, args ...string) (string, error) {
	return incusOutputInput(ctx, nil, args...)
}

// incusOutputInput is incusOutputUncached with in as the command's stdin.
func incusOutputInput(ctx context.Context, in io.Reader, args ...string) (string, error) {
	cmdArgs := buildIncusCommand(args...)
	cmd := execIncusCommandContext(ctx, cmdArgs)
	cmd.Stdin = in

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	err := runIncus(cmd)
	output := strings.TrimSpace(stdout.String())

	if err != nil {
		return output, toExitError(err, strings.TrimSpace(stderr.String()))
	}

	return output, nil
}

// IncusOutput executes an Incus command and returns the output (trimmed)
func IncusOutput(args ...string) (string, error) {
	return IncusOutputContext(context.Background(), args...)
}

// IncusOutputAllProjects runs an Incus command with --all-projects and
// without coi's --project, which Incus refuses together with it.
func IncusOutputAllProjects(args ...string) (string, error) {
	cmd := execIncusCommandContext(context.Background(), append(args, "--all-projects"))

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	err := runIncus(cmd)
	output := strings.TrimSpace(stdout.String())
	if err != nil {
		return output, toExitError(err, strings.TrimSpace(stderr.String()))
	}
	return output, nil
}

// IncusOutputRawContext executes an Incus command with context support and returns the output (not trimmed)
func IncusOutputRawContext(ctx context.Context, args ...string) (string, error) {
	output, _, err := incusOutputStreams(ctx, args...)
	return output, err
}

// ErrIncusOutputLimit is returned by IncusOutputLimitedContext when the
// command wrote more to stdout than the caller's byte limit.
var ErrIncusOutputLimit = errors.New("incus output over the byte limit")

// limitedStderrKeep is the stderr prefix IncusOutputLimitedContext keeps for
// the error text; the rest of a large stderr is dropped.
const limitedStderrKeep = 4096

// limitedWriter collects at most limit bytes and then fails the copy. The
// onOver callback runs first: cancelling the command's context stops the
// incus client, which would otherwise block writing into a pipe nobody
// drains.
type limitedWriter struct {
	buf    bytes.Buffer
	limit  int
	over   bool
	onOver func()
}

// Write collects p and fails the copy with ErrIncusOutputLimit once the
// limit passes; later writes succeed so the copy drains without a second
// error.
func (w *limitedWriter) Write(p []byte) (int, error) {
	if w.over {
		return len(p), nil
	}
	w.buf.Write(p)
	if w.buf.Len() > w.limit {
		w.over = true
		w.buf.Reset()
		if w.onOver != nil {
			w.onOver()
		}
		return 0, ErrIncusOutputLimit
	}
	return len(p), nil
}

// prefixWriter keeps the first keep bytes it is given and drops the rest
// without failing.
type prefixWriter struct {
	buf  bytes.Buffer
	keep int
}

// Write keeps the first keep bytes of everything written and drops the
// rest.
func (w *prefixWriter) Write(p []byte) (int, error) {
	if free := w.keep - w.buf.Len(); free > 0 {
		w.buf.Write(p[:min(free, len(p))])
	}
	return len(p), nil
}

// IncusOutputLimitedContext executes an Incus command and returns its
// stdout, not trimmed, failing with ErrIncusOutputLimit when stdout passes
// limit bytes; the command is stopped at once when it does. stderr is kept
// only as a bounded prefix, so bounding the output bounds the error text
// too. Use it whenever the in-container side chooses how much it writes.
func IncusOutputLimitedContext(ctx context.Context, limit int, args ...string) ([]byte, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	cmd := execIncusCommandContext(ctx, buildIncusCommand(args...))

	out := &limitedWriter{limit: limit, onOver: cancel}
	errOut := &prefixWriter{keep: limitedStderrKeep}
	cmd.Stdout = out
	cmd.Stderr = errOut

	err := runIncus(cmd)
	if out.over {
		return nil, ErrIncusOutputLimit
	}
	if err != nil {
		return out.buf.Bytes(), toExitError(err, strings.TrimSpace(errOut.buf.String()))
	}
	return out.buf.Bytes(), nil
}

// incusOutputStreams executes an Incus command and returns its stdout and
// stderr separately, neither trimmed. On failure the error also carries the
// trimmed stderr.
func incusOutputStreams(ctx context.Context, args ...string) (string, string, error) {
	return incusOutputStreamsInput(ctx, nil, args...)
}

// incusOutputStreamsInput is incusOutputStreams with in as the command's
// stdin.
func incusOutputStreamsInput(ctx context.Context, in io.Reader, args ...string) (string, string, error) {
	cmdArgs := buildIncusCommand(args...)
	cmd := execIncusCommandContext(ctx, cmdArgs)
	cmd.Stdin = in

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	err := runIncus(cmd)
	if err != nil {
		return stdout.String(), stderr.String(), toExitError(err, strings.TrimSpace(stderr.String()))
	}

	return stdout.String(), stderr.String(), nil
}

// IncusOutputRaw executes an Incus command and returns the output (not trimmed)
func IncusOutputRaw(args ...string) (string, error) {
	return IncusOutputRawContext(context.Background(), args...)
}

// IncusOutputWithStderrContext executes an Incus command with context support and returns combined stdout+stderr
func IncusOutputWithStderrContext(ctx context.Context, args ...string) (string, error) {
	cmdArgs := buildIncusCommand(args...)
	cmd := execIncusCommandContext(ctx, cmdArgs)

	var combined bytes.Buffer
	cmd.Stdout = &combined
	cmd.Stderr = &combined

	err := runIncus(cmd)
	output := strings.TrimSpace(combined.String())

	if err != nil {
		return output, toExitError(err, "")
	}

	return output, nil
}

// IncusOutputWithStderr executes an Incus command and returns combined stdout+stderr
// This is useful when error messages from Incus need to be inspected (e.g., "already frozen")
func IncusOutputWithStderr(args ...string) (string, error) {
	return IncusOutputWithStderrContext(context.Background(), args...)
}

// IncusOutputWithArgsContext executes incus with raw args and context support (no additional wrapping)
func IncusOutputWithArgsContext(ctx context.Context, args ...string) (string, error) {
	incusCmd := buildIncusCommand(args...)
	cmd := execIncusCommandContext(ctx, incusCmd)

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	err := runIncus(cmd)
	output := strings.TrimSpace(stdout.String())

	if err != nil {
		return output, toExitError(err, strings.TrimSpace(stderr.String()))
	}

	return output, nil
}

// IncusOutputWithArgs executes incus with raw args (no additional wrapping)
func IncusOutputWithArgs(args ...string) (string, error) {
	return IncusOutputWithArgsContext(context.Background(), args...)
}

// StdinIsTerminal reports whether os.Stdin is connected to a real terminal.
// Uses TIOCGWINSZ rather than ModeCharDevice because /dev/null is also a
// character device on Linux, causing false positives with the stat approach.
func StdinIsTerminal() bool {
	_, err := unix.IoctlGetWinsize(int(os.Stdin.Fd()), unix.TIOCGWINSZ)
	return err == nil
}

// streamedStdin returns the stdin to attach for a streamed exec: piped or
// redirected input is passed through so `cat data | coi run -- ...` works,
// but an interactive terminal is NOT attached. Attaching a TTY would flip
// `incus exec` into interactive PTY mode (raw terminal, Ctrl+C forwarded into
// the container instead of signaling coi, stdin-reading commands blocking on
// the keyboard instead of seeing EOF, SIGTTIN stops for backgrounded runs);
// leaving it nil preserves the previous /dev/null semantics for TTY runs.
func streamedStdin() *os.File {
	if StdinIsTerminal() {
		return nil
	}
	return os.Stdin
}

// IncusExecStreamedContext executes incus with raw args, streaming the child's
// output directly to the caller's terminal: output appears live (not buffered
// until exit). Piped/redirected stdin is connected (see streamedStdin); an
// interactive terminal is not. The in-container exit code is preserved via
// *ExitError so callers can propagate it. Stderr is not captured (it streams),
// so ExitError.Stderr is empty on this path. On context cancellation the incus
// client gets SIGINT first (a chance to detach cleanly) and is killed only
// after WaitDelay.
func IncusExecStreamedContext(ctx context.Context, args ...string) error {
	incusCmd := buildIncusCommand(args...)
	cmd := execIncusCommandContext(ctx, incusCmd)
	if in := streamedStdin(); in != nil {
		cmd.Stdin = in
	}
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Cancel = func() error {
		// Default Cancel sends SIGKILL; SIGINT lets the incus client wind
		// down (WaitDelay in execIncusCommandContext escalates to kill).
		return cmd.Process.Signal(os.Interrupt)
	}

	err := runIncus(cmd)
	if err != nil {
		return toExitError(err, "")
	}
	return nil
}

// IncusFilePushContext pushes a file into a container with context support.
// A failed push keeps its bare error text (incus's stderr is not printed and
// not appended), but a recognized failure matches its sentinel with errors.Is.
func IncusFilePushContext(ctx context.Context, source, destination string) error {
	cmdArgs := buildIncusCommand("file", "push", source, destination)
	cmd := execIncusCommandContext(ctx, cmdArgs)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := runIncus(cmd); err != nil {
		return classifyKeepText(err, stderr.String())
	}
	return nil
}

// IncusFilePush pushes a file into a container
func IncusFilePush(source, destination string) error {
	return IncusFilePushContext(context.Background(), source, destination)
}

// IncusFilePushWithOwnerContext pushes a file into a container with explicit
// ownership and mode applied by the push itself. Without these flags the
// result depends on the Incus version: up to 7.4 the file keeps the source's
// owner and mode, from 7.5 (and in LTS releases with the backport, such as
// 7.0.2) a new file is root-owned with the source mode minus the umask. Pushing with the flags leaves no window or failure path where the
// file exists with the wrong attributes.
func IncusFilePushWithOwnerContext(ctx context.Context, source, destination string, uid, gid int, mode string) error {
	return incusFilePushWithOwnerInput(ctx, nil, source, destination, uid, gid, mode)
}

// incusFilePushWithOwnerInput is IncusFilePushWithOwnerContext with in as
// the command's stdin, the content for source "-". Like IncusFilePushContext
// it classifies a failed push without changing the error text.
func incusFilePushWithOwnerInput(ctx context.Context, in io.Reader, source, destination string, uid, gid int, mode string) error {
	cmdArgs := buildIncusCommand("file", "push",
		"--uid", fmt.Sprintf("%d", uid), "--gid", fmt.Sprintf("%d", gid), "--mode", mode,
		source, destination)
	cmd := execIncusCommandContext(ctx, cmdArgs)
	cmd.Stdin = in
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := runIncus(cmd); err != nil {
		return classifyKeepText(err, stderr.String())
	}
	return nil
}

// IncusFilePushWithOwner pushes a file into a container with explicit
// ownership and mode.
func IncusFilePushWithOwner(source, destination string, uid, gid int, mode string) error {
	return IncusFilePushWithOwnerContext(context.Background(), source, destination, uid, gid, mode)
}

// startCapture runs `incus start`, capturing stderr into the returned error so
// the start fallbacks can inspect WHY start failed — in particular the idmapped
// ("shift") mount failure some guest kernels raise (#678). Plain IncusExec sends
// stderr straight to the terminal and returns a bare exit error, which can't be
// matched on. `incus start` prints nothing useful on success, so nothing is lost.
func startCapture(containerName string) error {
	return IncusExecQuietContext(context.Background(), "start", containerName)
}

// isIdmapMountUnsupported reports whether err is the failure Incus raises when a
// shift=true (idmapped) disk device can't be materialized because the guest
// kernel lacks idmapped-mount support. Observed on some OrbStack kernels (#678):
// "Failed to setup device mount \"workspace\": idmapping abilities are required
// but aren't supported on system".
func isIdmapMountUnsupported(err error) bool {
	return err != nil && strings.Contains(strings.ToLower(err.Error()), "idmapping abilities are required")
}

// IsNetworkDeviceStartFailure reports whether incus could not bring up the
// container's network device at all: the `Failed to start device "eth0"`
// wrapper, whatever its cause. No config change on the start paths fixes a
// NIC failure, so callers that retry return the error to their retry loop
// instead of running their own fallbacks. The wrapper text is identical in
// incus 6.0 through 7.x (driver_lxc).
func IsNetworkDeviceStartFailure(err error) bool {
	if err == nil {
		return false
	}
	lower := strings.ToLower(err.Error())
	return strings.Contains(lower, `failed to start device "eth0"`) ||
		strings.Contains(lower, "no available ip could not be found")
}

// IsAddressPoolExhausted reports whether the network device failure is
// specifically that the container's network has no free address for it:
// `Failed to start device "eth0": No available IP could not be found`. incus
// counts every instance's static DHCP host file, stopped instances included,
// so the pool only frees up when those containers are deleted — the failure
// is transient. The text is identical in incus 6.0 through 7.x (dhcpalloc,
// wrapped by driver_lxc).
func IsAddressPoolExhausted(err error) bool {
	return err != nil && strings.Contains(strings.ToLower(err.Error()), "no available ip could not be found")
}

// shiftEnabledDiskDevices returns the names of the container's disk devices that
// have shift=true set — the ones that would fail on a host without idmapped-mount
// support and need converting to a raw.idmap workspace mapping instead.
func shiftEnabledDiskDevices(containerName string) []string {
	out, err := IncusOutput("config", "device", "list", containerName)
	if err != nil {
		return nil
	}
	var shifted []string
	for _, name := range strings.Fields(out) {
		if typ, _ := IncusOutput("config", "device", "get", containerName, name, "type"); strings.TrimSpace(typ) != "disk" {
			continue
		}
		if sh, _ := IncusOutput("config", "device", "get", containerName, name, "shift"); strings.TrimSpace(sh) == "true" {
			shifted = append(shifted, name)
		}
	}
	return shifted
}

// ConvertShiftedDiskDevices sets shift=false on every shift=true disk device
// of the (stopped) container, reporting how many conversions succeeded and how
// many failed — a failed one leaves raw.idmap combined with a shift=true
// device, which fails the start with an error none of the fallbacks match, so
// callers must not report failure as success. Callers pair it with raw.idmap:
// reactively via fallbackShiftToRawIdmap after a #678 start failure, or
// proactively on reuse when the mapping decision has changed to raw.idmap
// since the container was created (#683 — OrbStack ≥2.2.2 never produces the
// start failure the reactive path keys on, so creation-time shift=true devices
// must be converted before start).
func ConvertShiftedDiskDevices(containerName string) (converted, failed int) {
	for _, d := range shiftEnabledDiskDevices(containerName) {
		if err := IncusExecQuiet("config", "device", "set", containerName, d, "shift=false"); err != nil {
			failed++
			continue
		}
		converted++
	}
	return converted, failed
}

// fallbackShiftToRawIdmap converts every shift=true disk device on the (stopped)
// container to shift=false and sets raw.idmap="both <hostUID> <codeUID>" — the
// exact mapping decideUIDMapping applies for a manual `disable_shift`. This is
// the reactive recovery for a host whose kernel can't do idmapped mounts (#678):
// try shift, and only if start fails on it, drop to raw.idmap. Returns true if it
// changed anything, so the caller knows a retry is worthwhile.
func fallbackShiftToRawIdmap(containerName string) bool {
	converted, failed := ConvertShiftedDiskDevices(containerName)
	if converted+failed == 0 {
		return false
	}
	_ = IncusExecQuiet("config", "set", containerName, "raw.idmap", fmt.Sprintf("both %d %d", os.Getuid(), CodeUID))
	return true
}

// withDisableShiftHint wraps err with actionable guidance for the case where a
// host can't do idmapped mounts and coi's automatic raw.idmap fallback did not
// recover (#678). Callers apply it only when the failure is the idmapping error.
func withDisableShiftHint(err error) error {
	return fmt.Errorf("%w -- this host's kernel can't set up idmapped (\"shift\") mounts and coi's "+
		"automatic raw.idmap fallback did not recover; set `[incus] disable_shift = true` in "+
		"~/.coi/config.toml (or a profile under ~/.coi/profiles) to use raw.idmap for the workspace mount instead", err)
}

// startRetryError decides what error a start-retry branch returns. A successful
// retry (nil) returns nil. When the retry also fails, a #678 idmapped-mount
// failure — identified from the ORIGINAL start error — gets the disable_shift
// hint; any other failure is returned unchanged. Shared by the ephemeral
// recreate-after-deletion and the unset-isolation branches so their hint
// routing can't drift (#716). Kept pure so the decision is unit-tested without
// the live-Incus retry paths.
func startRetryError(firstErr, retryErr error) error {
	if retryErr == nil {
		return nil
	}
	if isIdmapMountUnsupported(firstErr) {
		return withDisableShiftHint(retryErr)
	}
	return retryErr
}

// ContainerUsesRawIdmap reports whether the container already has raw.idmap set,
// i.e. its workspace UID mapping is on the non-shift path — either because the
// config asked for it (disable_shift, a host/code UID mismatch) or because
// fallbackShiftToRawIdmap healed it after a #678 start failure. The reuse path
// checks this so a session doesn't re-arm shift=true on a container that has
// already been established as unable to use it (#685).
func ContainerUsesRawIdmap(containerName string) bool {
	out, err := IncusOutput("config", "get", containerName, "raw.idmap")
	if err != nil {
		return false
	}
	return strings.TrimSpace(out) != ""
}

// startSettleTimeout and startSettleInterval bound the poll that checks whether
// a container came up despite an error from `incus start`. Variables so tests
// can shorten them.
var (
	startSettleTimeout  = 5 * time.Second
	startSettleInterval = 500 * time.Millisecond
)

// cameUpAnyway reports whether a container whose `incus start` returned an
// error is nevertheless up: RUNNING and able to run a command. The status alone
// is not proof. A start that aborts (e.g. a disk device whose source can't be
// mounted) leaves the container's LXC monitor answering state queries for a
// moment, so a poll landing in that window saw RUNNING and the failed start
// was taken for a soft forkstart error; the session then waited out the whole
// readiness window against a stopped container. Only called after a failed
// start, so the extra exec never slows a normal start.
func cameUpAnyway(containerName string) bool {
	if running, _ := ContainerRunning(containerName); !running {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return IncusExecQuietContext(ctx, "exec", containerName, "--", "true") == nil
}

// startWithIdmapRecovery is the start sequence shared by every non-ephemeral
// start path: start, poll, retry, and on a #678 idmapped-mount failure convert
// the shift mounts to raw.idmap and retry again. Returns nil once the container
// is running; otherwise the ORIGINAL start error, which is the useful diagnostic
// and what callers match on to decide whether a further fallback applies.
//
// On some hosts (nested containers, CI runners), forkstart exits non-zero even
// though the LXC process started successfully, so cameUpAnyway is polled for up
// to 5 s before deciding the container failed to start.
func startWithIdmapRecovery(containerName string) error {
	firstErr := startCapture(containerName)
	if firstErr == nil {
		return nil
	}
	if IsNetworkDeviceStartFailure(firstErr) {
		// A failed network device is not a soft forkstart error and no config
		// change fixes it: the caller's start-retry loop owns the retries, so
		// the settle poll and the unchanged retry here would only multiply them.
		return firstErr
	}
	// Poll: maybe it came up despite the forkstart error (soft error on some hosts).
	deadline := time.Now().Add(startSettleTimeout)
	for time.Now().Before(deadline) {
		time.Sleep(startSettleInterval)
		if cameUpAnyway(containerName) {
			return nil
		}
	}
	// Retry once unchanged: transient failures (incusd blip, slow storage)
	// recover here, before anything touches the container's configuration.
	if retryErr := startCapture(containerName); retryErr == nil {
		return nil
	}
	if cameUpAnyway(containerName) {
		return nil
	}

	// #678: a shift=true (idmapped) workspace mount the guest kernel can't do —
	// observed on some OrbStack kernels — fails the START. Convert the shift
	// mounts to raw.idmap (the same mapping a manual disable_shift produces) on
	// the stopped container and retry.
	if isIdmapMountUnsupported(firstErr) && fallbackShiftToRawIdmap(containerName) {
		fmt.Fprintf(os.Stderr, "Warning: this host can't do idmapped (shift) mounts; using raw.idmap for the workspace and retrying\n")
		if retryErr := startCapture(containerName); retryErr == nil {
			return nil
		}
		if cameUpAnyway(containerName) {
			return nil
		}
	}
	return firstErr
}

// StartWithIdmapFallback starts a container with only the #678 shift→raw.idmap
// recovery, for callers whose container never had security.idmap.isolated set:
// the non-isolated fresh-launch branch and `coi container start`. Those callers
// must not go through StartWithIsolationFallback, which would print a misleading
// "UID namespace isolation not available" warning — and unset a key that was
// never set — for any unrelated permanent failure.
func StartWithIdmapFallback(containerName string) error {
	firstErr := startWithIdmapRecovery(containerName)
	if firstErr == nil {
		return nil
	}
	// The raw.idmap conversion didn't recover: point at the escape hatch rather
	// than leave the user with the raw Incus error (#678).
	if isIdmapMountUnsupported(firstErr) {
		return withDisableShiftHint(firstErr)
	}
	return firstErr
}

// StartWithIsolationFallback starts a non-ephemeral container that may have
// security.idmap.isolated set, with automatic fallback if the host doesn't
// support it. Intended for non-ephemeral containers (setup.go path, run's
// persistent reuse) — stopped containers are not deleted, so unset+retry works.
//
// The idmapped-mount recovery in startWithIdmapRecovery runs first: that failure
// is a different code path, and unsetting isolation would not fix it.
//
// The isolation fallback is careful not to downgrade a container it didn't help:
//   - startWithIdmapRecovery's second attempt runs with isolation INTACT, so
//     transient failures recover without touching the security posture;
//   - the prior isolated state is captured, and restored if the post-unset
//     retry fails too — an unrelated permanent failure (corrupt rootfs, missing
//     mount source) must not leave a persistent container silently un-isolated
//     for every future session.
func StartWithIsolationFallback(containerName string) error {
	firstErr := startWithIdmapRecovery(containerName)
	if firstErr == nil {
		return nil
	}
	if IsNetworkDeviceStartFailure(firstErr) {
		// Unsetting isolation cannot fix a failed network device. Return the
		// raw incus error before the fallback print so the start-retry caller
		// can classify it and the container keeps its isolation.
		return firstErr
	}

	// Persistent failure — isolation may genuinely be unsupported. Surface the
	// original error so a non-isolation root cause isn't misattributed, capture
	// the prior flag state, then unset and retry.
	fmt.Fprintf(os.Stderr, "Container start failed: %v\n", firstErr)
	wasIsolated := false
	if out, err := IncusOutput("config", "get", containerName, "security.idmap.isolated"); err == nil {
		wasIsolated = strings.TrimSpace(out) == "true"
	}
	fmt.Fprintf(os.Stderr, "Warning: UID namespace isolation not available in this environment, disabling and retrying\n")
	_ = IncusExecQuiet("config", "unset", containerName, "security.idmap.isolated")
	if retryErr := startCapture(containerName); retryErr != nil {
		if cameUpAnyway(containerName) {
			return nil
		}
		// The fallback didn't help — the failure is not isolation-related.
		// Restore the container's isolation so the failed run leaves no trace.
		if wasIsolated {
			_ = IncusExecQuiet("config", "set", containerName, "security.idmap.isolated=true")
		}
		// If the root cause was an unsupported idmapped mount that the raw.idmap
		// fallback couldn't recover, point the user at the disable_shift escape
		// hatch instead of the raw Incus error (#678).
		if isIdmapMountUnsupported(firstErr) {
			return withDisableShiftHint(retryErr)
		}
		return retryErr
	}
	return nil
}

func startWithIsolationFallback(containerName string) error {
	return StartWithIsolationFallback(containerName)
}

// ManagedConfigKey marks a container that coi created with this key in place,
// so `coi top` knows a container without user.coi.workspace has no workspace
// rather than predating the key.
const ManagedConfigKey = "user.coi.managed"

// BaseImageConfigKey is the key where Incus records the fingerprint of the
// image an instance was created from.
const BaseImageConfigKey = "volatile.base_image"

// ImageAliasConfigKey records the image alias coi created the container from.
const ImageAliasConfigKey = "user.coi.image"

// MountSourcesConfigKey records, as a JSON object, the resolved host path of
// each [[mounts]] device when it was added, keyed by device name.
const MountSourcesConfigKey = "user.coi.mount_sources"

// LaunchContainer launches an ephemeral container on the given storage pool.
// An empty pool means "use Incus's default pool".
// Uses init+configure+start (not launch) so security flags are set before first boot.
func LaunchContainer(imageAlias, containerName, pool string) error {
	return LaunchContainerWithPreStart(imageAlias, containerName, pool, true, nil)
}

// LaunchContainerPersistent launches a non-ephemeral container on the given
// storage pool. An empty pool means "use Incus's default pool".
// Uses init+configure+start (not launch) so security flags are set before first boot.
func LaunchContainerPersistent(imageAlias, containerName, pool string) error {
	return LaunchContainerWithPreStart(imageAlias, containerName, pool, false, nil)
}

// LaunchContainerWithPreStart is LaunchContainer/LaunchContainerPersistent with
// an optional preStart hook that runs AFTER `incus init` (+ config flags) but
// BEFORE the container is started. It applies the DEFAULT hardening policy;
// callers that honor [container] docker / [security] reduce_kernel_surface use
// LaunchContainerWithPreStartPolicy instead. A nil preStart is a no-op.
func LaunchContainerWithPreStart(imageAlias, containerName, pool string, ephemeral bool, preStart func() error) error {
	return LaunchContainerWithPreStartPolicy(imageAlias, containerName, pool, ephemeral, preStart, DefaultHardeningPolicy())
}

// LaunchContainerWithPreStartPolicy is LaunchContainerWithPreStart with an
// explicit kernel-surface policy applied once at init (before first boot, as
// the seccomp profile requires). This is where start-time-only instance
// settings such as raw.idmap must be applied (issue #530): the run pipeline
// needs the workspace UID mapping set before first boot, and `incus launch`
// would start too early. A nil preStart is a no-op.
func LaunchContainerWithPreStartPolicy(imageAlias, containerName, pool string, ephemeral bool, preStart func() error, policy HardeningPolicy) error {
	return launchContainer(imageAlias, containerName, pool, ephemeral, preStart, policy, initOptions{})
}

// initOptions is what a launch sets at `incus init` besides the image, the
// name, the pool and the kernel-surface policy.
type initOptions struct {
	// config holds "key=value" pairs, each passed as `-c`.
	config []string
	// preBoot holds extra init flags (PreBootInitArgs) tried at creation.
	// Incus refuses the whole creation when it refuses one of them; the
	// container is then created without them.
	preBoot []string
	// preBootApplied, when set, is told whether the creation took preBoot,
	// before preStart runs, so preStart sets the same keys only when it did not.
	preBootApplied *bool
	// initSucceeded, when set, is told that `incus init` created the container,
	// before the checks and preStart run, and is reset to false before every
	// init: after a recreate it reports only whether THAT creation was made. A
	// caller that must delete only an instance this call created reads it
	// instead of guessing from `incus list` around the launch: a name Incus
	// already had fails init with "already exists", so initSucceeded stays
	// false and that container is left alone.
	initSucceeded *bool
	// preStartDone, when set, is told that a creation cleared its checks and
	// the preStart hook — a later failure is then the container's own start,
	// not a refused setup — and is reset to false at the start of every
	// creation: an ephemeral start that recreates the container must not
	// inherit the first creation's cleared state, or a refusal on the
	// recreated container would delete nothing.
	preStartDone *bool
	// startRetry, when set, runs the container's start (with its own
	// fallbacks) through it — e.g. an address-pool retry. nil = one start.
	startRetry func(containerName string, start func(string) error) error
}

// launchContainer is LaunchContainerWithPreStartPolicy that also applies opts
// at init.
func launchContainer(imageAlias, containerName, pool string, ephemeral bool, preStart func() error, policy HardeningPolicy, opts initOptions) error {
	if err := initAndConfigureContainer(imageAlias, containerName, pool, ephemeral, preStart, policy, opts); err != nil {
		return err
	}
	// Non-fatal: unset and retry at start time if the environment lacks subuid space.
	// Its own call, not an `incus init -c`: Incus checks the subuid space when
	// the key is written, and that failure must not abort the creation. After
	// preStart, so the isolation-free recreate path shares initAndConfigureContainer.
	_ = IsolateUIDNamespace(containerName)
	start := startWithIsolationFallback
	if ephemeral {
		start = func(string) error {
			return startEphemeralWithFallbacks(imageAlias, containerName, pool, preStart, policy, opts)
		}
	}
	if opts.startRetry != nil {
		return opts.startRetry(containerName, start)
	}
	return start(containerName)
}

// startEphemeralWithFallbacks starts a freshly created ephemeral container and
// runs its own recovery when the start fails: recreate after Incus deleted the
// container, the #678 raw.idmap conversion, and the isolation unset.
func startEphemeralWithFallbacks(imageAlias, containerName, pool string, preStart func() error, policy HardeningPolicy, opts initOptions) error {
	firstErr := startCapture(containerName)
	if firstErr == nil {
		return nil
	}
	if IsNetworkDeviceStartFailure(firstErr) {
		// Neither a recreate nor unsetting isolation can fix a failed network
		// device. Return the raw incus error before the settle poll so the
		// start-retry caller can classify it and the container keeps its
		// isolation.
		return firstErr
	}
	// Start failed. Poll briefly to distinguish a soft forkstart error (container
	// comes up anyway) from Incus async cleanup (ephemeral container gets deleted).
	deadline := time.Now().Add(startSettleTimeout)
	for time.Now().Before(deadline) {
		time.Sleep(startSettleInterval)
		if cameUpAnyway(containerName) {
			return nil // soft forkstart error; container is up
		}
		// Check for deletion: stopped ephemeral containers are deleted by Incus.
		_, listed, err := ListedStatus(containerName)
		if err == nil && !listed {
			// Incus deleted the ephemeral container after the start failure.
			// Recreate + start fresh (preStart re-runs so raw.idmap is re-applied);
			// initConfigureAndStart does not set security.idmap.isolated, so the
			// retry drops isolation. State that neutrally rather than asserting
			// isolation was unsupported — the recreate *succeeding* is what would
			// prove that, and an idmapped-mount failure (#678) is a different
			// class entirely (#716).
			fmt.Fprintf(os.Stderr, "Warning: container start failed; recreating without UID namespace isolation and retrying\n")
			recreateErr := initConfigureAndStart(imageAlias, containerName, pool, true, preStart, policy, opts)
			// The recreate's start (a plain `incus start`) can soft-fail —
			// forkstart exits non-zero though the container came up — on the same
			// nested/CI hosts the initial start does; treat a running container as
			// success before reporting failure, matching the other retry branches.
			if recreateErr != nil {
				if cameUpAnyway(containerName) {
					return nil
				}
			}
			return startRetryError(firstErr, recreateErr)
		}
	}

	// #678: an idmapped ("shift") workspace mount the guest kernel can't do fails
	// the start and leaves the ephemeral container stopped (not deleted). Convert
	// its shift mounts to raw.idmap and retry — the isolation unset below can't fix
	// this, it's a different code path.
	if isIdmapMountUnsupported(firstErr) && fallbackShiftToRawIdmap(containerName) {
		fmt.Fprintf(os.Stderr, "Warning: this host can't do idmapped (shift) mounts; using raw.idmap for the workspace and retrying\n")
		if retryErr := startCapture(containerName); retryErr == nil {
			return nil
		}
		if cameUpAnyway(containerName) {
			return nil
		}
	}

	// Container exists but didn't start; unset isolation and retry.
	fmt.Fprintf(os.Stderr, "Warning: UID namespace isolation not supported in this environment, retrying\n")
	_ = IncusExecQuiet("config", "unset", containerName, "security.idmap.isolated")
	if retryErr := startCapture(containerName); retryErr != nil {
		if cameUpAnyway(containerName) {
			return nil
		}
		return startRetryError(firstErr, retryErr)
	}
	return nil
}

// OnContainerCreated is the creation hook: when set, it is called once for
// every newly created container, right after `incus init` succeeds, with the
// image alias it was created from. The network package registers a hook
// there to record the fresh container's user-hosts state; that package
// imports this one, so this one cannot call it directly. A package-level
// hook (rather than a caller-set field) is what keeps the one registration
// complete: creation funnels through initAndConfigureContainer from launch
// paths in several packages, and a field the callers must set would have to
// be wired at every one of them. Best-effort: a nil or failing hook must not
// fail a launch; the consumer degrades to one extra reconcile.
var OnContainerCreated func(containerName, imageAlias string)

// InitArgs builds the `incus init` argv for a new container: the image alias
// and container name, the optional ephemeral flag and storage pool, the
// managed and image-alias keys, the caller's `key=value` config pairs (each
// passed as `-c`), and the kernel-surface policy tail.
func InitArgs(imageAlias, containerName, pool string, ephemeral bool, config []string, policy HardeningPolicy) []string {
	args := []string{"init", imageAlias, containerName}
	if ephemeral {
		args = append(args, "--ephemeral")
	}
	if pool != "" {
		args = append(args, "-s", pool)
	}
	args = append(args, "-c", ManagedConfigKey+"=true", "-c", ImageAliasConfigKey+"="+imageAlias)
	for _, kv := range config {
		args = append(args, "-c", kv)
	}
	return append(args, InitConfigArgs(policy)...)
}

// initAndConfigureContainer creates a container, applies the kernel-surface
// policy and other required config flags, and runs the optional preStart hook
// (used for start-time-only settings like raw.idmap) before the caller starts
// the container. The policy is applied once here, before first boot, so no
// caller needs to patch it on afterward.
func initAndConfigureContainer(imageAlias, containerName, pool string, ephemeral bool, preStart func() error, policy HardeningPolicy, opts initOptions) error {
	// Each creation judges itself: an ephemeral start that recreates the
	// container after Incus deleted a failed one must not inherit the first
	// creation's flags — a recreate whose init fails must not leave "created"
	// set (a delete would then hit whoever took the name), and one whose
	// checks or preStart hook fail must not inherit "pre-start cleared".
	if opts.initSucceeded != nil {
		*opts.initSucceeded = false
	}
	if opts.preStartDone != nil {
		*opts.preStartDone = false
	}
	args := InitArgs(imageAlias, containerName, pool, ephemeral, opts.config, policy)
	// A refused preBoot key creates nothing: retry the plain creation, which
	// reports a real failure, and let preStart set the keys one by one.
	applied := len(opts.preBoot) > 0 &&
		IncusExecQuiet(append(append([]string{}, args...), opts.preBoot...)...) == nil
	if opts.preBootApplied != nil {
		*opts.preBootApplied = applied
	}
	if !applied {
		if err := IncusExec(args...); err != nil {
			return err
		}
	}
	// `incus init` created the instance: from here a failure is a refused check
	// or a failed start, not a name that already existed. A caller that deletes
	// only what this call made reads this instead of an `incus list` guess.
	if opts.initSucceeded != nil {
		*opts.initSucceeded = true
	}
	if OnContainerCreated != nil {
		OnContainerCreated(containerName, imageAlias)
	}
	// Fail closed BEFORE first boot when an attached Incus profile pins a key
	// the policy needs unset (e.g. security.nesting=true from a Docker-in-Incus
	// default profile): the instance-local unset above cannot override it, and
	// booting anyway would silently defeat the requested hardening. Free for
	// the default (docker-on) policy — no reads are performed.
	if err := VerifyKernelSurfacePolicy(containerName, policy); err != nil {
		return err
	}
	if err := CheckNotPrivileged(containerName); err != nil {
		return err
	}
	if preStart != nil {
		if err := preStart(); err != nil {
			return err
		}
	}
	// The creation cleared its checks and hook: from here a failure is the
	// container's own start, not a refused setup.
	if opts.preStartDone != nil {
		*opts.preStartDone = true
	}
	return nil
}

// initConfigureAndStart creates, configures, and starts a container without
// security.idmap.isolated — used as the isolation-unsupported fallback path.
func initConfigureAndStart(imageAlias, containerName, pool string, ephemeral bool, preStart func() error, policy HardeningPolicy, opts initOptions) error {
	if err := initAndConfigureContainer(imageAlias, containerName, pool, ephemeral, preStart, policy, opts); err != nil {
		return err
	}
	return IncusExec("start", containerName)
}

// guestAPIDisabled keeps the Incus guest API (/dev/incus) out of the
// container. The guest API exposes host source paths in the device topology,
// leaking the host username and workspace layout (see FLAWS.md Finding 3).
// Coi communicates with containers via the host admin socket and does not
// need the guest API.
const guestAPIDisabled = "security.guestapi=false"

// InitConfigArgs returns the `incus init` flags (`-c key=value` each) that
// give a NEW container the kernel-surface policy and the disabled guest API
// at creation. A key the policy unsets is left out: a fresh instance has no
// instance-local value to clear.
func InitConfigArgs(p HardeningPolicy) []string {
	var args []string
	for _, kv := range append(hardeningConfigArgs(p), guestAPIDisabled) {
		if !strings.HasSuffix(kv, "=") {
			args = append(args, "-c", kv)
		}
	}
	return args
}

// IsolateUIDNamespace enables UID/GID namespace isolation for the container.
// When multiple containers run simultaneously, each gets a unique, non-overlapping
// slice of the host UID/GID space. Without this flag all unprivileged containers
// share the same host-side UID range (typically 100000–165535), so a file
// written by one container as host UID 100000 is readable by another container
// whose UID 0 maps to the same host UID. This must be set before the container
// starts — changing it on a running container has no effect.
func IsolateUIDNamespace(containerName string) error {
	return IncusExec("config", "set", containerName, "security.idmap.isolated=true")
}

// EnableNICSecurity hardens the container's primary bridge NIC (eth0) against
// network-isolation bypass. It MUST be applied before the container's first boot
// — Incus wires the bridge-port filters when the NIC is brought up.
//
// Coi's egress allowlist is enforced by host nftables rules that match the
// container's source IP (`ip saddr <containerIP>`) in a chain whose default
// policy is accept. Without anti-spoofing, in-container root (which holds
// CAP_NET_ADMIN over its own netns) can add a second source IP or spoof its
// MAC so packets miss every saddr-keyed rule and fall through to the accept
// policy. This sets, on eth0:
//
//   - security.ipv4_filtering=true : the bridge drops any packet whose source IP
//     is not the container's DHCP-leased address (defeats source-IP spoofing).
//   - security.mac_filtering=true  : same for the source MAC (implied by
//     ipv4_filtering but set explicitly for clarity/robustness).
//   - security.port_isolation=true : the bridge blocks this port from talking to
//     OTHER ports on the same bridge (sibling Coi containers), preventing L2
//     lateral movement that the routed-path nft rules never observe.
//
// eth0 is inherited from the default profile, so it is first overridden onto the
// instance (Incus refuses `config device set` on a profile-supplied device).
// Returns an error if any key cannot be set. Restricted/allowlist callers
// abort on it; open mode degrades to a warning.
func EnableNICSecurity(containerName string) error {
	keys := make([]string, len(nicSecurityKeys))
	for i, k := range nicSecurityKeys {
		keys[i] = k + "=true"
	}
	// A separate call, not an `incus init -d eth0,...` override
	// (PreBootInitArgs): a key Incus rejects (e.g. on a macvlan NIC) aborts
	// the creation, but in open mode this hardening is non-fatal. Materialize
	// the profile NIC at the instance level with the keys set, in one call.
	// On failure (e.g. a persistent container that was already
	// overridden reports "already exists"), fall back to a plain override,
	// ignored on failure, and set the keys on the instance device: that
	// `config device set` surfaces any real problem.
	const nic = nicSecurityDevice
	if IncusExecQuiet(append([]string{"config", "device", "override", containerName, nic}, keys...)...) == nil {
		return nil
	}
	_ = IncusExecQuiet("config", "device", "override", containerName, nic)
	if err := IncusExec(append([]string{"config", "device", "set", containerName, nic}, keys...)...); err != nil {
		return fmt.Errorf("failed to set %s on %s: %w", strings.Join(keys, " "), nic, err)
	}
	return nil
}

// nicSecurityDevice and nicSecurityKeys are the NIC and the keys
// EnableNICSecurity sets.
const nicSecurityDevice = "eth0"

var nicSecurityKeys = []string{
	"security.ipv4_filtering",
	"security.mac_filtering",
	"security.port_isolation",
}

// ReconcileNICSecurity brings a STOPPED reused container's eth0 to the keys
// EnableNICSecurity sets at creation. A persistent container created by an
// older coi, or one where the creation-time hardening failed, lacks them, and
// in-container root can then send from a second source IP that no saddr-keyed
// nft rule matches. Reads the expanded devices (a profile-inherited eth0 counts)
// and writes only when a key is not effective. Returns whether it wrote, and an
// error when the keys cannot be set or are still not effective after the
// write.
func ReconcileNICSecurity(containerName string) (changed bool, err error) {
	missing, err := MissingNICSecurityKeys(containerName)
	if err != nil {
		return false, err
	}
	if len(missing) == 0 {
		return false, nil
	}
	if err := EnableNICSecurity(containerName); err != nil {
		return false, err
	}
	if missing, err = MissingNICSecurityKeys(containerName); err != nil {
		return true, err
	}
	if len(missing) > 0 {
		return true, fmt.Errorf("%s on %s not in effect after setting them", strings.Join(missing, ", "), nicSecurityDevice)
	}
	return true, nil
}

// MissingNICSecurityKeys lists the anti-spoofing keys that are not true on the
// container's expanded eth0. A container without eth0 is an error: the
// anti-spoofing cannot be checked.
func MissingNICSecurityKeys(containerName string) ([]string, error) {
	devices, err := instanceDevices(containerName, true)
	if err != nil {
		return nil, fmt.Errorf("read devices of %s: %w", containerName, err)
	}
	nic, ok := devices[nicSecurityDevice]
	if !ok {
		return nil, fmt.Errorf("%s has no %s device", containerName, nicSecurityDevice)
	}
	var missing []string
	for _, k := range nicSecurityKeys {
		if !incusTruthy(nic[k]) {
			missing = append(missing, k)
		}
	}
	return missing, nil
}

// nicEgressKey is the Incus NIC key that polices the traffic LEAVING the
// instance. Incus installs it as a tc ingress policer on the host side of the
// NIC (the veth) at every start and on a live update, so in-instance root
// cannot remove it.
const nicEgressKey = "limits.egress"

// nicLimitsMaxKey is the Incus NIC key that sets both directions at once. Incus
// copies it over limits.egress when it installs the policer, so with it set
// the effective cap is limits.max whatever limits.egress reads back.
const nicLimitsMaxKey = "limits.max"

func nicLimitsMaxError(containerName, limitsMax, rate string) error {
	return fmt.Errorf("%s on %s of %s is %q and takes precedence over %s, so the configured egress %q would not be the cap in effect; remove limits.max from eth0 (the instance or its Incus profile) or leave [limits.network] egress unset",
		nicLimitsMaxKey, nicSecurityDevice, containerName, limitsMax, nicEgressKey, rate)
}

// EgressCap is a configured [limits.network] egress: the rate ("" = no cap)
// and whether it came from an untrusted source (a project config or profile).
// A project's rate must not lift a tighter cap the user set in Incus itself;
// a trusted rate replaces it.
type EgressCap struct {
	Rate        string
	FromProject bool
}

// NICEgressConflict returns an error when the configured cap c cannot take
// effect on the instance, before anything is written: a limits.max on eth0
// overrides limits.egress, and an untrusted rate looser than (or not
// comparable with) a tighter cap the user set in Incus. nil when no cap is
// configured: coi leaves limits.max and the user's cap alone.
func NICEgressConflict(containerName string, c EgressCap) error {
	if c.Rate == "" {
		return nil
	}
	st, err := readEgressState(containerName)
	if err != nil {
		return err
	}
	return st.conflict(containerName, c)
}

func (s egressState) conflict(containerName string, c EgressCap) error {
	if s.max != "" {
		return nicLimitsMaxError(containerName, s.max, c.Rate)
	}
	if !c.FromProject {
		return nil
	}
	// The cap coi did not set: the one it replaced while it owns the cap, the
	// one in effect otherwise.
	userCap := s.current
	if s.owned() {
		userCap = s.before
	}
	if userCap == "" {
		return nil
	}
	want, err := incusRateBits(userCap)
	if err == nil {
		var have uint64
		if have, err = incusRateBits(c.Rate); err == nil && have <= want {
			return nil
		}
	}
	msg := fmt.Sprintf("the project's limits.network.egress %q would lift the %s %q set in Incus on %s of %s", c.Rate, nicEgressKey, userCap, nicSecurityDevice, containerName)
	if err != nil {
		msg += " (coi cannot compare them: " + err.Error() + ")"
	}
	return &projectEgressError{msg + "; a project config may only lower a cap. Set the rate in ~/.coi/config.toml if it is intended, or remove the cap in Incus"}
}

// projectEgressError is NICEgressConflict's refusal of an untrusted rate that
// would lift a cap the user set in Incus. Its remedy is in the message: a
// caller must not add one that tells the user to raise that cap.
type projectEgressError struct{ msg string }

func (e *projectEgressError) Error() string { return e.msg }

// IsProjectEgressConflict reports whether err is that refusal.
func IsProjectEgressConflict(err error) bool {
	var pe *projectEgressError
	return errors.As(err, &pe)
}

// incusRateBits parses a limits.egress the way Incus does (units.ParseBitSizeString):
// an integer with no suffix or one of bit, kbit, Mbit, Gbit, Tbit, Pbit, Ebit
// (powers of 1000) or Kibit, Mibit, Gibit, Tibit, Pibit, Eibit (powers of
// 1024), case-sensitive, no sign, space or decimal point.
func incusRateBits(v string) (uint64, error) {
	i := 0
	for i < len(v) && v[i] >= '0' && v[i] <= '9' {
		i++
	}
	if i == 0 {
		return 0, fmt.Errorf("unparseable %s %q", nicEgressKey, v)
	}
	n, err := strconv.ParseUint(v[:i], 10, 63)
	if err != nil {
		return 0, fmt.Errorf("unparseable %s %q", nicEgressKey, v)
	}
	mult, ok := map[string]uint64{
		"": 1, "bit": 1,
		"kbit": 1e3, "Mbit": 1e6, "Gbit": 1e9, "Tbit": 1e12, "Pbit": 1e15, "Ebit": 1e18,
		"Kibit": 1 << 10, "Mibit": 1 << 20, "Gibit": 1 << 30, "Tibit": 1 << 40, "Pibit": 1 << 50, "Eibit": 1 << 60,
	}[v[i:]]
	if !ok {
		return 0, fmt.Errorf("unsupported suffix in %s %q", nicEgressKey, v)
	}
	hi, lo := bits.Mul64(n, mult)
	if hi != 0 || lo > 1<<63-1 {
		return 0, fmt.Errorf("%s %q is too large", nicEgressKey, v)
	}
	return lo, nil
}

// EgressCapKey records the limits.egress rate coi set on the instance's eth0.
// EgressBeforeKey records the limits.egress that was in effect before coi
// first replaced it (absent when there was none). They are instance config,
// which the guest cannot write, and they tell a cap coi set from one the
// operator set on the instance or in a profile.
const (
	EgressCapKey    = "user.coi.egress"
	EgressBeforeKey = "user.coi.egress_before"
)

// egressState is the expanded eth0 limits.egress of an instance and what coi
// recorded about it.
type egressState struct {
	current   string // expanded eth0 limits.egress, "" = none
	max       string // expanded eth0 limits.max, "" = none
	recorded  string // EgressCapKey, "" = coi never set a cap
	before    string // EgressBeforeKey
	hasBefore bool
}

// owned reports whether the cap in effect is the one coi set: recorded and
// unchanged since.
func (s egressState) owned() bool { return s.recorded != "" && s.recorded == s.current }

func readEgressState(containerName string) (egressState, error) {
	cfg, devices, err := expandedConfigAndDevices(containerName)
	if err != nil {
		return egressState{}, fmt.Errorf("read config of %s: %w", containerName, err)
	}
	st := egressState{
		current:  strings.TrimSpace(devices[nicSecurityDevice][nicEgressKey]),
		max:      strings.TrimSpace(devices[nicSecurityDevice][nicLimitsMaxKey]),
		recorded: strings.TrimSpace(cfg[EgressCapKey]),
	}
	before, ok := cfg[EgressBeforeKey]
	st.before, st.hasBefore = strings.TrimSpace(before), ok && strings.TrimSpace(before) != ""
	return st, nil
}

// NICEgressLimit returns the limits.egress of the instance's expanded eth0
// ("" = none). An instance without eth0 has no cap: "" too, so a launch with
// no cap configured does not depend on the NIC's name; a cap that is
// configured fails at the set, which cannot find the device.
func NICEgressLimit(containerName string) (string, error) {
	devices, err := instanceDevices(containerName, true)
	if err != nil {
		return "", fmt.Errorf("read devices of %s: %w", containerName, err)
	}
	return devices[nicSecurityDevice][nicEgressKey], nil
}

// NICEgressLimitOwnedByCoi reports whether the instance's eth0 limits.egress is
// a cap coi set (recorded on the instance and unchanged since). A cap the
// operator set on the instance or in a profile is not.
func NICEgressLimitOwnedByCoi(containerName string) (bool, error) {
	st, err := readEgressState(containerName)
	if err != nil {
		return false, err
	}
	return st.owned(), nil
}

// SetNICEgressLimit applies the configured [limits.network] egress rate to the
// instance's eth0 limits.egress and verifies the EXPANDED device afterwards,
// so a profile-inherited value that the instance-level write does not replace
// is an error, not a silent cap different from the configured one.
//
// rate != "": makes limits.egress equal rate; it writes nothing when that is
// already in effect. Before it replaces a cap it did not set, coi records
// that cap (EgressBeforeKey) and its own rate (EgressCapKey), first, so a
// failing record fails the command before the device is touched.
//
// rate == "": coi removes only a cap it set. It puts back the cap that was in
// effect before (none = unset) and clears its records. A cap coi never set,
// on the instance or from a profile, is left alone, and so is one changed by
// hand since coi set it (only the records are cleared).
//
// A rate from an untrusted source (c.FromProject) never replaces a tighter cap
// the user set in Incus: see NICEgressConflict. Nothing is written then.
//
// eth0 comes from the profile, so it is first overridden onto the instance
// (Incus refuses `config device set` on a profile-supplied device).
func SetNICEgressLimit(containerName string, c EgressCap) error {
	st, err := readEgressState(containerName)
	if err != nil {
		return err
	}
	ctx := context.Background()
	rate := c.Rate
	if rate == "" {
		return releaseNICEgressLimit(ctx, containerName, st)
	}
	if err := st.conflict(containerName, c); err != nil {
		return err
	}
	if st.current == rate {
		return nil
	}
	if !st.owned() {
		if st.current == "" {
			err = ConfigUnsetIfSet(ctx, containerName, EgressBeforeKey)
		} else {
			err = ConfigSet(ctx, containerName, EgressBeforeKey, st.current)
		}
		if err != nil {
			return fmt.Errorf("failed to record the previous %s of %s: %w", nicEgressKey, containerName, err)
		}
	}
	if err := ConfigSet(ctx, containerName, EgressCapKey, rate); err != nil {
		return fmt.Errorf("failed to record %s=%q on %s: %w", EgressCapKey, rate, containerName, err)
	}
	return writeNICEgressLimit(containerName, rate)
}

// releaseNICEgressLimit is SetNICEgressLimit with no cap configured.
func releaseNICEgressLimit(ctx context.Context, containerName string, st egressState) error {
	if st.recorded == "" {
		return nil
	}
	if st.owned() {
		if err := writeNICEgressLimit(containerName, st.before); err != nil {
			return err
		}
	}
	if err := ConfigUnset(ctx, containerName, EgressCapKey); err != nil {
		return fmt.Errorf("failed to clear %s on %s: %w", EgressCapKey, containerName, err)
	}
	if st.hasBefore {
		if err := ConfigUnset(ctx, containerName, EgressBeforeKey); err != nil {
			return fmt.Errorf("failed to clear %s on %s: %w", EgressBeforeKey, containerName, err)
		}
	}
	return nil
}

// writeNICEgressLimit sets (rate != "") or unsets the device key and verifies
// the expanded value equals rate.
func writeNICEgressLimit(containerName, rate string) error {
	// An override of an already overridden device fails with "already exists":
	// harmless, the set below reports any real problem.
	_ = IncusExecQuiet("config", "device", "override", containerName, nicSecurityDevice)
	var err error
	if rate == "" {
		err = IncusExecQuiet("config", "device", "unset", containerName, nicSecurityDevice, nicEgressKey)
	} else {
		err = IncusExecQuiet("config", "device", "set", containerName, nicSecurityDevice, nicEgressKey+"="+rate)
	}
	if err != nil {
		return fmt.Errorf("failed to set %s=%q on %s of %s: %w", nicEgressKey, rate, nicSecurityDevice, containerName, err)
	}
	got, err := NICEgressLimit(containerName)
	if err != nil {
		return err
	}
	if got != rate {
		return fmt.Errorf("%s on %s of %s is %q after setting it to %q", nicEgressKey, nicSecurityDevice, containerName, got, rate)
	}
	return nil
}

// DisableIPv6AtBoot disables IPv6 inside the container from the kernel's first
// instant by setting the disable_ipv6 sysctls as Incus config before boot. This
// closes the IPv6 egress window that otherwise exists between container start and
// the host-side IPv6 nft drop being installed by the network manager.
//
// It is defence-in-depth only: in-container root can re-enable IPv6 at runtime,
// which is why the host-side ip6 drop (network.ApplyIPv6BlockForContainer) is the
// actual enforced boundary. Must be set before first boot. Non-fatal: a
// rejected key must not abort the creation, so a creation that PreBootInitArgs
// fails falls back to this call.
func DisableIPv6AtBoot(containerName string) error {
	return IncusExec(append([]string{"config", "set", containerName}, ipv6DisableKeys...)...)
}

// ipv6DisableKeys are the sysctls DisableIPv6AtBoot sets.
var ipv6DisableKeys = []string{
	"linux.sysctl.net.ipv6.conf.all.disable_ipv6=1",
	"linux.sysctl.net.ipv6.conf.default.disable_ipv6=1",
}

// PreBootInitArgs returns the `incus init` flags that set, at creation, what
// EnableNICSecurity and DisableIPv6AtBoot set before the first boot: the eth0
// anti-spoofing keys (as an override of the profile's eth0) and the IPv6
// sysctls. Incus refuses the whole creation when it refuses one of them.
func PreBootInitArgs() []string {
	var args []string
	for _, k := range nicSecurityKeys {
		args = append(args, "-d", nicSecurityDevice+","+k+"=true")
	}
	for _, kv := range ipv6DisableKeys {
		args = append(args, "-c", kv)
	}
	return args
}

// networkdConfigFilename is the on-disk name of the coi networkd config. The
// 05- prefix must sort before netplan's generated 10-netplan-eth0.network so
// systemd-networkd prefers this one (both live in the search path; only the
// first-sorting match per link is applied).
const networkdConfigFilename = "05-coi-ipv4-only.network"

// networkdIPv4OnlyConfig manages eth0 as IPv4-only. Because networkd applies only
// the first-matching .network per link (no merge), this fully supersedes netplan's
// generated eth0 config — so it re-requests the DHCP-supplied MTU (UseMTU) and
// search domains (UseDomains), which networkd would otherwise default to off,
// to avoid silently dropping them relative to netplan (PMTU black-holing / broken
// short-name DNS on overlay bridges).
const networkdIPv4OnlyConfig = `# Installed by coi in restricted/allowlist mode (issue #548).
# coi disables IPv6 in the container; without this, systemd-networkd keeps
# failing to add the IPv6 link-local address, the link never leaves the
# "configuring" state, and systemd-networkd-wait-online (hence
# network-online.target and everything ordered after it, e.g. docker.service)
# hangs forever. Declaring eth0 IPv4-only lets the link reach "configured".
[Match]
Name=eth0

[Network]
DHCP=ipv4
LinkLocalAddressing=no
IPv6AcceptRA=no

[DHCPv4]
UseMTU=true
UseDomains=yes

[Link]
RequiredFamilyForOnline=ipv4
`

// ConfigureNetworkdIPv4Only writes a high-priority networkd config that manages
// eth0 as IPv4-only, so the link reaches "configured" even though coi disables
// IPv6 (issue #548). It MUST be pushed before the container starts (networkd
// reads it on first boot) — callers invoke it from their pre-start hook. Only
// meaningful in restricted/allowlist mode, where coi disables IPv6; in open mode
// IPv6 is left working and this is not applied.
func ConfigureNetworkdIPv4Only(containerName string) error {
	tmp, err := os.CreateTemp("", "coi-networkd-*.network")
	if err != nil {
		return fmt.Errorf("create temp networkd config: %w", err)
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.WriteString(networkdIPv4OnlyConfig); err != nil {
		tmp.Close()
		return fmt.Errorf("write temp networkd config: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp networkd config: %w", err)
	}
	dest := containerName + "/etc/systemd/network/" + networkdConfigFilename
	if err := IncusExec("file", "push", "--create-dirs", "--uid", "0", "--gid", "0", "--mode=0644", tmp.Name(), dest); err != nil {
		return fmt.Errorf("push networkd config to %s: %w", dest, err)
	}
	return nil
}

// StopContainer stops a container
func StopContainer(containerName string) error {
	return incusExecClassified("stop", containerName, "--force")
}

// StopContainerQuiet stops a container while CAPTURING the incus subprocess
// output instead of streaming it to os.Stdout/os.Stderr. It is the
// terminal-safe stop primitive for code that may run while a session is
// interactively attached (the runtime-limit watchdog, the threat responder):
// there the process's os.Stdout/os.Stderr are the user's terminal, so the
// streaming Manager.Stop/StopContainer would corrupt the TUI (issue #372).
// The captured stdout is returned, and on failure the *ExitError carries the
// subprocess stderr, so the caller can route both to the session log.
func StopContainerQuiet(ctx context.Context, containerName string, force bool) (string, error) {
	return IncusOutputContext(ctx, stopArgs(ctx, containerName, force)...)
}

// stopArgs returns the `incus stop` arguments. A graceful stop resumes a
// frozen container first, which would show a secret_paths file that the host
// replaced meanwhile, so one with secret masks is stopped by force.
func stopArgs(ctx context.Context, containerName string, force bool) []string {
	if !force && HasSecretMasks(containerName) {
		status, listed, err := ListedStatusContext(ctx, containerName)
		force = err == nil && listed && StatusIsFrozen(status)
	}
	if force {
		return []string{"stop", containerName, "--force"}
	}
	return []string{"stop", containerName}
}

// SecretMaskDevicePrefix starts the names of the devices that hide the
// secret_paths files.
const SecretMaskDevicePrefix = "mask-"

// HasSecretMasks reports whether the container has secret mask devices. A
// container whose devices cannot be read counts as having some.
func HasSecretMasks(containerName string) bool {
	disks, err := NewManager(containerName).DiskDevices()
	if err != nil {
		return true
	}
	for name := range disks {
		if strings.HasPrefix(name, SecretMaskDevicePrefix) {
			return true
		}
	}
	return false
}

// RestartContainer force-restarts a container through Incus' restart, never
// stop+start: a coi run or launch --ephemeral container is deleted when it
// stops, and Incus' restart keeps one alive across the restart (it clears
// the ephemeral flag, restarts, and sets it back — Incus 6.1 and 7.0.2).
// On an error that is not a network-device start failure, the container may
// still have come up: some hosts report a soft start error, so it is polled
// like a failed start before the error is returned.
func RestartContainer(containerName string) error {
	err := IncusExecQuiet("restart", containerName, "--force")
	if err == nil || IsNetworkDeviceStartFailure(err) {
		return err
	}
	deadline := time.Now().Add(startSettleTimeout)
	for time.Now().Before(deadline) {
		time.Sleep(startSettleInterval)
		if cameUpAnyway(containerName) {
			return nil
		}
	}
	return err
}

// DeleteContainer deletes a container forcefully
func DeleteContainer(containerName string) error {
	return IncusExecQuiet("delete", containerName, "--force")
}

// ContainerRunning checks if a container is running. It asks Incus for the
// name and status columns only (CSV): `--format=json` makes the daemon fetch
// the full instance state (disk usage, network counters, processes), which
// was a measurable part of every launch and exit for a yes/no answer.
func ContainerRunning(containerName string) (bool, error) {
	status, listed, err := ListedStatus(containerName)
	return listed && StatusIsRunning(status), err
}

// ContainerStopped reports whether Incus positively lists the container as
// stopped, or no longer lists it. Not the inverse of ContainerRunning: during
// a guest poweroff Incus answers Stopping or Error (unresponsive LXC
// monitor) and then Running again while its stop hook runs.
func ContainerStopped(containerName string) (bool, error) {
	status, listed, err := ListedStatus(containerName)
	if err != nil {
		return false, err
	}
	return !listed || StatusIsStopped(status), nil
}

// ListedStatus returns the container's Incus status and whether Incus lists
// the container at all. Incus matches the list name filter as a
// case-insensitive regex, so the listed names are compared with the queried
// one.
func ListedStatus(containerName string) (status string, listed bool, err error) {
	return ListedStatusContext(context.Background(), containerName)
}

// ListedStatusContext is ListedStatus bounded by ctx.
func ListedStatusContext(ctx context.Context, containerName string) (status string, listed bool, err error) {
	statuses, err := ListContainerStatusesKeyContext(ctx, "^"+regexp.QuoteMeta(containerName)+"$", "")
	if err != nil {
		return "", false, err
	}
	for _, c := range statuses {
		if c.Name == containerName {
			return c.Status, true, nil
		}
	}
	return "", false, nil
}

// PublishContainer publishes a container as an image and deletes it. A
// running container is stopped first. An ephemeral one is kept through that
// stop, and stays when the publish fails. When only the delete fails, the
// fingerprint is returned with the error.
func PublishContainer(containerName, aliasName, description, compression string) (string, error) {
	// Stop container if running (ignore error if already stopped)
	running, _ := ContainerRunning(containerName)
	ephemeral := false
	if running {
		var err error
		if ephemeral, err = isEphemeral(context.Background(), containerName); err != nil {
			return "", err
		}
		if ephemeral {
			err = stopKeepingEphemeral(containerName)
		} else {
			err = StopContainer(containerName)
		}
		if err != nil {
			return "", err
		}
	}

	fingerprint, err := publishStopped(containerName, aliasName, description, compression)
	if err != nil {
		if ephemeral {
			err = keptContainerError(containerName, err)
		}
		return "", err
	}

	// Not DeleteContainer: its --force would also delete a container that a
	// new session reused and started while the publish ran.
	if err := IncusExecQuiet("delete", containerName); err != nil {
		return fingerprint, fmt.Errorf("image %s was published (fingerprint %s), but container %s was not deleted: %w", aliasName, fingerprint, containerName, err)
	}

	return fingerprint, nil
}

// stopKeepingEphemeral stops a running ephemeral container without losing
// it. Two parties delete it on a stop: Incus, unless the ephemeral property
// is cleared, and the `coi run` that owns it, unless it is marked persistent
// (see IsPersistent). A container still running after a failure gets both
// back.
func stopKeepingEphemeral(containerName string) error {
	ctx := context.Background()
	mark, err := ConfigGetUncached(ctx, containerName, persistentConfigKey)
	if err != nil {
		return err
	}
	if err = setPersistentMark(ctx, containerName, "true"); err == nil {
		if err = ClearEphemeral(ctx, containerName); err == nil {
			err = StopContainer(containerName)
		}
	}
	if err == nil {
		return nil
	}
	if running, rErr := ContainerRunning(containerName); rErr == nil && running &&
		setEphemeral(ctx, containerName, true) == nil &&
		setPersistentMark(ctx, containerName, mark) == nil {
		return err
	}
	ephemeral, eErr := isEphemeral(ctx, containerName)
	switch {
	case eErr == nil && !ephemeral:
		return keptContainerError(containerName, err)
	case errors.Is(eErr, ErrContainerNotFound):
		return err
	}
	return fmt.Errorf("%w\ncontainer %s may be marked persistent now, but Incus may still delete it when it stops: run 'coi persist %s' to keep it", err, containerName, containerName)
}

// keptContainerError adds to err that an ephemeral container is now kept and
// how to go on. A container that is already gone is not reported kept.
func keptContainerError(containerName string, err error) error {
	if errors.Is(err, ErrContainerNotFound) {
		return err
	}
	return fmt.Errorf("%w\ncontainer %s is no longer ephemeral and is kept: publish it again, or delete it with 'coi container delete --force %s'", err, containerName, containerName)
}

// publishStopped publishes a stopped container as an image and returns the
// image's fingerprint.
func publishStopped(containerName, aliasName, description, compression string) (string, error) {
	// Build publish command
	args := []string{"publish", containerName, "--alias", aliasName}
	if compression != "" {
		args = append(args, "--compression", compression)
	}
	if description != "" {
		args = append(args, fmt.Sprintf("description=%s", description))
	}

	// Execute and capture output
	output, err := IncusOutput(args...)
	if err != nil {
		return "", err
	}

	// Extract fingerprint from output
	re := regexp.MustCompile(`fingerprint:\s*([a-f0-9]+)`)
	matches := re.FindStringSubmatch(output)
	if len(matches) < 2 {
		return "", fmt.Errorf("could not extract fingerprint from output")
	}

	return matches[1], nil
}

// DeleteImage deletes an image by alias
func DeleteImage(aliasName string) error {
	knownImages.Delete(aliasName)
	return IncusExecQuiet("image", "delete", aliasName)
}

// DeleteImageAlias deletes an image alias, leaving the image and its other
// aliases in place.
func DeleteImageAlias(aliasName string) error {
	knownImages.Delete(aliasName)
	return IncusExecQuiet("image", "alias", "delete", aliasName)
}

// knownImages remembers aliases ImageExists has already found in this
// process, with their fingerprints, so a launch that checks the same image
// twice (the CLI's auto-build check, then session setup) and then compares a
// reused container with it pays for one image list, not three. Only positive
// answers are cached: a missing image may be built moments later.
var knownImages sync.Map

// ImageExists checks if an image with the given alias exists
func ImageExists(aliasName string) (bool, error) {
	_, exists, err := lookupImage(aliasName)
	return exists, err
}

// ImageFingerprint returns the fingerprint of the image with the given alias,
// or "" when no image has that alias.
func ImageFingerprint(aliasName string) (string, error) {
	fingerprint, _, err := lookupImage(aliasName)
	return fingerprint, err
}

// lookupImage returns whether an image has the given alias, and its
// fingerprint, from knownImages when it was found before.
func lookupImage(aliasName string) (string, bool, error) {
	if cached, ok := knownImages.Load(aliasName); ok {
		fingerprint, _ := cached.(string)
		return fingerprint, true, nil
	}
	fingerprints, err := ImageFingerprints()
	if err != nil {
		return "", false, err
	}
	fingerprint, exists := fingerprints[aliasName]
	if exists {
		knownImages.Store(aliasName, fingerprint)
	}
	return fingerprint, exists, nil
}

// ImageFingerprints returns the fingerprint of every local image by alias,
// from one image list.
func ImageFingerprints() (map[string]string, error) {
	output, err := IncusOutput("image", "list", "--format=json")
	if err != nil {
		return nil, err
	}

	var images []struct {
		Fingerprint string `json:"fingerprint"`
		Aliases     []struct {
			Name string `json:"name"`
		} `json:"aliases"`
	}

	if err := json.Unmarshal([]byte(output), &images); err != nil {
		return nil, err
	}

	fingerprints := map[string]string{}
	for _, img := range images {
		for _, alias := range img.Aliases {
			fingerprints[alias.Name] = img.Fingerprint
		}
	}
	return fingerprints, nil
}

// OutdatedImageAlias returns the image alias containerName was created from
// when that alias now names another image (e.g. `coi build --force` rebuilt
// it), else "". A container without the alias key, a missing alias or an
// unknown base image is never outdated.
func OutdatedImageAlias(containerName string) string {
	ctx := context.Background()
	alias, err := ConfigGet(ctx, containerName, ImageAliasConfigKey)
	if err != nil || alias == "" {
		return ""
	}
	base, err := ConfigGet(ctx, containerName, BaseImageConfigKey)
	if err != nil || base == "" {
		return ""
	}
	if !IsImageOutdated(base, alias, ImageFingerprint) {
		return ""
	}
	return alias
}

// IsImageOutdated reports whether an instance created from the image with
// fingerprint base, under alias, runs an older image than alias names now.
func IsImageOutdated(base, alias string, fingerprint func(string) (string, error)) bool {
	if base == "" || alias == "" {
		return false
	}
	current, err := fingerprint(alias)
	return err == nil && current != "" && current != base
}

// ListContainers lists all containers matching a name pattern
func ListContainers(pattern string) ([]string, error) {
	// Compile pattern as regex
	re, err := regexp.Compile(pattern)
	if err != nil {
		return nil, fmt.Errorf("invalid pattern: %w", err)
	}

	names, err := ListContainerNames("")
	if err != nil {
		return nil, err
	}

	var matching []string
	for _, name := range names {
		if re.MatchString(name) {
			matching = append(matching, name)
		}
	}

	return matching, nil
}

// ListContainerNames lists container names, optionally narrowed by an Incus
// name filter (e.g. "^coi-abc-"). It asks for the name column only (CSV):
// `--format=json` makes the daemon fetch every instance's full state, which
// grows with every container on the host.
func ListContainerNames(filter string) ([]string, error) {
	args := []string{"list"}
	if filter != "" {
		args = append(args, filter)
	}
	output, err := IncusOutput(append(args, "--format=csv", "--columns=n")...)
	if err != nil {
		return nil, err
	}
	return parseNamesCSV(output), nil
}

// parseNamesCSV parses `incus list --format=csv --columns=n` output (one name
// per line). Instance names cannot contain commas or quotes.
func parseNamesCSV(output string) []string {
	var names []string
	for _, line := range strings.Split(output, "\n") {
		if name := strings.TrimSpace(line); name != "" {
			names = append(names, name)
		}
	}
	return names
}

// ListContainerNamesAllProjects lists the names of every instance in every
// Incus project. coi's host-side directories (~/.coi/locks) span projects
// and prefixes while ListContainerNames sees only the configured one.
func ListContainerNamesAllProjects() ([]string, error) {
	output, err := IncusOutputAllProjects("list", "--format=csv", "--columns=n")
	if err != nil {
		return nil, err
	}
	return parseNamesCSV(output), nil
}

// ContainerStatus is a container's name and Incus status.
type ContainerStatus struct {
	Name   string
	Status string
	// KeyValue is the value of the config key ListContainerStatusesKey asked
	// for.
	KeyValue string
}

// ListContainerStatuses lists container names and statuses, optionally
// narrowed by an Incus name filter. Like ListContainerNames, it asks for the
// name and status columns only (CSV), which need no instance state.
func ListContainerStatuses(filter string) ([]ContainerStatus, error) {
	return ListContainerStatusesKey(filter, "")
}

// ListContainerStatusesKey is ListContainerStatuses that also reads one
// config key per container (ContainerStatus.KeyValue) in the same listing.
func ListContainerStatusesKey(filter, key string) ([]ContainerStatus, error) {
	return ListContainerStatusesKeyContext(context.Background(), filter, key)
}

// ListContainerStatusesKeyContext is ListContainerStatusesKey bounded by ctx.
func ListContainerStatusesKeyContext(ctx context.Context, filter, key string) ([]ContainerStatus, error) {
	args := []string{"list"}
	if filter != "" {
		args = append(args, filter)
	}
	columns := "ns"
	if key != "" {
		columns += "," + key
	}
	output, err := IncusOutputContext(ctx, append(args, "--format=csv", "--columns="+columns)...)
	if err != nil {
		return nil, err
	}
	return parseStatusesCSV(output), nil
}

// parseStatusesCSV parses `incus list --format=csv --columns=ns[,<key>]`
// output ("name,STATUS[,value]" per line). Instance names cannot contain
// commas.
func parseStatusesCSV(output string) []ContainerStatus {
	var out []ContainerStatus
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		name, rest, _ := strings.Cut(line, ",")
		status, value, _ := strings.Cut(rest, ",")
		out = append(out, ContainerStatus{Name: name, Status: status, KeyValue: value})
	}
	return out
}

// ListRunningContainerNames lists the names of running containers, optionally
// narrowed by an Incus name filter.
func ListRunningContainerNames(filter string) ([]string, error) {
	statuses, err := ListContainerStatuses(filter)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, c := range statuses {
		if StatusIsRunning(c.Status) {
			names = append(names, c.Name)
		}
	}
	return names, nil
}

// ContainerFullJSON returns the `/1.0/instances/<name>?recursion=1` JSON of
// one container: its config, expanded devices and state. Unlike
// `incus list <name> --format=json`, which loads the full state of every
// instance whose name the filter matches, it fetches one. The config cache
// keeps the config and devices of the answer.
func ContainerFullJSON(containerName string) (string, error) {
	// `incus query` rejects --project, so the project goes in the URL.
	query := fmt.Sprintf("/1.0/instances/%s?recursion=1&project=%s",
		url.PathEscape(containerName), url.QueryEscape(IncusProject))
	gen := configCacheGeneration()
	output, err := incusQuery(query)
	if err == nil {
		cacheContainerJSON(containerName, output, gen)
	}
	return output, err
}

// ImageJSON returns the `/1.0/images/<fingerprint>` JSON of one image (ref: a
// fingerprint or an alias): its fingerprint, size, architecture, aliases and
// properties. The endpoint takes a fingerprint only, so an alias is resolved
// first, the way `incus image info` does; a name with no alias queries as
// given, so a fingerprint keeps working and an unknown name keeps the
// endpoint's own not-found error.
func ImageJSON(ref string) (string, error) {
	if fp, err := ImageFingerprint(ref); err == nil && fp != "" {
		ref = fp
	}
	// `incus query` rejects --project, so the project goes in the URL.
	query := fmt.Sprintf("/1.0/images/%s?project=%s",
		url.PathEscape(ref), url.QueryEscape(IncusProject))
	return incusQuery(query)
}

// buildIncusCommand builds the incus argv (project flag first, then args). The
// result is passed straight to exec.Command — no shell parses it, so arguments
// need no quoting or escaping regardless of the characters they contain.
func buildIncusCommand(args ...string) []string {
	return append([]string{"--project", IncusProject}, args...)
}

// ConfigSet sets a configuration key on a container.
func ConfigSet(ctx context.Context, containerName, key, value string) error {
	return IncusExecContext(ctx, "config", "set", containerName, key+"="+value)
}

// ClearEphemeral turns off the container's Incus ephemeral property, so
// Incus no longer deletes it when it stops.
func ClearEphemeral(ctx context.Context, containerName string) error {
	return setEphemeral(ctx, containerName, false)
}

// setEphemeral sets the container's Incus ephemeral property.
func setEphemeral(ctx context.Context, containerName string, on bool) error {
	return IncusExecQuietContext(ctx, "config", "set", containerName, "ephemeral="+strconv.FormatBool(on), "--property")
}

// isEphemeral reports whether Incus deletes the container when it stops.
func isEphemeral(ctx context.Context, containerName string) (bool, error) {
	out, err := incusOutputUncached(ctx, "config", "get", containerName, "ephemeral", "--property")
	return out == "true", err
}

// ConfigSetPairs sets several `key=value` pairs on a container in one
// `incus config set`.
func ConfigSetPairs(ctx context.Context, containerName string, pairs ...string) error {
	return IncusExecContext(ctx, append([]string{"config", "set", containerName}, pairs...)...)
}

// ConfigGet returns the value of a configuration key on a container (trimmed).
// An unset key yields an empty string with no error, matching `incus config get`.
func ConfigGet(ctx context.Context, containerName, key string) (string, error) {
	out, err := IncusOutputContext(ctx, "config", "get", containerName, key)
	return strings.TrimSpace(out), err
}

// ConfigGetExpanded is ConfigGet on the expanded config (instance-local keys
// and its profiles'), answered from the same cache as the expanded config
// show.
func ConfigGetExpanded(ctx context.Context, containerName, key string) (string, error) {
	out, err := IncusOutputContext(ctx, "config", "get", "--expanded", containerName, key)
	return strings.TrimSpace(out), err
}

// ConfigGetUncached is ConfigGet that always asks Incus (never the config
// cache) — for volatile keys that change underneath a running process, e.g.
// volatile.eth0.host_name, which Incus sets on each start.
func ConfigGetUncached(ctx context.Context, containerName, key string) (string, error) {
	out, err := incusOutputUncached(ctx, "config", "get", containerName, key)
	return strings.TrimSpace(out), err
}

// ConfigSetIfChanged sets key only when its current instance-local value
// differs, so a reused container whose config already matches costs one
// (cached) read instead of a write. Returns whether it wrote.
func ConfigSetIfChanged(ctx context.Context, containerName, key, value string) (bool, error) {
	if cur, err := ConfigGet(ctx, containerName, key); err == nil && value == strings.TrimSpace(value) && cur == value {
		return false, nil
	}
	return true, ConfigSet(ctx, containerName, key, value)
}

// ConfigUnsetIfSet removes key only when it currently has a value. Used by
// `coi container unprotect`, so an unprotected container costs no write.
func ConfigUnsetIfSet(ctx context.Context, containerName, key string) error {
	if cur, err := ConfigGet(ctx, containerName, key); err == nil && cur == "" {
		return nil
	}
	return ConfigUnset(ctx, containerName, key)
}

// ConfigUnset removes a configuration key from a container.
func ConfigUnset(ctx context.Context, containerName, key string) error {
	return IncusExecContext(ctx, "config", "unset", containerName, key)
}

// containerPut mirrors the writable instance fields `incus config show` prints
// and `incus config edit` reads back. A PUT replaces the whole config, so every
// field has to round-trip: without profiles the default profile is detached,
// and Incus refuses a PUT that drops the volatile.idmap.* keys.
type containerPut struct {
	Architecture string                       `yaml:"architecture"`
	Config       map[string]string            `yaml:"config"`
	Devices      map[string]map[string]string `yaml:"devices"`
	Ephemeral    bool                         `yaml:"ephemeral"`
	Profiles     []string                     `yaml:"profiles"`
	Stateful     bool                         `yaml:"stateful"`
	Description  string                       `yaml:"description"`
}

// ConfigUpdate applies the set keys and removes the unset keys in one write.
// The YAML goes to `incus config edit` on stdin, so no value is an argument of
// the running process. Reports whether anything was written.
func ConfigUpdate(ctx context.Context, containerName string, set map[string]string, unset []string) (bool, error) {
	// Uncached: the read is the base of the PUT, so a stale volatile.* here
	// would write an outdated value back over Incus's current one.
	out, err := incusOutputUncached(ctx, "config", "show", containerName)
	if err != nil {
		return false, err
	}
	var put containerPut
	if err := yaml.Unmarshal([]byte(out), &put); err != nil || (put.Config == nil && put.Devices == nil) {
		return false, fmt.Errorf("cannot update the config of %s: unexpected config show output", containerName)
	}

	config := put.Config
	if config == nil {
		config = map[string]string{}
	}
	changed := false
	for k, v := range set {
		if config[k] != v {
			changed = true
		}
		config[k] = v
	}
	for _, k := range unset {
		if _, ok := config[k]; ok {
			changed = true
			delete(config, k)
		}
	}
	if !changed {
		return false, nil
	}
	put.Config = config

	body, err := yaml.Marshal(&put)
	if err != nil {
		return false, err
	}
	if err := incusExecInput(ctx, bytes.NewReader(body), "config", "edit", containerName); err != nil {
		return false, err
	}
	return true, nil
}

// ConfigShow returns the container's YAML configuration.
// If expanded is true, profile-inherited devices and config are included.
func ConfigShow(ctx context.Context, containerName string, expanded bool) (string, error) {
	args := []string{"config", "show"}
	if expanded {
		args = append(args, "--expanded")
	}
	args = append(args, containerName)
	return IncusOutputContext(ctx, args...)
}

// DeviceAdd adds a device to a container.
// Returns the combined stdout+stderr output and a nil error.
// If the device already exists, a nil error is returned (idempotent).
func DeviceAdd(ctx context.Context, containerName string, deviceArgs ...string) (string, error) {
	args := append([]string{"config", "device", "add", containerName}, deviceArgs...)
	out, err := IncusOutputWithStderrContext(ctx, args...)
	if err != nil {
		var exitErr *ExitError
		if errors.As(err, &exitErr) && strings.Contains(strings.ToLower(out), "already") {
			return out, nil
		}
	}
	return out, err
}

// DeviceSet sets device-level `key=value` pairs on a container in one call.
// Returns the combined stdout+stderr output (useful for error inspection) and any error.
func DeviceSet(ctx context.Context, containerName, device string, pairs ...string) (string, error) {
	args := append([]string{"config", "device", "set", containerName, device}, pairs...)
	return IncusOutputWithStderrContext(ctx, args...)
}

// DeviceUnset removes a device-level configuration key from a container.
// Returns the combined stdout+stderr output and any error.
func DeviceUnset(ctx context.Context, containerName, device, key string) (string, error) {
	return IncusOutputWithStderrContext(ctx, "config", "device", "unset", containerName, device, key)
}

// SnapshotCreate creates a snapshot of a container
func SnapshotCreate(containerName, snapshotName string, stateful bool) error {
	args := []string{"snapshot", "create", containerName, snapshotName}
	if stateful {
		args = append(args, "--stateful")
	}
	return incusExecClassified(args...)
}

// SnapshotList lists snapshots for a container in JSON format
func SnapshotList(containerName string) (string, error) {
	return IncusOutput("snapshot", "list", containerName, "--format=json")
}

// SnapshotRestore restores a container from a snapshot
func SnapshotRestore(containerName, snapshotName string, stateful bool) error {
	args := []string{"snapshot", "restore", containerName, snapshotName}
	if stateful {
		args = append(args, "--stateful")
	}
	return incusExecClassified(args...)
}

// SnapshotDelete deletes a snapshot from a container
func SnapshotDelete(containerName, snapshotName string) error {
	return incusExecClassified("snapshot", "delete", containerName, snapshotName)
}
