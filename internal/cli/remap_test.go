package cli

import (
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/container"
)

// fakeRemapManager is a minimal container.ContainerManager double for the
// remap path of sizeTmpfsAndRemapUser. Embedding the nil interface satisfies
// every method we don't override (they panic if called, which fails the test
// loudly instead of silently doing the wrong thing); only ExecCommand and
// ExecArgsCapture — the two methods the remap path actually calls — are
// implemented.
type fakeRemapManager struct {
	container.ContainerManager

	// commands records every ExecCommand command, in order.
	commands []string

	// execCommandErrs is consumed in order, one per ExecCommand call
	// (remapCmd, then the best-effort chownCmd). A nil entry means success.
	execCommandErrs []error
	execCommandCall int

	// idProbeUIDs is consumed in order, one per ExecArgsCapture call. The
	// remap path probes twice: once via DetectCodeUser (before attempting
	// the remap) and once by the remap's UID re-probe (only when the remap
	// command itself errors, to check whether the change actually landed).
	idProbeUIDs []string
	idProbeCall int

	// idProbeErr, when set, is returned by every ExecArgsCapture call.
	idProbeErr error
}

func (f *fakeRemapManager) ExecCommand(command string, _ container.ExecCommandOptions) (string, error) {
	f.commands = append(f.commands, command)
	var err error
	if f.execCommandCall < len(f.execCommandErrs) {
		err = f.execCommandErrs[f.execCommandCall]
	}
	f.execCommandCall++
	return "", err
}

func (f *fakeRemapManager) ExecArgsCapture(_ []string, _ container.ExecCommandOptions) (string, error) {
	if f.idProbeErr != nil {
		f.idProbeCall++
		return "", f.idProbeErr
	}
	if f.idProbeCall >= len(f.idProbeUIDs) {
		return "", errors.New("fakeRemapManager: unexpected extra id -u probe")
	}
	out := f.idProbeUIDs[f.idProbeCall]
	f.idProbeCall++
	return out, nil
}

// withCodeUID temporarily overrides the package-level container.CodeUID for
// the duration of a test.
func withCodeUID(t *testing.T, uid int) {
	t.Helper()
	orig := container.CodeUID
	container.CodeUID = uid
	t.Cleanup(func() { container.CodeUID = orig })
}

func TestSizeTmpfsAndRemapUser_TolerantOfReadOnlyMountChownFailure(t *testing.T) {
	// Reproduces the fitout bug: usermod -u changes the UID successfully but
	// exits non-zero because its internal home-directory ownership walk hits
	// a read-only mount already living under /home/code (e.g. the
	// auto-mounted ~/.claude/plugins). The remap must not be treated as
	// fatal when the UID actually landed.
	withCodeUID(t, 1001)

	var logs []string
	mgr := &fakeRemapManager{
		execCommandErrs: []error{
			errors.New("chown: changing ownership of '/home/code/.claude/plugins/...': Read-only file system"),
			nil,
		},
		idProbeUIDs: []string{"1000", "1001"},
	}

	if err := sizeTmpfsAndRemapUser(mgr, &config.LimitsConfig{}, false, func(s string) { logs = append(logs, s) }); err != nil {
		t.Fatalf("expected remap to succeed despite the read-only-mount chown failure, got: %v", err)
	}
	want := "Warning: UID/GID remap for code succeeded but the home-directory ownership walk hit a read-only mount: " +
		"chown: changing ownership of '/home/code/.claude/plugins/...': Read-only file system"
	if len(logs) != 2 || logs[1] != want {
		t.Errorf("logs = %q, want the remap line then %q", logs, want)
	}
}

func TestSizeTmpfsAndRemapUser_FatalWhenUIDNeverChanged(t *testing.T) {
	// A genuine remap failure (UID never actually moved) must still abort —
	// only a confirmed-successful UID change may downgrade the error to a
	// warning.
	withCodeUID(t, 1001)

	mgr := &fakeRemapManager{
		execCommandErrs: []error{
			errors.New("usermod: user code is currently used by process 1"),
		},
		idProbeUIDs: []string{"1000", "1000"},
	}

	err := sizeTmpfsAndRemapUser(mgr, &config.LimitsConfig{}, false, func(string) {})
	if err == nil {
		t.Fatal("expected an error when the UID never actually changed, got nil")
	}
}

func TestSizeTmpfsAndRemapUser_SkipsWhenUIDMatchesImageDefault(t *testing.T) {
	withCodeUID(t, 1000)

	mgr := &fakeRemapManager{}
	if err := sizeTmpfsAndRemapUser(mgr, &config.LimitsConfig{}, false, func(string) {}); err != nil {
		t.Fatalf("expected no-op when CodeUID matches the image default, got: %v", err)
	}
	if mgr.execCommandCall != 0 || mgr.idProbeCall != 0 {
		t.Fatalf("expected no exec calls at all, got execCommandCall=%d idProbeCall=%d", mgr.execCommandCall, mgr.idProbeCall)
	}
}

// A probe that FAILED (incus error, not "no such user") stops the remap with
// the error naming the user; it must not be read as "no code user" and skipped.
func TestSizeTmpfsAndRemapUser_FatalWhenProbeFails(t *testing.T) {
	withCodeUID(t, 1001)

	mgr := &fakeRemapManager{idProbeErr: errors.New("Error: The instance is not running")}
	err := sizeTmpfsAndRemapUser(mgr, &config.LimitsConfig{}, false, func(string) {})
	if err == nil {
		t.Fatal("expected an error when the code-user probe fails, got nil")
	}
	if !strings.Contains(err.Error(), "probe container for "+container.CodeUser+" user") ||
		!strings.Contains(err.Error(), "not running") {
		t.Fatalf("err = %v, want the probe error naming the user", err)
	}
	if mgr.execCommandCall != 0 {
		t.Fatalf("no remap may run after a failed probe, got %d exec calls", mgr.execCommandCall)
	}
}

// An image without the code user (id reports no such user) is not an error:
// nothing to remap, the session runs as root.
func TestSizeTmpfsAndRemapUser_NoCodeUserIsNotAnError(t *testing.T) {
	withCodeUID(t, 1001)

	mgr := &fakeRemapManager{idProbeErr: &container.ExitError{ExitCode: 1, Stderr: "id: 'code': no such user"}}
	if err := sizeTmpfsAndRemapUser(mgr, &config.LimitsConfig{}, false, func(string) {}); err != nil {
		t.Fatalf("expected no error for an image without the code user, got: %v", err)
	}
	if mgr.execCommandCall != 0 {
		t.Fatalf("no remap may run without a code user, got %d exec calls", mgr.execCommandCall)
	}
}

// A failing best-effort home chown (a read-only mount under /home/code) only
// warns: the remap itself succeeded.
func TestSizeTmpfsAndRemapUser_TolerantOfChownFailure(t *testing.T) {
	withCodeUID(t, 1001)

	var logs []string
	mgr := &fakeRemapManager{
		execCommandErrs: []error{nil, errors.New("chown: /home/code/plugins: Read-only file system")},
		idProbeUIDs:     []string{"1000"},
	}
	if err := sizeTmpfsAndRemapUser(mgr, &config.LimitsConfig{}, false, func(s string) { logs = append(logs, s) }); err != nil {
		t.Fatalf("expected no error when only the best-effort chown fails, got: %v", err)
	}
	want := "Warning: could not chown all of /home/code after UID remap (a read-only mount under it is expected to fail): " +
		"chown: /home/code/plugins: Read-only file system"
	if len(logs) != 2 || logs[1] != want {
		t.Errorf("logs = %q, want the remap line then %q", logs, want)
	}
}

// A fresh container gets exactly the remap command and then the best-effort
// home chown, in that order.
func TestSizeTmpfsAndRemapUser_RemapCommands(t *testing.T) {
	withCodeUID(t, 1001)

	var logs []string
	mgr := &fakeRemapManager{idProbeUIDs: []string{"1000"}}
	if err := sizeTmpfsAndRemapUser(mgr, &config.LimitsConfig{}, false, func(s string) { logs = append(logs, s) }); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"groupmod -g 1001 code && usermod -u 1001 -g 1001 code",
		"chown -R code:code /home/code",
	}
	if !reflect.DeepEqual(mgr.commands, want) {
		t.Errorf("commands = %q, want %q", mgr.commands, want)
	}
	wantLogs := []string{"Remapping user code from UID 1000 to 1001..."}
	if !reflect.DeepEqual(logs, wantLogs) {
		t.Errorf("logs = %q, want %q", logs, wantLogs)
	}
}

// A restarted persistent container is not remapped: its UID was settled when
// the container was created.
func TestSizeTmpfsAndRemapUser_SkipsRestart(t *testing.T) {
	withCodeUID(t, 1001)

	mgr := &fakeRemapManager{}
	if err := sizeTmpfsAndRemapUser(mgr, &config.LimitsConfig{}, true, func(string) {}); err != nil {
		t.Fatal(err)
	}
	if mgr.execCommandCall != 0 || mgr.idProbeCall != 0 {
		t.Fatalf("expected no exec or probe calls on a restart, got execCommandCall=%d idProbeCall=%d",
			mgr.execCommandCall, mgr.idProbeCall)
	}
}

// ExecScript records the script like ExecCommand: a guest script travels on
// stdin, the tests inspect the same text.
func (f *fakeRemapManager) ExecScript(script string, opts container.ExecCommandOptions) (string, error) {
	return f.ExecCommand(script, opts)
}
