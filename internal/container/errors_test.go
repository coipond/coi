package container

import (
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"testing"
)

func TestClassifyIncusErr_ContainerNotFound(t *testing.T) {
	// Incus reports a missing instance only via stderr text.
	cases := []struct {
		name   string
		err    error
		stderr string
	}{
		{"in error message", errors.New("exit status 1: Error: Instance not found"), ""},
		{"in stderr param", errors.New("exit status 1"), "Error: Instance not found"},
		{"mixed case", errors.New("INSTANCE NOT FOUND"), ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := ClassifyIncusErr(tc.err, tc.stderr)
			if !errors.Is(got, ErrContainerNotFound) {
				t.Errorf("expected ErrContainerNotFound, got %v", got)
			}
		})
	}
}

func TestClassifyIncusErr_IncusUnavailable(t *testing.T) {
	cases := []struct {
		name   string
		err    error
		stderr string
	}{
		{"binary missing (exec.ErrNotFound)", fmt.Errorf("wrap: %w", exec.ErrNotFound), ""},
		{"executable file not found text", errors.New(`exec: "incus": executable file not found in $PATH`), ""},
		{"daemon unreachable", errors.New("exit status 1"), "Error: Cannot connect to Incus: is the daemon running?"},
		{"connection refused", errors.New("exit status 1: dial unix: connection refused"), ""},
		// The incus client's own texts for a dead or unusable local socket
		// (shared/cliconfig/remote.go).
		{
			"daemon not started", errors.New("exit status 1"),
			"Error: The incus daemon doesn't appear to be started (socket path: /var/lib/incus/unix.socket)",
		},
		{
			"daemon socket not usable", errors.New("exit status 1"),
			"Error: You don't have the needed permissions to talk to the incus daemon (socket path: /var/lib/incus/unix.socket)",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := ClassifyIncusErr(tc.err, tc.stderr)
			if !errors.Is(got, ErrIncusUnavailable) {
				t.Errorf("expected ErrIncusUnavailable, got %v", got)
			}
		})
	}
}

func TestClassifyIncusErr_Unrecognized(t *testing.T) {
	orig := errors.New("exit status 1: some other failure about an instance volume")
	got := ClassifyIncusErr(orig, "")
	if got != orig {
		t.Errorf("unrecognized error must be returned unchanged, got %v", got)
	}
	if errors.Is(got, ErrContainerNotFound) || errors.Is(got, ErrIncusUnavailable) {
		t.Error("unrecognized error must not carry a sentinel")
	}
}

func TestClassifyIncusErr_NilAndNoDoubleWrap(t *testing.T) {
	if ClassifyIncusErr(nil, "") != nil {
		t.Error("nil in must be nil out")
	}
	once := ClassifyIncusErr(errors.New("Instance not found"), "")
	twice := ClassifyIncusErr(once, "")
	if twice != once {
		t.Error("an error already carrying a sentinel must not be re-wrapped")
	}
}

// Classification must preserve the underlying *ExitError so callers can still
// recover the incus exit code via errors.As.
func TestClassifyIncusErr_PreservesExitError(t *testing.T) {
	exitErr := &ExitError{ExitCode: 1, Err: errors.New("boom"), Stderr: "Error: Instance not found"}
	got := ClassifyIncusErr(exitErr, exitErr.Stderr)

	if !errors.Is(got, ErrContainerNotFound) {
		t.Fatalf("expected ErrContainerNotFound, got %v", got)
	}
	var recovered *ExitError
	if !errors.As(got, &recovered) {
		t.Fatal("wrapped error must still expose *ExitError via errors.As")
	}
	if recovered.ExitCode != 1 {
		t.Errorf("exit code lost: got %d, want 1", recovered.ExitCode)
	}
}

func TestSentinelError(t *testing.T) {
	err := SentinelError(ErrContainerNotFound, "container 'x' not found")
	if err.Error() != "container 'x' not found" {
		t.Errorf("Error() = %q, want the message alone", err.Error())
	}
	if !errors.Is(fmt.Errorf("phase: %w", err), ErrContainerNotFound) {
		t.Error("wrapped SentinelError must match its sentinel")
	}
	if errors.Is(err, ErrIncusUnavailable) {
		t.Error("SentinelError must not match another sentinel")
	}
	if ClassifyIncusErr(err, "") != err {
		t.Error("ClassifyIncusErr must return a SentinelError unchanged")
	}
}

func TestIncusNotAvailableError_NotInstalled(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	err := IncusNotAvailableError()
	if err.Error() != "incus is not installed — please install Incus first" {
		t.Errorf("Error() = %q", err.Error())
	}
	if !errors.Is(err, ErrIncusUnavailable) {
		t.Error("IncusNotAvailableError must match ErrIncusUnavailable")
	}
}

// The group hints must name newgrp first: it also works in a hand-made Lima
// or Colima VM, where a new login session does not activate the group (the
// SSH connection is reused). The not-a-member intro must not send the user
// to a re-login before that hint.
func TestIncusNotAvailableError_GroupHintsNameNewgrpFirst(t *testing.T) {
	if !strings.Contains(incusGroupNotActiveMsg, "Run newgrp incus-admin, or log out and back in") {
		t.Errorf("inactive-group hint must name newgrp first: %q", incusGroupNotActiveMsg)
	}
	if !strings.Contains(incusGroupNotMemberMsg, "Then run newgrp incus-admin, or log out and back in") {
		t.Errorf("not-a-member hint must name newgrp first: %q", incusGroupNotMemberMsg)
	}
	if strings.Contains(incusGroupNotMemberMsg, "re-login") {
		t.Errorf("not-a-member intro must not name a re-login before the hint: %q", incusGroupNotMemberMsg)
	}
}

// The daemon hint must give the enable-and-start command: a unit that was
// only started is down again after the next reboot. The installer says the
// same.
func TestIncusNotAvailableError_DaemonHintEnablesUnit(t *testing.T) {
	if !strings.Contains(incusDaemonNotRunningMsg, "sudo systemctl enable --now incus") {
		t.Errorf("daemon hint must enable and start the unit: %q", incusDaemonNotRunningMsg)
	}
}

func TestIsDeleteProtectedErr(t *testing.T) {
	// The CLI wraps the API refusal: "Failed deleting instance <n> in project
	// "<p>": Instance has delete protection enabled".
	incusErr := errors.New(`Failed deleting instance c1 in project "default": Instance has delete protection enabled`)
	if !IsDeleteProtectedErr(incusErr) {
		t.Error("the Incus delete-protection refusal must classify as ErrDeleteProtected")
	}
	// Incus 6.0 through 7.0.1 use the shorter wording for the same refusal.
	oldIncus := errors.New(`Failed deleting instance c1 in project "default": Instance is protected`)
	if !IsDeleteProtectedErr(oldIncus) {
		t.Error("the pre-7.0.2 delete-protection refusal must classify as ErrDeleteProtected")
	}
	if IsDeleteProtectedErr(errors.New("Error: Instance not found")) {
		t.Error("a not-found error is not a protection refusal")
	}
	if IsDeleteProtectedErr(nil) {
		t.Error("nil is not a protection refusal")
	}
}

func TestClassifyKeepText(t *testing.T) {
	t.Run("classifies while keeping the text", func(t *testing.T) {
		orig := errors.New("exit status 1")
		stderr := "Error: The incus daemon doesn't appear to be started (socket path: /x)"
		got := classifyKeepText(orig, stderr)
		if !errors.Is(got, ErrIncusUnavailable) {
			t.Errorf("want ErrIncusUnavailable, got %v", got)
		}
		if got.Error() != orig.Error() {
			t.Errorf("Error() = %q, want the original %q", got, orig)
		}
	})

	t.Run("keeps the ExitError reachable", func(t *testing.T) {
		exitErr := &ExitError{ExitCode: 1, Err: errors.New("boom"), Stderr: "Error: Instance not found"}
		got := classifyKeepText(exitErr, exitErr.Stderr)
		if !errors.Is(got, ErrContainerNotFound) {
			t.Error("want ErrContainerNotFound")
		}
		var target *ExitError
		if !errors.As(got, &target) || target != exitErr {
			t.Error("the *ExitError must stay reachable with errors.As")
		}
		if got.Error() != exitErr.Error() {
			t.Errorf("Error() = %q, want %q", got, exitErr)
		}
	})

	t.Run("unrecognized and nil pass through", func(t *testing.T) {
		orig := errors.New("exit status 1: some other failure")
		if classifyKeepText(orig, "") != orig {
			t.Error("unrecognized error must be returned unchanged")
		}
		if classifyKeepText(nil, "") != nil {
			t.Error("nil in must be nil out")
		}
	})
}
