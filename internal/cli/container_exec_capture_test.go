package cli

import (
	"errors"
	"testing"

	"github.com/coipond/coi/internal/container"
)

func TestCaptureExitCode(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want int
	}{
		{"nil success", nil, 0},
		{"plain exit error", &container.ExitError{ExitCode: 7, Stderr: "boom"}, 7},
		{"exit code 0 still 0", &container.ExitError{ExitCode: 0}, 0},
		{
			"sentinel-wrapped exit error keeps the code",
			errors.Join(container.ErrContainerNotFound, &container.ExitError{ExitCode: 5, Stderr: "nope"}),
			5,
		},
		{
			"incus-unavailable join keeps the code",
			errors.Join(container.ErrIncusUnavailable, &container.ExitError{ExitCode: 3}),
			3,
		},
		{"unclassified failure", errors.New("plain boom"), ExitGeneric},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := captureExitCode(tt.err); got != tt.want {
				t.Errorf("captureExitCode(%v) = %d, want %d", tt.err, got, tt.want)
			}
		})
	}
}

func TestCaptureStderr(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want string
	}{
		{"nil is empty", nil, ""},
		{"exit error prints its message", &container.ExitError{ExitCode: 7, Stderr: "boom"}, "exit status 7: boom"},
		{
			"sentinel join does not prefix the output",
			errors.Join(container.ErrContainerNotFound, &container.ExitError{ExitCode: 7, Stderr: "boom"}),
			"exit status 7: boom",
		},
		{
			"incus-unavailable join does not prefix the output",
			errors.Join(container.ErrIncusUnavailable, &container.ExitError{ExitCode: 3}),
			"exit status 3",
		},
		{"plain error prints its message", errors.New("plain boom"), "plain boom"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := captureStderr(tt.err); got != tt.want {
				t.Errorf("captureStderr(%v) = %q, want %q", tt.err, got, tt.want)
			}
		})
	}
}
