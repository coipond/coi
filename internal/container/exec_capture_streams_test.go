package container

import (
	"errors"
	"strings"
	"testing"
)

func TestExecArgsCaptureStreams(t *testing.T) {
	tests := []struct {
		name       string
		body       string
		wantStdout string
		wantStderr string
		wantCode   int
	}{
		{"success keeps stderr", `printf 'out\n'; printf 'err\n' >&2`, "out\n", "err\n", 0},
		{"failure keeps stderr untrimmed", `printf ' err \n\n' >&2; exit 3`, "", " err \n\n", 3},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			log := fakeIncusScript(t, tt.body)

			stdout, stderr, err := NewManager("c1").ExecArgsCaptureStreams([]string{"sh", "-c", "x"}, ExecCommandOptions{})
			for _, call := range incusCalls(t, log) {
				if strings.Contains(call, "timeout") {
					t.Errorf("an exec without a timeout got a timeout word: %q", call)
				}
			}
			if stdout != tt.wantStdout || stderr != tt.wantStderr {
				t.Errorf("streams = (%q, %q), want (%q, %q)", stdout, stderr, tt.wantStdout, tt.wantStderr)
			}
			if tt.wantCode == 0 {
				if err != nil {
					t.Fatalf("err = %v, want nil", err)
				}
				return
			}
			var exitErr *ExitError
			if !errors.As(err, &exitErr) || exitErr.ExitCode != tt.wantCode {
				t.Fatalf("err = %v, want *ExitError with code %d", err, tt.wantCode)
			}
			if exitErr.Stderr != "err" {
				t.Errorf("ExitError.Stderr = %q, want the trimmed stream %q", exitErr.Stderr, "err")
			}
		})
	}
}
