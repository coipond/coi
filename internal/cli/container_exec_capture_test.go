package cli

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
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
		{"exec timeout is 124", container.SentinelError(container.ErrExecTimedOut, "command timed out after 100ms"), 124},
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

func TestCaptureError(t *testing.T) {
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
		{"exec timeout prints its message", container.SentinelError(container.ErrExecTimedOut, "command timed out after 100ms"), "command timed out after 100ms"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := captureError(tt.err); got != tt.want {
				t.Errorf("captureError(%v) = %q, want %q", tt.err, got, tt.want)
			}
		})
	}
}

// fakeExecIncus puts an incus on PATH whose `exec` runs body and whose other
// calls fail, so exec --capture falls back to /workspace as its cwd.
func fakeExecIncus(t *testing.T, body string) {
	t.Helper()
	dir := t.TempDir()
	script := "#!/bin/sh\ncase \"$*\" in *\" exec \"*|exec*) " + body + " ;; *) exit 1 ;; esac\n"
	if err := os.WriteFile(filepath.Join(dir, "incus"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
}

func TestContainerExecCaptureJSONReportsStreams(t *testing.T) {
	tests := []struct {
		name string
		body string
		want map[string]any
	}{
		{
			"success keeps stderr",
			`printf 'out\n'; printf 'err\n' >&2; exit 0`,
			map[string]any{"stdout": "out\n", "stderr": "err\n", "exit_code": float64(0), "error": ""},
		},
		{
			"failure reports the raw stream and the error apart",
			`printf ' err \n\n' >&2; exit 3`,
			map[string]any{"stdout": "", "stderr": " err \n\n", "exit_code": float64(3), "error": "exit status 3: err"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			setupProfilesHome(t, nil, "")
			fakeExecIncus(t, tt.body)

			var err error
			out := captureOutput(t, &os.Stdout, func() {
				err = executeArgs(t, "container", "exec", "c1", "--capture", "--", "sh", "-c", "x")
			})
			if err != nil {
				t.Fatalf("exec --capture: %v", err)
			}
			var got map[string]any
			if jerr := json.Unmarshal([]byte(out), &got); jerr != nil {
				t.Fatalf("output %q is not JSON: %v", out, jerr)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("exec --capture JSON = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestContainerExecCaptureRawPrintsStdoutOnly(t *testing.T) {
	setupProfilesHome(t, nil, "")
	fakeExecIncus(t, `printf 'out\n'; printf 'err\n' >&2; exit 3`)

	var err error
	out := captureOutput(t, &os.Stdout, func() {
		err = executeArgs(t, "container", "exec", "c1", "--capture", "--format", "raw", "--", "sh", "-c", "x")
	})
	var codeErr *ExitCodeError
	if !errors.As(err, &codeErr) || codeErr.Code != 3 {
		t.Fatalf("exec --capture --format raw error = %v, want exit code 3", err)
	}
	if out != "out\n" {
		t.Errorf("exec --capture --format raw stdout = %q, want %q", out, "out\n")
	}
}

// A bare --env NAME takes coi's own value (skipped when unset); KEY=VALUE
// sets the value given.
func TestContainerExecEnvBareNameTakesCoiValue(t *testing.T) {
	setupProfilesHome(t, nil, "")
	// The fake runs the command on the host: drop coi's own copy first.
	fakeExecIncus(t, `while [ "$1" != "--" ]; do shift; done; shift; exec env -u COI_TEST_SECRET "$@"`)
	t.Setenv("COI_TEST_SECRET", "from-coi")
	t.Setenv("COI_TEST_UNSET", "")
	os.Unsetenv("COI_TEST_UNSET")

	var err error
	out := captureOutput(t, &os.Stdout, func() {
		err = executeArgs(t, "container", "exec", "c1", "--capture", "--format", "raw",
			"--env", "COI_TEST_SECRET", "--env", "COI_TEST_UNSET", "--env", "A=b=c", "--",
			"sh", "-c", `printf '%s|%s|%s' "$COI_TEST_SECRET" "${COI_TEST_UNSET-unset}" "$A"`)
	})
	if err != nil {
		t.Fatalf("exec --capture: %v", err)
	}
	if want := "from-coi|unset|b=c"; out != want {
		t.Errorf("command env = %q, want %q", out, want)
	}
}
