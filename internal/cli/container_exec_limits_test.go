package cli

import (
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/coipond/coi/internal/config"
)

// execTimeoutLoop is an incus exec body that runs until the coi client
// signals it, like a hung command at the [exec] timeout.
const execTimeoutLoop = `trap 'exit 143' TERM; while :; do sleep 0.05; done`

func TestContainerExecCaptureJSONReportsTimeout(t *testing.T) {
	setupProfilesHome(t, nil, "[exec]\ntimeout = \"100ms\"\n")
	fakeExecIncus(t, execTimeoutLoop)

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
	want := map[string]any{
		"stdout":    "",
		"stderr":    "",
		"exit_code": float64(124),
		"error":     "command timed out after 100ms",
		"timed_out": true,
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("exec --capture JSON = %v, want %v", got, want)
	}
}

func TestContainerExecCaptureRawTimeout(t *testing.T) {
	setupProfilesHome(t, nil, "[exec]\ntimeout = \"100ms\"\n")
	fakeExecIncus(t, execTimeoutLoop)

	err := executeArgs(t, "container", "exec", "c1", "--capture", "--format", "raw", "--", "sh", "-c", "x")
	var ece *ExitCodeError
	if !errors.As(err, &ece) || ece.Code != 124 {
		t.Fatalf("exec --capture --format raw = %v, want exit code 124", err)
	}
}

func TestContainerExec_PlainTimeout(t *testing.T) {
	setupProfilesHome(t, nil, "[exec]\ntimeout = \"100ms\"\n")
	fakeExecIncus(t, execTimeoutLoop)

	var err error
	captureOutput(t, &os.Stderr, func() {
		err = executeArgs(t, "container", "exec", "c1", "--", "sh", "-c", "x")
	})
	var ece *ExitCodeError
	if !errors.As(err, &ece) || ece.Code != 124 || ece.Message != "Command stopped: [exec] timeout reached" {
		t.Fatalf("exec = %v, want exit code 124 with the timeout message", err)
	}
}

func TestContainerExecCaptureJSONReportsMaxOutput(t *testing.T) {
	setupProfilesHome(t, nil, "[exec]\nmax_output = 10\n")
	fakeExecIncus(t, `printf 'abcdefghijklmnopqrstuvwxyz'`)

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
	want := map[string]any{
		"stdout":             "abcde\n[... 16 bytes omitted ...]\nvwxyz",
		"stderr":             "",
		"exit_code":          float64(0),
		"error":              "",
		"stdout_truncated":   true,
		"stderr_truncated":   false,
		"stdout_total_bytes": float64(26),
		"stderr_total_bytes": float64(0),
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("exec --capture JSON = %v, want %v", got, want)
	}
}

func TestContainerExec_InvalidExecConfig(t *testing.T) {
	tests := []struct {
		name   string
		config string
		want   string
	}{
		{"timeout", "[exec]\ntimeout = \"soon\"\n", "timeout"},
		{"max_output", "[exec]\nmax_output = -1\n", "max_output"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			setupProfilesHome(t, nil, tt.config)
			fakeExecIncus(t, "exit 0")

			err := executeArgs(t, "container", "exec", "c1", "--capture", "--", "sh", "-c", "x")
			var cfgErr *config.ConfigError
			if !errors.As(err, &cfgErr) || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("exec = %v, want a ConfigError naming %s", err, tt.want)
			}
		})
	}
}

// coi container exec reads no [defaults] profile (it is a no-profile
// command), so [exec] applies from the user config or an explicit --profile.
func TestContainerExec_ProfileAppliesDefaultsProfileDoesNot(t *testing.T) {
	profiles := map[string]string{"quick": "[exec]\ntimeout = \"100ms\"\n"}

	t.Run("defaults profile", func(t *testing.T) {
		setupProfilesHome(t, profiles, "[defaults]\nprofile = \"quick\"\n")
		fakeExecIncus(t, "exit 0")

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
		if _, ok := got["timed_out"]; ok {
			t.Errorf("the [defaults] profile applied [exec]: %v", got)
		}
	})

	t.Run("explicit profile", func(t *testing.T) {
		setupProfilesHome(t, profiles, "")
		fakeExecIncus(t, execTimeoutLoop)

		var err error
		out := captureOutput(t, &os.Stdout, func() {
			err = executeArgs(t, "container", "exec", "c1", "--profile", "quick", "--capture", "--", "sh", "-c", "x")
		})
		if err != nil {
			t.Fatalf("exec --capture: %v", err)
		}
		if !strings.Contains(out, `"timed_out": true`) {
			t.Errorf("--profile quick did not time the exec out:\n%s", out)
		}
	})
}

func TestProfileInfo_PrintsExec(t *testing.T) {
	profiles := map[string]string{"quick": "[exec]\ntimeout = \"10s\"\nmax_output = 1000\n"}
	out := captureOutput(t, &os.Stdout, func() {
		if err := executeWithProfiles(t, profiles, "", "profile", "info", "quick"); err != nil {
			t.Error(err)
		}
	})
	if !strings.Contains(out, "[exec]\ntimeout = \"10s\"\nmax_output = 1000\n") {
		t.Errorf("coi profile info lacks [exec]:\n%s", out)
	}
}

func TestContainerExecCaptureRawTruncationNote(t *testing.T) {
	setupProfilesHome(t, nil, "[exec]\nmax_output = 10\n")
	fakeExecIncus(t, `printf 'abcdefghijklmnopqrstuvwxyz'`)

	var err error
	out := captureOutput(t, &os.Stderr, func() {
		err = executeArgs(t, "container", "exec", "c1", "--capture", "--format", "raw", "--", "sh", "-c", "x")
	})
	if err != nil {
		t.Fatalf("exec --capture --format raw: %v", err)
	}
	if !strings.Contains(out, "coi: stdout truncated to 10 of 26 bytes ([exec] max_output)") {
		t.Errorf("stderr lacks the truncation note:\n%s", out)
	}
}

// The note must also reach stderr when the truncated command itself fails:
// the exit-code path must not skip it.
func TestContainerExecCaptureRawTruncationNoteWithFailingCommand(t *testing.T) {
	setupProfilesHome(t, nil, "[exec]\nmax_output = 10\n")
	fakeExecIncus(t, `printf 'abcdefghijklmnopqrstuvwxyz'; exit 3`)

	var err error
	out := captureOutput(t, &os.Stderr, func() {
		err = executeArgs(t, "container", "exec", "c1", "--capture", "--format", "raw", "--", "sh", "-c", "x")
	})
	var ece *ExitCodeError
	if !errors.As(err, &ece) || ece.Code != 3 {
		t.Fatalf("exec --capture --format raw = %v, want exit code 3", err)
	}
	if !strings.Contains(out, "coi: stdout truncated to 10 of 26 bytes ([exec] max_output)") {
		t.Errorf("stderr lacks the truncation note for the failing command:\n%s", out)
	}
}

// A stream that exactly fills the budget is kept whole, not truncated.
func TestContainerExecCaptureJSONExactBudgetNotTruncated(t *testing.T) {
	setupProfilesHome(t, nil, "[exec]\nmax_output = 26\n")
	fakeExecIncus(t, `printf 'abcdefghijklmnopqrstuvwxyz'; printf 'zyxwvutsrqponmlkjihgfedcba' >&2`)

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
	if got["stdout"] != "abcdefghijklmnopqrstuvwxyz" {
		t.Errorf("stdout = %v, want the whole 26 bytes", got["stdout"])
	}
	if got["stderr"] != "zyxwvutsrqponmlkjihgfedcba" {
		t.Errorf("stderr = %v, want the whole 26 bytes", got["stderr"])
	}
	if got["stdout_truncated"] != false || got["stdout_total_bytes"] != float64(26) {
		t.Errorf("a full-budget stdout reported truncation: %v", got)
	}
	if got["stderr_truncated"] != false || got["stderr_total_bytes"] != float64(26) {
		t.Errorf("a full-budget stderr reported truncation: %v", got)
	}
}

// max_output cuts stderr as well as stdout, and the json says so.
func TestContainerExecCaptureJSONTruncatesStderr(t *testing.T) {
	setupProfilesHome(t, nil, "[exec]\nmax_output = 10\n")
	fakeExecIncus(t, `printf 'abcdefghijklmnopqrstuvwxyz' >&2; exit 3`)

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
	if got["stderr"] != "abcde\n[... 16 bytes omitted ...]\nvwxyz" {
		t.Errorf("stderr = %v, want the head, the marker, and the tail", got["stderr"])
	}
	if got["stderr_truncated"] != true || got["stderr_total_bytes"] != float64(26) {
		t.Errorf("truncated stderr reported: %v", got)
	}
	if got["exit_code"] != float64(3) {
		t.Errorf("exit_code = %v, want 3", got["exit_code"])
	}
}

// A command that finishes before the deadline keeps its exit code, and the
// json says it did not time out.
func TestContainerExecCaptureJSONEarlyExitWithTimeout(t *testing.T) {
	setupProfilesHome(t, nil, "[exec]\ntimeout = \"5s\"\n")
	fakeExecIncus(t, `printf out; printf err >&2; exit 3`)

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
	if got["timed_out"] != false {
		t.Errorf("timed_out = %v, want false", got["timed_out"])
	}
	if got["exit_code"] != float64(3) {
		t.Errorf("exit_code = %v, want 3", got["exit_code"])
	}
	if got["stdout"] != "out" || got["stderr"] != "err" {
		t.Errorf("capture = %v / %v, want out / err", got["stdout"], got["stderr"])
	}
}

// raw mode stays quiet when nothing was cut: the note is about truncation,
// not about max_output being set.
func TestContainerExecCaptureRawNoNoteWithoutTruncation(t *testing.T) {
	const output = "abcdefghijklmnopqrstuvwxyz"
	profiles := map[string]string{"full": "[exec]\nmax_output = 0\n"}
	tests := []struct {
		name   string
		config string
		flags  []string
	}{
		{"no [exec]", "", nil},
		{"output fills the limit", "[exec]\nmax_output = 26\n", nil},
		{"profile lifts the limit", "[exec]\nmax_output = 10\n", []string{"--profile", "full"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			setupProfilesHome(t, profiles, tt.config)
			fakeExecIncus(t, "printf "+output)

			args := append([]string{"container", "exec", "c1", "--capture", "--format", "raw"}, tt.flags...)
			var err error
			var stdout string
			stderr := captureOutput(t, &os.Stderr, func() {
				stdout = captureOutput(t, &os.Stdout, func() {
					err = executeArgs(t, append(args, "--", "x")...)
				})
			})
			if err != nil {
				t.Fatalf("exec --capture --format raw: %v", err)
			}
			if stdout != output {
				t.Errorf("stdout = %q, want %q", stdout, output)
			}
			if strings.Contains(stderr, "truncated") {
				t.Errorf("stderr carries a truncation note for a whole stream:\n%s", stderr)
			}
		})
	}
}

// With [exec] limits in effect a failed exec still exits with the command's
// own code, or with the code of a failed Incus call.
func TestContainerExec_LimitsKeepExitCodes(t *testing.T) {
	tests := []struct {
		name   string
		status string
		cases  string
		want   int
	}{
		{"command exits 42", "RUNNING", exitCase(42), 42},
		{"command exits 1 with empty stderr and container gone exits 1", "", exitCase(1), 1},
		{"exec fails with container gone exits 4", "", execFailCase("Instance not found"), 4},
	}
	for _, mode := range [][]string{{"ex-c"}, {"--capture", "--format=raw", "ex-c"}} {
		for _, tt := range tests {
			t.Run(strings.Join(mode, " ")+"/"+tt.name, func(t *testing.T) {
				setupProfilesHome(t, nil, "[exec]\ntimeout = \"30s\"\nmax_output = 10\n")
				fakeIncusCases(t, "ex-c", "", tt.status, tt.cases)
				err := executeArgs(t, append(append([]string{"container", "exec"}, mode...), "--", "true")...)
				if got := ExitCodeFor(err); got != tt.want {
					t.Errorf("exit code = %d (err %v), want %d", got, err, tt.want)
				}
			})
		}
	}
}

func TestContainerExec_TtyIsNotTimedOut(t *testing.T) {
	setupProfilesHome(t, nil, "[exec]\ntimeout = \"100ms\"\n")
	fakeIncusCases(t, "c1", "", "RUNNING",
		`  *"exec "*" timeout "*) exit 9 ;;
  *"exec "*) sleep 0.5; exit 3 ;;
`)

	err := executeArgs(t, "container", "exec", "-t", "c1", "--", "x")
	if got := ExitCodeFor(err); got != 3 {
		t.Fatalf("exit code = %d (err %v), want the command's own 3", got, err)
	}
}

// max_output = 0 in a profile lifts the user config's limit: all output is
// kept and the json has no truncation fields.
func TestContainerExec_ProfileLiftsMaxOutput(t *testing.T) {
	setupProfilesHome(t, map[string]string{"full": "[exec]\nmax_output = 0\n"}, "[exec]\nmax_output = 10\n")
	fakeExecIncus(t, `printf 'abcdefghijklmnopqrstuvwxyz'`)

	var err error
	out := captureOutput(t, &os.Stdout, func() {
		err = executeArgs(t, "container", "exec", "c1", "--profile", "full", "--capture", "--", "x")
	})
	if err != nil {
		t.Fatalf("exec --capture: %v", err)
	}
	var got map[string]any
	if jerr := json.Unmarshal([]byte(out), &got); jerr != nil {
		t.Fatalf("output %q is not JSON: %v", out, jerr)
	}
	want := map[string]any{"stdout": "abcdefghijklmnopqrstuvwxyz", "stderr": "", "exit_code": float64(0), "error": ""}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("exec --capture JSON = %v, want %v", got, want)
	}
}

func TestProfileInfo_PrintsZeroMaxOutput(t *testing.T) {
	profiles := map[string]string{"full": "[exec]\nmax_output = 0\n"}
	out := captureOutput(t, &os.Stdout, func() {
		if err := executeWithProfiles(t, profiles, "", "profile", "info", "full"); err != nil {
			t.Error(err)
		}
	})
	if !strings.Contains(out, "[exec]\nmax_output = 0\n") {
		t.Errorf("coi profile info lacks max_output = 0:\n%s", out)
	}
}
