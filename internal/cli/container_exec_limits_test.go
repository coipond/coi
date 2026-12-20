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
