package cli

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// containerInfoJSONCases answers the JSON query of `coi container info
// --format json` with an instance record, and fails `--format=json` on
// `incus info` the way the incus client does: that command has no --format
// flag, so the old path that passed one could never work.
const containerInfoJSONCases = `  *"query /1.0/instances/"*) echo '{"name":"ex-c","status":"Running"}' ;;
  *"info ex-c"*"--format=json"*) echo "Error: unknown flag: --format" >&2; exit 1 ;;
`

func TestContainerInfo_JSON(t *testing.T) {
	for _, flags := range [][]string{{"--format", "json"}, {"--json"}} {
		t.Run(strings.Join(flags, " "), func(t *testing.T) {
			setupProfilesHome(t, nil, "")
			logPath := fakeIncusCases(t, "ex-c", "", "RUNNING", containerInfoJSONCases)
			var err error
			out := captureOutput(t, &os.Stdout, func() {
				err = executeArgs(t, append([]string{"container", "info", "ex-c"}, flags...)...)
			})
			if err != nil {
				t.Fatalf("coi container info %v = %v", flags, err)
			}
			var inst map[string]any
			if json.Unmarshal([]byte(out), &inst) != nil {
				t.Fatalf("stdout is not valid JSON: %q", out)
			}
			if inst["name"] != "ex-c" {
				t.Errorf("name = %v, want ex-c", inst["name"])
			}
			b, _ := os.ReadFile(logPath)
			if !strings.Contains(string(b), "query /1.0/instances/ex-c?recursion=1&project=default") {
				t.Errorf("want the instance API query scoped to the default project, calls:\n%s", b)
			}
		})
	}
}

func TestContainerInfo_JSONUsesConfiguredProject(t *testing.T) {
	setupProfilesHome(t, nil, "[incus]\nproject = \"p1\"\n")
	logPath := fakeIncusCases(t, "ex-c", "", "RUNNING", containerInfoJSONCases)
	var err error
	captureOutput(t, &os.Stdout, func() {
		err = executeArgs(t, "container", "info", "ex-c", "--json")
	})
	if err != nil {
		t.Fatalf("coi container info --json = %v", err)
	}
	b, _ := os.ReadFile(logPath)
	if !strings.Contains(string(b), "query /1.0/instances/ex-c?recursion=1&project=p1") {
		t.Errorf("want the query scoped to project p1, calls:\n%s", b)
	}
}

func TestContainerInfo_UnknownNameMatchesTextMode(t *testing.T) {
	cases := `  *"info ex-c"*) echo "Error: Instance not found" >&2; exit 1 ;;
  *"query /1.0/instances/"*) echo "Error: Instance not found" >&2; exit 1 ;;
`
	setupProfilesHome(t, nil, "")
	fakeIncusCases(t, "ex-c", "", "RUNNING", cases)
	var textErr, jsonErr error
	captureOutput(t, &os.Stdout, func() {
		textErr = executeArgs(t, "container", "info", "ex-c")
	})
	jsonOut := captureOutput(t, &os.Stdout, func() {
		jsonErr = executeArgs(t, "container", "info", "ex-c", "--format", "json")
	})
	if textErr == nil || jsonErr == nil {
		t.Fatalf("both modes must fail on an unknown name: text %v, json %v", textErr, jsonErr)
	}
	if ExitCodeFor(textErr) != ExitCodeFor(jsonErr) {
		t.Errorf("exit codes differ: text %d, json %d", ExitCodeFor(textErr), ExitCodeFor(jsonErr))
	}
	if textErr.Error() != jsonErr.Error() {
		t.Errorf("errors differ:\ntext: %v\njson: %v", textErr, jsonErr)
	}
	if jsonOut != "" {
		t.Errorf("stdout must hold only JSON; on failure got: %q", jsonOut)
	}
}
