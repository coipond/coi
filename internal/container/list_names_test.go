package container

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// fakeListIncus puts an `incus` on PATH that answers `list` with listOut and
// `query` per the case below, and returns the call log path.
func fakeListIncus(t *testing.T, listOut string) (logPath string) {
	t.Helper()
	out := filepath.Join(t.TempDir(), "list.out")
	if err := os.WriteFile(out, []byte(listOut), 0o644); err != nil {
		t.Fatal(err)
	}
	return fakeIncusScript(t, `case "$*" in
  *" list "*) cat `+out+` ;;
  *"list --format=csv --columns=n --all-projects"*) cat `+out+` ;;
  "query /1.0/instances/gone?"*) echo "Error: Instance not found" >&2; exit 1 ;;
  "query "*) echo '{"status":"Running"}' ;;
esac`)
}

func TestParseNamesCSV(t *testing.T) {
	for in, want := range map[string][]string{
		"":     nil,
		"\n":   nil,
		"c1\n": {"c1"},
		"coi-ab12cd34-1\ncoi-ab12cd34-10\r\n\n  web  \n": {"coi-ab12cd34-1", "coi-ab12cd34-10", "web"},
	} {
		if got := parseNamesCSV(in); !reflect.DeepEqual(got, want) {
			t.Errorf("parseNamesCSV(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestListContainerNames(t *testing.T) {
	logPath := fakeListIncus(t, "coi-ab12cd34-1\ncoi-ab12cd34-2\n")

	names, err := ListContainerNames("^coi-ab12cd34-")
	if err != nil || !reflect.DeepEqual(names, []string{"coi-ab12cd34-1", "coi-ab12cd34-2"}) {
		t.Fatalf("names = %q, %v", names, err)
	}
	if _, err := ListContainerNames(""); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"--project default list ^coi-ab12cd34- --format=csv --columns=n",
		"--project default list --format=csv --columns=n",
	}
	if got := calls(t, logPath); !reflect.DeepEqual(got, want) {
		t.Errorf("calls = %q, want %q", got, want)
	}
}

func TestListContainerNames_Empty(t *testing.T) {
	fakeListIncus(t, "")
	names, err := ListContainerNames("^coi-")
	if err != nil || len(names) != 0 {
		t.Errorf("names = %q, %v", names, err)
	}
}

func TestListContainerNamesAllProjects(t *testing.T) {
	logPath := fakeListIncus(t, "coi-a-1\nweb\n")
	names, err := ListContainerNamesAllProjects()
	if err != nil || !reflect.DeepEqual(names, []string{"coi-a-1", "web"}) {
		t.Fatalf("names = %q, %v", names, err)
	}
	want := []string{"list --format=csv --columns=n --all-projects"}
	if got := calls(t, logPath); !reflect.DeepEqual(got, want) {
		t.Errorf("calls = %q, want %q", got, want)
	}
}

func TestListContainers(t *testing.T) {
	logPath := fakeListIncus(t, "coi-a-1\nweb\ncoi-b-2\n")

	got, err := ListContainers("^coi-")
	if err != nil || !reflect.DeepEqual(got, []string{"coi-a-1", "coi-b-2"}) {
		t.Errorf("ListContainers = %q, %v", got, err)
	}
	if strings.Contains(strings.Join(calls(t, logPath), "\n"), "json") {
		t.Error("ListContainers must not ask for the JSON state")
	}
	if _, err := ListContainers("("); err == nil {
		t.Error("invalid pattern: want error")
	}
}

func TestContainerFullJSON(t *testing.T) {
	logPath := fakeListIncus(t, "")

	if out, err := ContainerFullJSON("c1"); err != nil || strings.TrimSpace(out) != `{"status":"Running"}` {
		t.Errorf("ContainerFullJSON = %q, %v", out, err)
	}
	if got := calls(t, logPath); len(got) != 1 || got[0] != "query /1.0/instances/c1?recursion=1&project=default" {
		t.Errorf("calls = %q", got)
	}
	if _, err := ContainerFullJSON("gone"); !errors.Is(err, ErrContainerNotFound) {
		t.Errorf("missing instance: err = %v, want ErrContainerNotFound", err)
	}
}

func TestParseStatusesCSV(t *testing.T) {
	for in, want := range map[string][]ContainerStatus{
		"":             nil,
		"\n":           nil,
		"c1,STOPPED\n": {{Name: "c1", Status: "STOPPED"}},
		"c1,RUNNING\r\n\nc2,FROZEN\n": {
			{Name: "c1", Status: "RUNNING"}, {Name: "c2", Status: "FROZEN"},
		},
		"bad\n":             {{Name: "bad"}},
		"c1,STOPPED,true\n": {{Name: "c1", Status: "STOPPED", KeyValue: "true"}},
		"c1,RUNNING,\n":     {{Name: "c1", Status: "RUNNING"}},
	} {
		if got := parseStatusesCSV(in); !reflect.DeepEqual(got, want) {
			t.Errorf("parseStatusesCSV(%q) = %v, want %v", in, got, want)
		}
	}
}

func TestListContainerStatuses(t *testing.T) {
	logPath := fakeListIncus(t, "c1,RUNNING\nc2,STOPPED\n")

	got, err := ListContainerStatuses("^coi-")
	want := []ContainerStatus{{Name: "c1", Status: "RUNNING"}, {Name: "c2", Status: "STOPPED"}}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("statuses = %v, %v", got, err)
	}
	if calls := calls(t, logPath); len(calls) != 1 || calls[0] != "--project default list ^coi- --format=csv --columns=ns" {
		t.Errorf("calls = %q", calls)
	}
}

func TestListContainerStatusesKey(t *testing.T) {
	logPath := fakeListIncus(t, "c1,STOPPED,true\nc2,RUNNING,\n")

	got, err := ListContainerStatusesKey("", "user.coi.persistent")
	want := []ContainerStatus{{Name: "c1", Status: "STOPPED", KeyValue: "true"}, {Name: "c2", Status: "RUNNING"}}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("statuses = %v, %v", got, err)
	}
	if calls := calls(t, logPath); len(calls) != 1 || calls[0] != "--project default list --format=csv --columns=ns,user.coi.persistent" {
		t.Errorf("calls = %q", calls)
	}
}

func TestListRunningContainerNames(t *testing.T) {
	t.Setenv("HOME", t.TempDir()) // no freeze locks
	logPath := fakeListIncus(t, "c1,RUNNING\r\n\nbad\nc2,FROZEN\nc3,RUNNING\n")

	names, err := ListRunningContainerNames("")
	if err != nil || !reflect.DeepEqual(names, []string{"c1", "c3"}) {
		t.Fatalf("names = %q, %v", names, err)
	}
	if _, err := ListRunningContainerNames("^coi-"); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"--project default list --format=csv --columns=ns",
		"--project default list ^coi- --format=csv --columns=ns",
	}
	if got := calls(t, logPath); !reflect.DeepEqual(got, want) {
		t.Errorf("calls = %q, want %q", got, want)
	}
}
