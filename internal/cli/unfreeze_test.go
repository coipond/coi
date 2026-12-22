package cli

import (
	"os"
	"strings"
	"testing"
)

// Incus matches the `incus list` name argument as a case-insensitive regex:
// an unquoted prefix (c10 for c1) or metacharacter query (cX1 for c.1)
// matched another container, and an anchored query still listed a case
// variant (C1 for c1). getContainerStatus answers only for the exact name.
func TestGetContainerStatus_MatchesTheNameExactly(t *testing.T) {
	tests := []struct {
		name  string
		query string
		cases string
	}{
		{"prefix", "c1", `  *"list c1 --format csv -c s"*) echo Running ;;
`},
		{"metacharacter", "c.1", `  *"list c.1 --format csv -c s"*) echo Running ;;
`},
		{"case variant", "c1", `  *"list ^c1\$ --format=csv --columns=ns"*) echo C1,Running ;;
`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fakeIncusCases(t, tt.query, "", "", tt.cases)
			if _, err := getContainerStatus(tt.query); err == nil || err.Error() != "container not found" {
				t.Errorf("getContainerStatus(%q) error = %v, want \"container not found\"", tt.query, err)
			}
		})
	}
}

func TestGetContainerStatus_ExactNameIsFound(t *testing.T) {
	fakeIncusCases(t, "c1", "", "", `  *"list ^c1\$ --format=csv --columns=ns"*) echo c1,Frozen ;;
`)
	status, err := getContainerStatus("c1")
	if err != nil {
		t.Fatal(err)
	}
	if status != "Frozen" {
		t.Errorf("getContainerStatus(c1) = %q, want Frozen", status)
	}
}

// The kept-after-failed-save cleanup can leave a frozen container with no nft
// policy; unfreeze starts from that state and must not resume without one.
func TestUnfreezeContainer_ReappliesNetworkPolicy(t *testing.T) {
	const name = "coi-abc12345-1"
	for _, tc := range []struct {
		name, mode, wantErr string
		wantPause           bool
	}{
		{name: "open mode applies the policy", mode: "open"},
		{name: "restricted without usable nft refreezes", mode: "restricted", wantErr: "container left frozen", wantPause: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setupProfilesHome(t, nil, "[network]\nmode = \""+tc.mode+
				"\"\nuse_sudo = false\nblock_metadata_endpoint = false\n")
			logPath := fakeIncusCases(t, name, nicBareConfig, "FROZEN", "")

			err := executeArgs(t, "unfreeze", name)
			b, _ := os.ReadFile(logPath)
			log := string(b)
			start := callIndex(log, "start "+name)
			if start < 0 {
				t.Fatalf("want the container resumed; calls:\n%s", log)
			}
			pause := callIndex(log, "pause "+name)
			if tc.wantPause != (pause >= 0) {
				t.Errorf("pause logged = %v, want %v; calls:\n%s", pause >= 0, tc.wantPause, log)
			}
			if pause >= 0 && pause < start {
				t.Errorf("want the refreeze after the resume; calls:\n%s", log)
			}
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Errorf("err = %v, want %q", err, tc.wantErr)
				}
			} else if err != nil {
				t.Errorf("err = %v, want success", err)
			}
		})
	}
}

// A container that is not frozen is refused and left as it is.
func TestUnfreezeContainer_RefusesNotFrozen(t *testing.T) {
	setupProfilesHome(t, nil, "[network]\nmode = \"open\"\nuse_sudo = false\nblock_metadata_endpoint = false\n")
	logPath := fakeIncusCases(t, "coi-abc12345-1", nicBareConfig, "RUNNING", "")

	err := executeArgs(t, "unfreeze", "coi-abc12345-1")
	if err == nil || !strings.Contains(err.Error(), "is not frozen") {
		t.Errorf("err = %v, want the not-frozen error", err)
	}
	b, _ := os.ReadFile(logPath)
	if strings.Contains(string(b), "start coi-abc12345-1") {
		t.Errorf("want the running container untouched; calls:\n%s", b)
	}
}

// Unfreeze-all: a container whose policy cannot be applied stays frozen and
// is named in the exit error; a failure does not stop the others from being
// resumed.
func TestUnfreezeAllFrozen_ExitsErrorOnFailedContainer(t *testing.T) {
	setupProfilesHome(t, nil, "[network]\nmode = \"restricted\"\nuse_sudo = false\nblock_metadata_endpoint = false\n")
	logPath := fakeScopeIncus(t, nil, `coi-aaa11111-1,FROZEN\ncoi-bbb22222-1,FROZEN\n`)

	err := executeArgs(t, "unfreeze")
	if err == nil {
		t.Fatal("want a non-zero exit when a container stays frozen")
	}
	for _, name := range []string{"coi-aaa11111-1", "coi-bbb22222-1"} {
		if !strings.Contains(err.Error(), name) {
			t.Errorf("err = %v, want %s named", err, name)
		}
	}
	b, _ := os.ReadFile(logPath)
	log := string(b)
	for _, name := range []string{"coi-aaa11111-1", "coi-bbb22222-1"} {
		start, pause := callIndex(log, "start "+name), callIndex(log, "pause "+name)
		if start < 0 || pause < start {
			t.Errorf("want %s resumed then refrozen; calls:\n%s", name, log)
		}
	}
}
