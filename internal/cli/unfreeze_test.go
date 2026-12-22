package cli

import (
	"os"
	"strings"
	"testing"
)

// A frozen coi container may hold no nft policy (the kept-after-failed-save
// cleanup removes it while the container stays frozen). Unfreeze must not
// resume it without one: it blocks egress while frozen, resumes, then
// (re)applies the policy; a container whose policy cannot be applied goes
// back to frozen with an error instead of running unfiltered.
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
