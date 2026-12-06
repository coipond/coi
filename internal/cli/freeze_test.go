package cli

import (
	"os"
	"strings"
	"testing"

	"github.com/coipond/coi/internal/session"
	"github.com/spf13/cobra"
)

// freezeTestCmd is a command with a context, as cobra gives RunE.
func freezeTestCmd(t *testing.T) *cobra.Command {
	t.Helper()
	cmd := &cobra.Command{}
	cmd.SetContext(t.Context())
	return cmd
}

func TestFreezeContainer(t *testing.T) {
	tests := []struct {
		name      string
		container string
		status    string
		wantErr   string
		wantCode  int
		wantPause bool
	}{
		{name: "running", container: "coi-abc12345-1", status: "RUNNING", wantPause: true},
		{name: "stopped", container: "coi-abc12345-1", status: "STOPPED", wantErr: "is not running (status: STOPPED)", wantCode: ExitGeneric},
		{name: "frozen", container: "coi-abc12345-1", status: "FROZEN", wantErr: "is already frozen", wantCode: ExitGeneric},
		{name: "missing", container: "coi-abc12345-1", wantErr: "container coi-abc12345-1 not found", wantCode: ExitContainerNotFound},
		{name: "not coi", container: "web-db", status: "RUNNING", wantErr: "is not a Coi container", wantCode: ExitGeneric},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("COI_CONTAINER_PREFIX", "")
			logPath := fakeIncusCases(t, tt.container, "", tt.status, "")

			var err error
			stderr := captureOutput(t, &os.Stderr, func() {
				err = freezeContainer(freezeTestCmd(t), tt.container)
			})

			b, _ := os.ReadFile(logPath)
			calls := string(b)
			paused := strings.Contains(calls, "pause "+tt.container)
			if paused != tt.wantPause {
				t.Errorf("paused = %v, want %v; calls:\n%s", paused, tt.wantPause, calls)
			}
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("freezeContainer() = %v", err)
				}
				if !strings.Contains(calls, "user.coi.state_reason=user") {
					t.Errorf("freeze reason not recorded; calls:\n%s", calls)
				}
				if !strings.Contains(stderr, "coi unfreeze "+tt.container) {
					t.Errorf("stderr = %q, want the unfreeze hint", stderr)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("freezeContainer() = %v, want %q", err, tt.wantErr)
			}
			if got := ExitCodeFor(err); got != tt.wantCode {
				t.Errorf("ExitCodeFor() = %d, want %d", got, tt.wantCode)
			}
			if strings.Contains(calls, "config set") {
				t.Errorf("a refused freeze recorded a reason; calls:\n%s", calls)
			}
		})
	}
}

func TestWorkspaceFreezeTarget(t *testing.T) {
	t.Setenv("COI_CONTAINER_PREFIX", "")
	ws := t.TempDir()
	slot1 := session.ContainerName(ws, "", 1)
	slot2 := session.ContainerName(ws, "", 2)
	other := session.ContainerName(t.TempDir(), "", 1)

	// listing writes the `incus list` cases for containers given as
	// "name,STATUS" lines.
	listing := func(lines ...string) string {
		var names, statuses []string
		for _, l := range lines {
			name, _, _ := strings.Cut(l, ",")
			names = append(names, name)
			statuses = append(statuses, l)
		}
		return `  *"--columns=ns"*) printf '` + strings.Join(statuses, `\n`) + `\n' ;;
  *"--columns=n"*) printf '` + strings.Join(names, `\n`) + `\n' ;;
`
	}

	tests := []struct {
		name     string
		slot     int
		cases    string
		want     string
		wantErr  string
		wantCode int
	}{
		{name: "only running", cases: listing(slot1+",STOPPED", slot2+",RUNNING", other+",RUNNING"), want: slot2},
		{name: "slot", slot: 1, cases: listing(slot1+",STOPPED", slot2+",RUNNING"), want: slot1},
		{name: "none running", cases: listing(slot1+",STOPPED", other+",RUNNING"), wantErr: "no running container for workspace", wantCode: ExitContainerNotFound},
		{name: "several running", cases: listing(slot1+",RUNNING", slot2+",RUNNING"), wantErr: slot1 + "\n  " + slot2, wantCode: ExitUsage},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fakeIncusCases(t, "", "", "", tt.cases)
			a := &App{workspace: ws, slot: tt.slot}

			got, err := a.workspaceFreezeTarget()
			if tt.wantErr == "" {
				if err != nil || got != tt.want {
					t.Fatalf("workspaceFreezeTarget() = %q, %v, want %q", got, err, tt.want)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("workspaceFreezeTarget() = %q, %v, want error %q", got, err, tt.wantErr)
			}
			if code := ExitCodeFor(err); code != tt.wantCode {
				t.Errorf("ExitCodeFor() = %d, want %d", code, tt.wantCode)
			}
		})
	}
}

func TestFreezeCommandRefusesNameWithSlot(t *testing.T) {
	logPath := fakeIncusLog(t)
	err := executeWithProfiles(t, nil, "", "freeze", "coi-abc12345-1", "--slot", "2")
	if err == nil || !strings.Contains(err.Error(), "not both") {
		t.Fatalf("coi freeze <name> --slot 2 = %v, want a usage error", err)
	}
	if code := ExitCodeFor(err); code != ExitUsage {
		t.Errorf("ExitCodeFor() = %d, want %d", code, ExitUsage)
	}
	if b, _ := os.ReadFile(logPath); strings.Contains(string(b), "pause") {
		t.Errorf("refused freeze paused a container; calls:\n%s", b)
	}
}

// jsonListCase is a fakeIncusCases line for the alias resolver's
// `incus list --format=json`.
func jsonListCase(json string) string {
	return `  *"--format=json"*) echo '` + json + `' ;;
`
}

// assertPaused fails unless the incus log holds `pause name`, and no other
// pause when name is "".
func assertPaused(t *testing.T, logPath, name string) {
	t.Helper()
	b, _ := os.ReadFile(logPath)
	calls := string(b)
	if name == "" {
		if strings.Contains(calls, "pause") {
			t.Errorf("want no pause; calls:\n%s", calls)
		}
		return
	}
	if !strings.Contains(calls, "pause "+name+"\n") {
		t.Errorf("want pause %s; calls:\n%s", name, calls)
	}
}

func TestFreezeCommandTargets(t *testing.T) {
	t.Setenv("COI_CONTAINER_PREFIX", "")
	const coiName = "coi-abc12345-1"

	t.Run("alias", func(t *testing.T) {
		logPath := fakeIncusCases(t, coiName, "", "RUNNING",
			jsonListCase(`[{"name":"`+coiName+`","status":"Running","config":{"user.coi.alias":"myproj"}}]`))
		if err := executeWithProfiles(t, nil, "", "freeze", "myproj"); err != nil {
			t.Fatalf("coi freeze myproj = %v", err)
		}
		assertPaused(t, logPath, coiName)
	})

	t.Run("non-coi container", func(t *testing.T) {
		logPath := fakeIncusCases(t, "foreign-web", "", "RUNNING", jsonListCase(`[]`))
		err := executeWithProfiles(t, nil, "", "freeze", "foreign-web")
		if err == nil || !strings.Contains(err.Error(), "foreign-web is not a Coi container") {
			t.Fatalf("coi freeze foreign-web = %v, want the non-coi refusal", err)
		}
		assertPaused(t, logPath, "")
	})

	t.Run("unknown name", func(t *testing.T) {
		logPath := fakeIncusCases(t, "foreign-web", "", "RUNNING", jsonListCase(`[]`))
		err := executeWithProfiles(t, nil, "", "freeze", "nope")
		if err == nil || !strings.Contains(err.Error(), `"nope" not found`) {
			t.Fatalf("coi freeze nope = %v, want not found", err)
		}
		assertPaused(t, logPath, "")
	})

	t.Run("defaults profile session_name", func(t *testing.T) {
		ws := t.TempDir()
		want := session.ContainerName(ws, "team", 1)
		logPath := fakeIncusCases(t, want, "", "RUNNING", "")
		profiles := map[string]string{"team": "[container]\nsession_name = \"team\"\n"}
		err := executeWithProfiles(t, profiles, "[defaults]\nprofile = \"team\"\n",
			"freeze", "--workspace", ws, "--slot", "1")
		if err != nil {
			t.Fatalf("coi freeze --slot 1 = %v", err)
		}
		assertPaused(t, logPath, want)
	})

	t.Run("negative slot", func(t *testing.T) {
		logPath := fakeIncusLog(t)
		err := executeWithProfiles(t, nil, "", "freeze", "--workspace", t.TempDir(), "--slot", "-1")
		if code := ExitCodeFor(err); code != ExitUsage || !strings.Contains(err.Error(), "invalid --slot -1") {
			t.Fatalf("coi freeze --slot -1 = %v (exit %d), want a usage error", err, code)
		}
		assertPaused(t, logPath, "")
	})
}
