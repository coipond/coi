package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// filePushFailCase makes the fake incus fail `file push` with message.
func filePushFailCase(message string) string {
	return `  *"file push "*) echo "Error: ` + message + `" >&2; exit 1 ;;
`
}

func TestFilePush_ExitCodes(t *testing.T) {
	tests := []struct {
		name  string
		cases string
		want  int
	}{
		{"pushed exits 0", "", 0},
		{"daemon down exits 3", filePushFailCase(daemonDown), 3},
		{"missing container exits 4", filePushFailCase("Instance not found"), 4},
		{"refused exits 1", filePushFailCase("Project not found"), 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			setupProfilesHome(t, nil, "")
			fakeIncusCases(t, "ex-c", "", "RUNNING", tt.cases)
			src := filepath.Join(t.TempDir(), "f.txt")
			if err := os.WriteFile(src, []byte("x"), 0o644); err != nil {
				t.Fatal(err)
			}
			err := executeArgs(t, "file", "push", src, "ex-c:/f.txt")
			if got := ExitCodeFor(err); got != tt.want {
				t.Fatalf("exit code = %d (err %v), want %d", got, err, tt.want)
			}
			if tt.want != 0 && !strings.Contains(err.Error(), "failed to push file") {
				t.Errorf("err = %v, want the push failure", err)
			}
		})
	}
}

// A missing local source is a local error: exit 1, and incus is never asked.
func TestFilePush_MissingLocalSourceExits1WithoutIncus(t *testing.T) {
	setupProfilesHome(t, nil, "")
	logPath := fakeIncusCases(t, "ex-c", "", "RUNNING", "")
	err := executeArgs(t, "file", "push", filepath.Join(t.TempDir(), "gone.txt"), "ex-c:/f.txt")
	if got := ExitCodeFor(err); got != ExitGeneric {
		t.Fatalf("exit code = %d (err %v), want %d", got, err, ExitGeneric)
	}
	if b, _ := os.ReadFile(logPath); strings.Contains(string(b), "file push") {
		t.Errorf("incus was called:\n%s", b)
	}
}

// The push -r destination check (incus query) carries its own code: only a
// plain refusal keeps the usage code 2.
func TestFilePushRecursive_DestinationExitCodes(t *testing.T) {
	tests := []struct {
		name  string
		cases string
		want  int
	}{
		{"daemon down exits 3", incusFailCase("query ", daemonDown), 3},
		{"missing container exits 4", incusFailCase("query ", "Instance not found"), 4},
		{"refused exits 2", incusFailCase("query ", "Permission denied"), 2},
		{"existing destination exits 2", "", 2},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			setupProfilesHome(t, nil, "")
			fakeIncusCases(t, "ex-c", "", "RUNNING", tt.cases)
			src := filepath.Join(t.TempDir(), "d")
			if err := os.Mkdir(src, 0o755); err != nil {
				t.Fatal(err)
			}
			err := executeArgs(t, "file", "push", "-r", src, "ex-c:/target")
			if got := ExitCodeFor(err); got != tt.want {
				t.Fatalf("exit code = %d (err %v), want %d", got, err, tt.want)
			}
		})
	}
}

// pastDest makes the destination check pass (the query answers "not found",
// so the target is free) and fails the push itself with message.
func pastDest(message string) string {
	return `  *"query "*) echo "Error: not found" >&2; exit 1 ;;
` + filePushFailCase(message)
}

func TestFilePushRecursive_PushExitCodes(t *testing.T) {
	tests := []struct {
		name  string
		cases string
		want  int
	}{
		{"daemon down exits 3", pastDest(daemonDown), 3},
		{"missing container exits 4", pastDest("Instance not found"), 4},
		{"refused exits 1", pastDest("Project not found"), 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			setupProfilesHome(t, nil, "")
			fakeIncusCases(t, "ex-c", "", "RUNNING", tt.cases)
			src := filepath.Join(t.TempDir(), "d")
			if err := os.Mkdir(src, 0o755); err != nil {
				t.Fatal(err)
			}
			err := executeArgs(t, "file", "push", "-r", src, "ex-c:/target")
			if got := ExitCodeFor(err); got != tt.want {
				t.Fatalf("exit code = %d (err %v), want %d", got, err, tt.want)
			}
			if !strings.Contains(err.Error(), "failed to push directory") {
				t.Errorf("err = %v, want the push failure", err)
			}
		})
	}
}

// filePullCase makes the fake incus fail `file pull` with message.
func filePullFailCase(message string) string {
	return `  *"file pull "*) echo "Error: ` + message + `" >&2; exit 1 ;;
`
}

func TestFilePull_ExitCodes(t *testing.T) {
	tests := []struct {
		name    string
		cases   string
		want    int
		wantNot string
		wantErr string
	}{
		{"daemon down exits 3", filePullFailCase(daemonDown), 3, "", "failed to pull file"},
		{
			"daemon text naming a directory exits 3 without the -r hint",
			filePullFailCase(daemonDown + ": no such file or directory"), 3, "use -r", "failed to pull file",
		},
		{
			"real directory exits 1 with the -r hint",
			filePullFailCase("/x is a directory"), 1, "", "use -r",
		},
		{"missing container exits 4", filePullFailCase("Instance not found"), 4, "", "failed to pull file"},
		{"refused exits 1", filePullFailCase("Project not found"), 1, "", "failed to pull file"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			setupProfilesHome(t, nil, "")
			fakeIncusCases(t, "ex-c", "", "RUNNING", tt.cases)
			err := executeArgs(t, "file", "pull", "ex-c:/x", filepath.Join(t.TempDir(), "out"))
			if got := ExitCodeFor(err); got != tt.want {
				t.Fatalf("exit code = %d (err %v), want %d", got, err, tt.want)
			}
			if tt.wantErr != "" && !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("err = %v, want it to contain %q", err, tt.wantErr)
			}
			if tt.wantNot != "" && strings.Contains(err.Error(), tt.wantNot) {
				t.Errorf("err = %v, must not contain %q", err, tt.wantNot)
			}
		})
	}
}

func TestFilePullRecursive_ExitCodes(t *testing.T) {
	tests := []struct {
		name  string
		cases string
		want  int
	}{
		{"daemon down exits 3", filePullFailCase(daemonDown), 3},
		{"missing container exits 4", filePullFailCase("Instance not found"), 4},
		{"refused exits 1", filePullFailCase("Project not found"), 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			setupProfilesHome(t, nil, "")
			fakeIncusCases(t, "ex-c", "", "RUNNING", tt.cases)
			err := executeArgs(t, "file", "pull", "-r", "ex-c:/d", filepath.Join(t.TempDir(), "out"))
			if got := ExitCodeFor(err); got != tt.want {
				t.Fatalf("exit code = %d (err %v), want %d", got, err, tt.want)
			}
			if !strings.Contains(err.Error(), "failed to pull directory") {
				t.Errorf("err = %v, want the pull failure", err)
			}
		})
	}
}
