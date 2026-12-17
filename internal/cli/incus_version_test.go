package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/coipond/coi/internal/instance"
	"github.com/coipond/coi/internal/session"
)

// fakeVersionIncus puts an incus script on PATH that reports serverVersion
// for `incus version`, succeeds for `incus info` and fails everything else,
// so a command stops right after its startup checks.
func fakeVersionIncus(t *testing.T, serverVersion string) {
	t.Helper()
	t.Setenv("COI_CONTAINER_PREFIX", "")
	dir := t.TempDir()
	script := `#!/bin/sh
case "$*" in
  *version*) printf 'Client version: ` + serverVersion + `\nServer version: ` + serverVersion + `\n' ;;
  *info*) exit 0 ;;
  *) exit 1 ;;
esac
`
	if err := os.WriteFile(filepath.Join(dir, "incus"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
}

func TestStartupPrintsIncusVersionWarning(t *testing.T) {
	commands := map[string]func(t *testing.T) error{
		"shell": func(t *testing.T) error {
			a, cmd, _ := newResumeTestApp(t, "")
			return (&session.Pipeline{}).Run(t.Context(), a.validateEnvPhase(cmd, &shellState{}))
		},
		"run": func(t *testing.T) error {
			a, _, _ := newResumeTestApp(t, "")
			return (&session.Pipeline{}).Run(t.Context(), a.validateEnvRunPhase(&runState{absWorkspace: t.TempDir()}))
		},
		"build": func(t *testing.T) error {
			return executeWithProfiles(t, nil, "", "build")
		},
	}

	for _, tt := range []struct {
		version string
		want    bool
	}{
		{"7.5.1", true},
		{"6.1", true},
		{"7.6.0", false},
		{"8.0", false},
	} {
		for name, run := range commands {
			t.Run(name+"/"+tt.version, func(t *testing.T) {
				fakeVersionIncus(t, tt.version)
				got := captureOutput(t, &os.Stderr, func() { _ = run(t) })
				warned := strings.Contains(got, "WARNING: Incus "+tt.version+" is older than the recommended 7.6")
				if warned != tt.want {
					t.Errorf("warning printed = %v, want %v; stderr:\n%s", warned, tt.want, got)
				}
			})
		}
	}
}

func TestStartupRefusesIncusBelowMinimum(t *testing.T) {
	fakeVersionIncus(t, "6.0.3")
	var err error
	got := captureOutput(t, &os.Stderr, func() { err = checkIncusVersion(instance.Container()) })
	if err == nil || !strings.Contains(err.Error(), "below the minimum required 6.1") {
		t.Errorf("err = %v, want the minimum version error", err)
	}
	if strings.Contains(got, "WARNING") {
		t.Errorf("no warning expected below the minimum; stderr:\n%s", got)
	}
}

// `incus info` and `incus version` each wait for the other to have started:
// run one after the other, the first one times out and the check fails.
func TestStartupRunsIncusChecksConcurrently(t *testing.T) {
	commands := map[string]func(t *testing.T) error{
		"shell": func(t *testing.T) error {
			a, cmd, _ := newResumeTestApp(t, "")
			return (&session.Pipeline{}).Run(t.Context(), a.validateEnvPhase(cmd, &shellState{}))
		},
		"run": func(t *testing.T) error {
			a, _, _ := newResumeTestApp(t, "")
			return (&session.Pipeline{}).Run(t.Context(), a.validateEnvRunPhase(&runState{absWorkspace: t.TempDir()}))
		},
	}
	for name, run := range commands {
		t.Run(name, func(t *testing.T) {
			t.Setenv("COI_CONTAINER_PREFIX", "")
			dir := t.TempDir()
			script := `#!/bin/sh
d=` + dir + `
await() {
  touch "$d/$1"
  i=0
  while [ ! -e "$d/$2" ]; do
    i=$((i+1)); [ "$i" -gt 50 ] && exit 1
    sleep 0.1
  done
}
case "$*" in
  *version*) await version info; printf 'Client version: 7.6.0\nServer version: 7.6.0\n' ;;
  *info*) await info version ;;
  *) exit 1 ;;
esac
`
			if err := os.WriteFile(filepath.Join(dir, "incus"), []byte(script), 0o755); err != nil {
				t.Fatal(err)
			}
			t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
			var err error
			got := captureOutput(t, &os.Stderr, func() { err = run(t) })
			if err != nil && (strings.Contains(err.Error(), "Incus") || strings.Contains(err.Error(), "incus")) {
				t.Errorf("Incus checks failed, want them run side by side: %v\n%s", err, got)
			}
		})
	}
}
