package image

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// writePowerWrappers runs the REAL configure_power_wrappers from build.sh
// with /usr/local redirected into root and returns the bin dir.
func writePowerWrappers(t *testing.T, root string) string {
	t.Helper()
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not available")
	}
	driver := `set -euo pipefail
log() { :; }
source <(sed -n "/^configure_power_wrappers()/,/^}/p" "$1" | sed "s#/usr/local/#$ROOT/usr/local/#g")
mkdir -p "$ROOT/usr/local/bin"
configure_power_wrappers
`
	cmd := exec.Command("bash", "-c", driver, "bash", writeBuildScript(t))
	cmd.Env = append(os.Environ(), "ROOT="+root)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("configure_power_wrappers failed: %v\n%s", err, out)
	}
	return filepath.Join(root, "usr", "local", "bin")
}

// runWrapper runs one wrapper with a fake sudo on PATH: sudoOK decides
// whether `sudo -n true` passes; the fake logs every call it gets.
func runWrapper(t *testing.T, bin, name string, sudoOK bool, args ...string) (string, string, string, int) {
	t.Helper()
	fake := t.TempDir()
	log := filepath.Join(fake, "sudo.log")
	rc := "1"
	if sudoOK {
		rc = "0"
	}
	script := "#!/bin/bash\necho \"$*\" >> " + log + "\n[ \"$*\" = \"-n true\" ] && exit " + rc + "\nexit 0\n"
	if err := os.WriteFile(filepath.Join(fake, "sudo"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(filepath.Join(bin, name), args...)
	cmd.Env = append(os.Environ(), "PATH="+fake+":"+os.Getenv("PATH"))
	var stdout, stderr strings.Builder
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	code := 0
	if exitErr, ok := err.(*exec.ExitError); ok {
		code = exitErr.ExitCode()
	} else if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	calls, _ := os.ReadFile(log)
	return stdout.String(), stderr.String(), string(calls), code
}

// With sudo every wrapper hands over to coi-power; reboot reboots, the rest
// power off.
func TestPowerWrappers_WithSudo(t *testing.T) {
	bin := writePowerWrappers(t, t.TempDir())
	for _, name := range []string{"poweroff", "halt", "shutdown", "close", "stop", "reboot"} {
		want := "/libexec/coi-power poweroff"
		if name == "reboot" {
			want = "/libexec/coi-power reboot"
		}
		out, _, calls, code := runWrapper(t, bin, name, true)
		if code != 0 {
			t.Errorf("%s: exit %d, want 0\n%s", name, code, out)
		}
		if !strings.Contains(calls, want) {
			t.Errorf("%s: sudo calls %q, want one ending in %q", name, calls, want)
		}
	}
}

// Without sudo a wrapper says how to stop the session and never calls
// coi-power.
func TestPowerWrappers_WithoutSudo(t *testing.T) {
	bin := writePowerWrappers(t, t.TempDir())
	for _, name := range []string{"poweroff", "close", "reboot"} {
		_, stderr, calls, code := runWrapper(t, bin, name, false)
		if code == 0 {
			t.Errorf("%s: want a non-zero exit without sudo", name)
		}
		if !strings.Contains(stderr, name+": no sudo in this session") || !strings.Contains(stderr, "coi shutdown") {
			t.Errorf("%s: stderr %q must explain how to stop the session", name, stderr)
		}
		if strings.Contains(calls, "coi-power") {
			t.Errorf("%s: coi-power must not run without sudo, sudo calls %q", name, calls)
		}
	}
}

// The shutdown forms that name the immediate action hand over to coi-power
// like a bare call does.
func TestPowerWrappers_ShutdownNowForms(t *testing.T) {
	bin := writePowerWrappers(t, t.TempDir())
	for _, args := range [][]string{{"now"}, {"-h", "now"}} {
		out, _, calls, code := runWrapper(t, bin, "shutdown", true, args...)
		if code != 0 {
			t.Errorf("shutdown %s: exit %d, want 0\n%s", strings.Join(args, " "), code, out)
		}
		if !strings.Contains(calls, "/libexec/coi-power poweroff") {
			t.Errorf("shutdown %s: sudo calls %q, want one ending in %q",
				strings.Join(args, " "), calls, "/libexec/coi-power poweroff")
		}
	}
}

// --help prints what the command does and its accepted forms on stdout and
// exits 0 without touching sudo or the power path, whether or not sudo is
// available.
func TestPowerWrappers_Help(t *testing.T) {
	bin := writePowerWrappers(t, t.TempDir())
	for _, name := range []string{"poweroff", "halt", "shutdown", "close", "stop", "reboot"} {
		what := "powers this coi container off"
		accepted := "no arguments or --help"
		if name == "reboot" {
			what = "reboots this coi container"
		}
		if name == "shutdown" {
			accepted = "no arguments, 'now', '-h now' or --help"
		}
		for _, sudoOK := range []bool{true, false} {
			stdout, stderr, calls, code := runWrapper(t, bin, name, sudoOK, "--help")
			if code != 0 {
				t.Errorf("%s --help (sudo=%v): exit %d, want 0", name, sudoOK, code)
			}
			if want := name + ": " + what; !strings.Contains(stdout, want) {
				t.Errorf("%s --help: stdout %q must say %q", name, stdout, want)
			}
			if want := "Accepted: " + accepted; !strings.Contains(stdout, want) {
				t.Errorf("%s --help: stdout %q must say %q", name, stdout, want)
			}
			if stderr != "" {
				t.Errorf("%s --help: stderr %q, want empty", name, stderr)
			}
			if calls != "" {
				t.Errorf("%s --help: sudo must not be called, got %q", name, calls)
			}
		}
	}
}

// Any other argument is rejected on stderr naming the command, the rejected
// arguments and the accepted forms, exits 2, and never touches sudo or the
// power path.
func TestPowerWrappers_RejectedArguments(t *testing.T) {
	bin := writePowerWrappers(t, t.TempDir())
	cases := []struct {
		name string
		args []string
	}{
		{"shutdown", []string{"-c"}},
		{"shutdown", []string{"+10"}},
		{"shutdown", []string{"0"}},
		{"shutdown", []string{"-r", "now"}},
		{"shutdown", []string{"-h"}},
		{"shutdown", []string{"-h", "+10"}},
		{"shutdown", []string{"now", "extra"}},
		{"shutdown", []string{"--help", "extra"}},
		{"poweroff", []string{"-f"}},
		{"poweroff", []string{"now"}},
		{"poweroff", []string{"-h", "now"}},
		{"reboot", []string{"-f"}},
		{"reboot", []string{"--help", "extra"}},
		{"halt", []string{"now"}},
		{"close", []string{"now"}},
		{"stop", []string{"now"}},
	}
	for _, tc := range cases {
		accepted := "no arguments or --help"
		if tc.name == "shutdown" {
			accepted = "no arguments, 'now', '-h now' or --help"
		}
		args := strings.Join(tc.args, " ")
		want := fmt.Sprintf("%s: unsupported arguments: %s (accepted: %s)", tc.name, args, accepted)
		for _, sudoOK := range []bool{true, false} {
			_, stderr, calls, code := runWrapper(t, bin, tc.name, sudoOK, tc.args...)
			if code != 2 {
				t.Errorf("%s %s (sudo=%v): exit %d, want 2", tc.name, args, sudoOK, code)
			}
			if !strings.Contains(stderr, want) {
				t.Errorf("%s %s (sudo=%v): stderr %q, want it to contain %q", tc.name, args, sudoOK, stderr, want)
			}
			if calls != "" {
				t.Errorf("%s %s: sudo must not be called, got %q", tc.name, args, calls)
			}
		}
	}
}
