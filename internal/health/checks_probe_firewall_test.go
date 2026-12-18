package health

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/coipond/coi/internal/container"
	"github.com/coipond/coi/internal/logger"
)

// applyProbeFirewall splits the entry point's warnings. One that left the path
// closed (no forward rule added) aborts the probe: testing DNS and HTTPS
// through a closed path would report the container, not the firewall. A
// warning that left the path open (hairpin block, base rules) comes back as a
// note — the old code ran the tests and reported the warning with the outcome.
func TestApplyProbeFirewall_ClassifiesWarnings(t *testing.T) {
	orig := ensureOpenConnectivity
	t.Cleanup(func() { ensureOpenConnectivity = orig })
	tests := []struct {
		name     string
		warns    []string
		pathOpen bool
		wantFail bool
		wantMsg  string
	}{
		{
			name:     "no problems",
			pathOpen: true,
		},
		{
			name:     "no forward rule added",
			warns:    []string{"Warning: could not add open mode rules: nft failed\non retry"},
			wantFail: true,
			wantMsg:  "Failed to apply firewall rules: could not add open mode rules: nft failed on retry",
		},
		{
			name:     "hairpin block failed",
			warns:    []string{"Warning: failed to install the hairpin block for 10.0.0.5: sudo failed"},
			pathOpen: true,
			wantMsg:  "failed to install the hairpin block for 10.0.0.5: sudo failed",
		},
		{
			name:     "base rules failed",
			warns:    []string{"Warning: could not ensure the nft base rules: permission denied"},
			pathOpen: true,
			wantMsg:  "could not ensure the nft base rules: permission denied",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var cleaned bool
			ensureOpenConnectivity = func(_ string, log *logger.SessionLogger) (func(), bool) {
				for _, w := range tt.warns {
					log.Errorf("%s", w)
				}
				return func() { cleaned = true }, tt.pathOpen
			}

			cleanup, fail, notes := applyProbeFirewall("probe")
			if cleanup == nil {
				t.Fatal("cleanup must never be nil")
			}
			cleanup()
			if !cleaned {
				t.Error("cleanup must run on every path")
			}
			if tt.wantFail {
				if fail == nil {
					t.Fatalf("a closed path must abort the probe, got notes %v", notes)
				}
				if fail.Name != "container_connectivity" || fail.Status != StatusWarning {
					t.Errorf("fail = %s/%s, want container_connectivity/warning", fail.Name, fail.Status)
				}
				if fail.Message != tt.wantMsg {
					t.Errorf("message = %q, want %q", fail.Message, tt.wantMsg)
				}
				return
			}
			if fail != nil {
				t.Fatalf("an open path must not abort the probe, got %q", fail.Message)
			}
			if got := strings.Join(notes, "; "); got != tt.wantMsg {
				t.Errorf("notes = %q, want %q", got, tt.wantMsg)
			}
		})
	}
}

// A warning that did not stop the probe is appended to whatever the tests
// found, so coi health shows both.
func TestAppendNotes(t *testing.T) {
	base := HealthCheck{
		Name: "container_connectivity", Status: StatusOK,
		Message: "Container connectivity working",
	}
	got := appendNotes(base, []string{
		"failed to install the hairpin block for 10.0.0.5: sudo failed",
		"could not ensure the nft base rules: permission denied",
	}).Message
	want := "Container connectivity working; failed to install the hairpin block for 10.0.0.5: sudo failed; " +
		"could not ensure the nft base rules: permission denied"
	if got != want {
		t.Errorf("message = %q, want %q", got, want)
	}
	if m := appendNotes(base, nil).Message; m != "Container connectivity working" {
		t.Errorf("no notes must leave the message alone, got %q", m)
	}
}

// fakeProbeIncus is the incus a connectivity probe needs without a real
// container: the image is there, the instance has a lease, and the exec calls
// answer the ready probe (exit 0), getent and curl. Every call is logged;
// returns the log path.
func fakeProbeIncus(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	logPath := filepath.Join(dir, "calls.log")
	script := "#!/bin/sh\necho \"$*\" >> " + logPath + "\ncase \"$*\" in\n" +
		`*"image list"*) echo '[{"fingerprint":"f00d","aliases":[{"name":"coi-default"}]}]' ;;` + "\n" +
		`*"query /1.0/instances"*) echo '{"name":"probe","state":{"network":{"eth0":{"host_name":"vethx","addresses":[{"family":"inet","address":"10.0.0.5"}]}}}}' ;;` + "\n" +
		`*"getent"*) echo "198.51.100.7 api.anthropic.com" ;;` + "\n" +
		`*"curl"*) echo "200" ;;` + "\n" +
		"esac\nexit 0\n"
	if err := os.WriteFile(filepath.Join(dir, "incus"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return logPath
}

// probeTestCalls counts the `incus exec` calls of the probe's own tests (its
// getent and curl). The readiness probe execs too, before the firewall step.
func probeTestCalls(t *testing.T, logPath string) int {
	t.Helper()
	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	var n int
	for _, line := range strings.Split(string(data), "\n") {
		if strings.Contains(line, "exec") &&
			(strings.Contains(line, "getent") || strings.Contains(line, "curl")) {
			n++
		}
	}
	return n
}

// The probe's own call site, with the launcher and the connectivity entry point
// stubbed: the firewall cleanup runs, a path that stayed closed ends the probe
// before its tests, and a warning that left the path open is kept next to the
// verdict.
func TestCheckContainerConnectivity_FirewallCallSite(t *testing.T) {
	origLaunch, origOpen := probeLaunch, ensureOpenConnectivity
	t.Cleanup(func() { probeLaunch, ensureOpenConnectivity = origLaunch, origOpen })
	probeLaunch = func(string, string, string, bool, func() error, container.HardeningPolicy) error {
		return nil
	}

	t.Run("closed path ends the probe", func(t *testing.T) {
		logPath := fakeProbeIncus(t)
		var cleaned bool
		ensureOpenConnectivity = func(_ string, log *logger.SessionLogger) (func(), bool) {
			log.Errorf("Warning: could not add open mode rules: nft refused")
			return func() { cleaned = true }, false
		}

		got := CheckContainerConnectivity("coi-default", container.DefaultHardeningPolicy())
		if !cleaned {
			t.Error("the cleanup must run on every path")
		}
		want := "Failed to apply firewall rules: could not add open mode rules: nft refused"
		if got.Message != want {
			t.Errorf("message = %q, want %q", got.Message, want)
		}
		if n := probeTestCalls(t, logPath); n != 0 {
			t.Errorf("a closed path must stop the probe before its tests, %d test exec calls", n)
		}
	})

	t.Run("open-path note joins the verdict", func(t *testing.T) {
		fakeProbeIncus(t)
		var cleaned bool
		ensureOpenConnectivity = func(_ string, log *logger.SessionLogger) (func(), bool) {
			log.Errorf("Warning: failed to install the hairpin block for 10.0.0.5: sudo refused")
			return func() { cleaned = true }, true
		}

		got := CheckContainerConnectivity("coi-default", container.DefaultHardeningPolicy())
		if !cleaned {
			t.Error("the cleanup must run on every path")
		}
		if got.Status != StatusOK {
			t.Errorf("status = %s, want ok: %q", got.Status, got.Message)
		}
		want := "DNS and HTTP working (status 200); " +
			"failed to install the hairpin block for 10.0.0.5: sudo refused"
		if got.Message != want {
			t.Errorf("message = %q, want %q", got.Message, want)
		}
	})
}

// coi health prints the message on one line: the doubled "Warning: " prefix the
// Manager adds is dropped and newlines inside a command's output are flattened.
func TestApplyProbeFirewall_CleansWarningText(t *testing.T) {
	orig := ensureOpenConnectivity
	t.Cleanup(func() { ensureOpenConnectivity = orig })
	ensureOpenConnectivity = func(_ string, log *logger.SessionLogger) (func(), bool) {
		log.Errorf("Warning: could not add open mode rules: nft failed\nsecond line")
		return func() {}, false
	}
	_, fail, _ := applyProbeFirewall("probe")
	if fail == nil {
		t.Fatal("a closed path must produce a failing check")
	}
	if strings.Contains(fail.Message, "Warning: ") {
		t.Errorf("message doubles the prefix: %q", fail.Message)
	}
	if strings.Contains(fail.Message, "\n") {
		t.Errorf("message keeps a raw newline: %q", fail.Message)
	}
}
