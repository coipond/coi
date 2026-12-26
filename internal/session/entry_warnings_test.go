package session

import (
	"os"
	"strings"
	"testing"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/logger"
)

// coi shell shows, once, an entry that names a host address and opens no port
// on it, and its session log has it too. ConfigureContainer shows it as well.
func TestNetworkSetup_WarnsClosedHostAddress(t *testing.T) {
	const want = "names an address of this host and opens no port on it"
	for _, tc := range []struct {
		name, entry string
		cfg         config.NetworkConfig
	}{
		{"restricted", "[[network.hosts]] entry 127.0.0.1", config.NetworkConfig{
			Mode: config.NetworkModeRestricted, Hosts: []config.HostEntry{{IP: "127.0.0.1", Hostnames: []string{"h"}}},
		}},
		{"allowlist", "allowed_domains entry 127.0.0.1", config.NetworkConfig{
			Mode: config.NetworkModeAllowlist, AllowedDomains: []string{"127.0.0.1"},
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assertOne := func(where, out string) {
				t.Helper()
				if strings.Count(out, want) != 1 || !strings.Contains(out, "Warning: "+tc.entry+" "+want) {
					t.Errorf("%s: want one warning for %s, got:\n%s", where, tc.entry, out)
				}
			}
			var shown []string
			show := func(msg string) { shown = append(shown, msg) }

			fakeBridgeHost(t, "coi-warn-1", "incusbr0")
			sessionLog := logger.New("coi-warn-1", t.TempDir())
			st := &setupState{
				opts:   SetupOptions{Logger: show, Network: NetworkOptions{Config: &tc.cfg}},
				result: &SetupResult{ContainerName: "coi-warn-1", Logger: sessionLog},
			}
			if _, err := st.phaseSetupNetwork(t.Context()); err != nil {
				t.Fatal(err)
			}
			_ = sessionLog.Close()
			logged, err := os.ReadFile(sessionLog.ErrPath())
			if err != nil {
				t.Fatal(err)
			}
			assertOne("coi shell output", strings.Join(shown, "\n"))
			assertOne("session log", string(logged))

			shown = nil
			if _, err := ConfigureContainer(t.Context(), ConfigureOptions{
				ContainerName: "coi-warn-1", NetworkConfig: &tc.cfg, Logger: show,
			}); err != nil && !strings.Contains(err.Error(), "probe container") {
				t.Fatal(err)
			}
			assertOne("ConfigureContainer output", strings.Join(shown, "\n"))
		})
	}
}

// coi shell shows, once, an allowlisted name that resolves to an address of
// this host, on screen and in the session log. ConfigureContainer shows it
// too.
func TestNetworkSetup_WarnsResolvedHostAddress(t *testing.T) {
	const want = "Warning: allowed_domains name localhost resolves to 127.0.0.1, an address of this host"
	cfg := config.NetworkConfig{Mode: config.NetworkModeAllowlist, AllowedDomains: []string{"localhost"}}
	assertOne := func(where, out string) {
		t.Helper()
		if strings.Count(out, want) != 1 {
			t.Errorf("%s: want one warning, got:\n%s", where, out)
		}
	}
	var shown []string
	show := func(msg string) { shown = append(shown, msg) }

	fakeBridgeHost(t, "coi-warn-2", "incusbr0")
	sessionLog := logger.New("coi-warn-2", t.TempDir())
	st := &setupState{
		opts:   SetupOptions{Logger: show, Network: NetworkOptions{Config: &cfg}},
		result: &SetupResult{ContainerName: "coi-warn-2", Logger: sessionLog},
	}
	if _, err := st.phaseSetupNetwork(t.Context()); err != nil {
		t.Fatal(err)
	}
	_ = sessionLog.Close()
	logged, err := os.ReadFile(sessionLog.ErrPath())
	if err != nil {
		t.Fatal(err)
	}
	assertOne("coi shell output", strings.Join(shown, "\n"))
	assertOne("session log", string(logged))

	shown = nil
	if _, err := ConfigureContainer(t.Context(), ConfigureOptions{
		ContainerName: "coi-warn-2", NetworkConfig: &cfg, Logger: show,
	}); err != nil && !strings.Contains(err.Error(), "probe container") {
		t.Fatal(err)
	}
	assertOne("ConfigureContainer output", strings.Join(shown, "\n"))
}
