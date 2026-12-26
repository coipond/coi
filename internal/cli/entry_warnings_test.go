package cli

import (
	"os"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/coipond/coi/internal/config"
)

// coi run and coi container start/launch print, once and on stderr, an entry
// that names a host address and opens no port on it.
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
			for path, setup := range map[string]func(*App) error{
				"coi run": func(a *App) error {
					_, err := a.applyNetworkIsolation(t.Context(), "coi-warn-1")
					return err
				},
				"coi container start": func(a *App) error {
					cmd := &cobra.Command{}
					cmd.SetContext(t.Context())
					return a.isolateStartedContainer(cmd, "coi-warn-1", false)
				},
			} {
				fakeBridgeHost(t, "coi-warn-1", "incusbr0")
				a := restrictedApp()
				a.cfg.Network = tc.cfg
				var err error
				out := captureOutput(t, &os.Stderr, func() { err = setup(a) })
				if err != nil {
					t.Fatalf("%s: %v", path, err)
				}
				if strings.Count(out, want) != 1 || !strings.Contains(out, "\nWarning: "+tc.entry+" "+want) {
					t.Errorf("%s: want one warning for %s, stderr:\n%s", path, tc.entry, out)
				}
			}
		})
	}
}

// coi run and coi container start/launch print, once and on stderr, the
// warning for an allowlisted name that resolves to an address of this host.
func TestNetworkSetup_WarnsResolvedHostAddress(t *testing.T) {
	const want = "Warning: allowed_domains name localhost resolves to 127.0.0.1, an address of this host"
	cfg := config.NetworkConfig{Mode: config.NetworkModeAllowlist, AllowedDomains: []string{"localhost"}}
	for path, setup := range map[string]func(*App) error{
		"coi run": func(a *App) error {
			_, err := a.applyNetworkIsolation(t.Context(), "coi-warn-2")
			return err
		},
		"coi container start": func(a *App) error {
			cmd := &cobra.Command{}
			cmd.SetContext(t.Context())
			return a.isolateStartedContainer(cmd, "coi-warn-2", false)
		},
	} {
		t.Run(path, func(t *testing.T) {
			fakeBridgeHost(t, "coi-warn-2", "incusbr0")
			a := restrictedApp()
			a.cfg.Network = cfg
			var err error
			out := captureOutput(t, &os.Stderr, func() { err = setup(a) })
			if err != nil {
				t.Fatalf("%s: %v", path, err)
			}
			if strings.Count(out, want) != 1 {
				t.Errorf("%s: want one warning, stderr:\n%s", path, out)
			}
		})
	}
}

// allow_host_access opens the host whatever the entries say, so the closed
// host-address warning is false and nothing is printed.
func TestNetworkSetup_ClosedHostSilencedByHostAccess(t *testing.T) {
	const want = "names an address of this host and opens no port on it"
	on := true
	cfg := config.NetworkConfig{
		Mode:            config.NetworkModeRestricted,
		AllowHostAccess: &on,
		Hosts:           []config.HostEntry{{IP: "127.0.0.1", Hostnames: []string{"h"}}},
	}
	for path, setup := range map[string]func(*App) error{
		"coi run": func(a *App) error {
			_, err := a.applyNetworkIsolation(t.Context(), "coi-warn-3")
			return err
		},
		"coi container start": func(a *App) error {
			cmd := &cobra.Command{}
			cmd.SetContext(t.Context())
			return a.isolateStartedContainer(cmd, "coi-warn-3", false)
		},
	} {
		t.Run(path, func(t *testing.T) {
			fakeBridgeHost(t, "coi-warn-3", "incusbr0")
			a := restrictedApp()
			a.cfg.Network = cfg
			var err error
			out := captureOutput(t, &os.Stderr, func() { err = setup(a) })
			if err != nil {
				t.Fatalf("%s: %v", path, err)
			}
			if strings.Contains(out, want) {
				t.Errorf("%s: allow_host_access opens the host, stderr:\n%s", path, out)
			}
		})
	}
}
