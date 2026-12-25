package network

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/logger"
)

// fakeRecordEnv gives the test its own HOME and an incus on PATH that logs its
// calls and answers nothing. It returns the incus log.
func fakeRecordEnv(t *testing.T) (logPath string) {
	t.Helper()
	t.Setenv("HOME", t.TempDir())
	return fakeIncus(t)
}

// readRecord renders containerName's runtime host ports record as
// "<ip>:<ports> ..." ("" when there is none).
func readRecord(t *testing.T, containerName string) string {
	t.Helper()
	entries, err := defaultCacheManager().LoadHostPorts(containerName)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range entries {
		out = append(out, fmt.Sprintf("%s:%v", e.IP, e.Ports))
	}
	return strings.Join(out, " ")
}

// seedRecord writes a runtime host ports record left by an earlier session.
func seedRecord(t *testing.T, containerName string) {
	t.Helper()
	if err := defaultCacheManager().SaveHostPorts(containerName, []config.HostEntry{{IP: "203.0.113.10", Ports: []int{8080}}}); err != nil {
		t.Fatal(err)
	}
}

// A second `coi hosts add --ports` keeps the first entry's ports.
func TestRecordRuntimeHostPorts_Merges(t *testing.T) {
	c := "coi-rhp-merge"
	fakeRecordEnv(t)
	if err := recordRuntimeHostPorts(c, config.HostEntry{IP: "192.168.1.50", Ports: []int{8080}}); err != nil {
		t.Fatal(err)
	}
	if err := recordRuntimeHostPorts(c, config.HostEntry{IP: "192.168.1.60", Ports: []int{1234, 443}}); err != nil {
		t.Fatal(err)
	}
	if got, want := readRecord(t, c), "192.168.1.50:[8080] 192.168.1.60:[1234 443]"; got != want {
		t.Errorf("record = %q, want %q", got, want)
	}
}

// Clearing removes the record, also when there is none, without an incus call.
func TestClearRuntimeHostPorts(t *testing.T) {
	c := "coi-rhp-clear"
	logPath := fakeRecordEnv(t)
	if err := ClearRuntimeHostPorts(c); err != nil {
		t.Errorf("clear without a record: %v", err)
	}
	seedRecord(t, c)
	if err := ClearRuntimeHostPorts(c); err != nil {
		t.Fatal(err)
	}
	if got := readRecord(t, c); got != "" {
		t.Errorf("record after clear = %q, want none", got)
	}
	// Every session setup runs this: it must not cost an incus call.
	if calls, _ := os.ReadFile(logPath); len(calls) != 0 {
		t.Errorf("clear called incus:\n%s", calls)
	}
	// The user-hosts state records are a separate concern: clearing the ports
	// record must not put the block back to unknown, or every setup would
	// cost the container its clean record and re-trigger the clear exec.
	if err := defaultCacheManager().MarkHostsDirty(c); err != nil {
		t.Fatal(err)
	}
	if err := ClearRuntimeHostPorts(c); err != nil {
		t.Fatal(err)
	}
	if dirty, err := defaultCacheManager().HasHostsDirty(c); err != nil || !dirty {
		t.Errorf("clearing the ports record must leave the hosts state record alone (dirty=%v err=%v)", dirty, err)
	}
}

// Session setup drops a record left by an earlier session, also when the
// config has no [[network.hosts]] (the firewall it described is gone).
func TestSetupForContainer_ClearsRuntimeHostPorts(t *testing.T) {
	c := "coi-rhp-setup"
	fakeRecordEnv(t)
	seedRecord(t, c)
	useSudo := false
	cfg := &config.NetworkConfig{Mode: config.NetworkModeOpen, UseSudo: &useSudo}
	_ = NewManager(cfg, logger.NewDiscard()).SetupForContainer(context.Background(), c)
	if got := readRecord(t, c); got != "" {
		t.Errorf("record after setup = %q, want none", got)
	}
}

// `coi hosts add --ports` records its ports for the monitors.
func TestAddUserHost_RecordsPorts(t *testing.T) {
	if !hostInterfaceExists("lo") {
		t.Skip("no /sys/class/net/lo")
	}
	c := "coi-rhp-add"
	logPath := fakeRecordEnv(t)
	fakeNftSets(t, true, false)
	instanceNetCache.Store(c, instanceNet{ip: "10.47.0.5", veth: "lo", at: time.Now()})
	t.Cleanup(func() { instanceNetCache.Delete(c) })

	entry := config.HostEntry{IP: "192.168.1.50", Hostnames: []string{"svc.lan"}, Ports: []int{8080}}
	if err := AddUserHost(c, config.NetworkModeRestricted, false, false, entry, nil); err != nil {
		log, _ := os.ReadFile(logPath)
		t.Fatalf("AddUserHost: %v\nincus calls:\n%s", err, log)
	}
	if got := readRecord(t, c); got != "192.168.1.50:[8080]" {
		t.Errorf("record = %q, want 192.168.1.50:[8080]", got)
	}

	// Without ports there is nothing to record.
	if err := ClearRuntimeHostPorts(c); err != nil {
		t.Fatal(err)
	}
	entry = config.HostEntry{IP: "192.168.1.60", Hostnames: []string{"other.lan"}}
	if err := AddUserHost(c, config.NetworkModeRestricted, false, false, entry, []int{443}); err != nil {
		t.Fatal(err)
	}
	if got := readRecord(t, c); got != "" {
		t.Errorf("record = %q, want none", got)
	}
}

// Without $HOME the record, the IP cache and the monitor all use the per-user
// runtime directory, and setup does not fail.
func TestRuntimeHostPorts_HomeUnset(t *testing.T) {
	t.Setenv("HOME", "")
	xdg := t.TempDir()
	t.Setenv("XDG_RUNTIME_DIR", xdg)
	fakeIncus(t)
	c := "coi-rhp-nohome"

	useSudo := false
	m := NewManager(&config.NetworkConfig{Mode: config.NetworkModeOpen, UseSudo: &useSudo}, logger.NewDiscard())
	if err := m.SetupForContainer(context.Background(), c); err != nil {
		t.Fatalf("setup without $HOME: %v", err)
	}
	if want := filepath.Join(xdg, "coi", "network-cache"); m.cacheManager.cacheDir != want {
		t.Errorf("IP cache dir %q, want %q", m.cacheManager.cacheDir, want)
	}

	if err := recordRuntimeHostPorts(c, config.HostEntry{IP: "192.168.1.50", Ports: []int{8080}}); err != nil {
		t.Fatal(err)
	}
	if got, err := m.cacheManager.LoadHostPorts(c); err != nil || len(got) != 1 {
		t.Errorf("record in the IP cache dir = %v, %v", got, err)
	}
	if got, err := readRuntimeHostPorts(c); err != nil || len(got) != 1 {
		t.Errorf("monitor's record read = %v, %v", got, err)
	}
	if err := ClearRuntimeHostPorts(c); err != nil {
		t.Errorf("clear without $HOME: %v", err)
	}

	cache := &IPCache{Domains: map[string][]string{"proxy.example.com": {"203.0.113.31"}}}
	if err := m.cacheManager.Save(c, cache); err != nil {
		t.Fatal(err)
	}
	if got, err := loadNameAddresses(c); err != nil || len(got["proxy.example.com"]) != 1 {
		t.Errorf("name addresses = %v, %v, want the firewall's IP cache", got, err)
	}
}

// fakeNftSets puts a sudo on PATH that answers every command, except that
// listing the container's allowlist set fails unless allowlist, and listing
// the none-mode marker set fails unless none.
func fakeNftSets(t *testing.T, allowlist, none bool) {
	t.Helper()
	script := "#!/bin/sh\n"
	if !allowlist {
		script += "case \"$*\" in *coi_s_*) exit 1;; esac\n"
	}
	if !none {
		script += "case \"$*\" in *coi_n_*) exit 1;; esac\n"
	}
	script += "exit 0\n"
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "sudo"), []byte(script), 0o700); err != nil { //nolint:gosec // test fake must be executable
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
}

// The container's firewall decides the mode: the none marker next to the
// allowlist set means none, whatever the caller's config says.
func TestEffectiveContainerMode(t *testing.T) {
	for _, tc := range []struct {
		name            string
		allowlist, none bool
		caller, want    config.NetworkMode
	}{
		{"allowlist set", true, false, config.NetworkModeRestricted, config.NetworkModeAllowlist},
		{"allowlist set and none marker", true, true, config.NetworkModeAllowlist, config.NetworkModeNone},
		{"none marker alone is stale", false, true, config.NetworkModeRestricted, config.NetworkModeRestricted},
		{"no set keeps the caller's none", false, false, config.NetworkModeNone, config.NetworkModeNone},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fakeNftSets(t, tc.allowlist, tc.none)
			if got := effectiveContainerMode("10.47.0.5", tc.caller); got != tc.want {
				t.Errorf("effectiveContainerMode = %q, want %q", got, tc.want)
			}
		})
	}
}

// `coi hosts add` is refused on a none container, also when the caller's
// config says allowlist, and records nothing.
func TestAddUserHost_RefusesNoneContainer(t *testing.T) {
	c := "coi-rhp-none"
	fakeRecordEnv(t)
	fakeNftSets(t, true, true)
	instanceNetCache.Store(c, instanceNet{ip: "10.47.0.6", veth: "lo", at: time.Now()})
	t.Cleanup(func() { instanceNetCache.Delete(c) })

	entry := config.HostEntry{IP: "192.168.1.50", Hostnames: []string{"svc.lan"}, Ports: []int{8080}}
	err := AddUserHost(c, config.NetworkModeAllowlist, false, false, entry, nil)
	if err == nil || !strings.Contains(err.Error(), `network mode "none"`) {
		t.Fatalf("AddUserHost = %v, want a none-mode refusal", err)
	}
	if got := readRecord(t, c); got != "" {
		t.Errorf("record = %q, want none", got)
	}
}
