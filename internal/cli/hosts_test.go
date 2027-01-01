package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/logger"
	"github.com/coipond/coi/internal/network"
)

// coi run's open-mode short-circuit reconciles the user-hosts block even when
// no [[network.hosts]] entries are configured. The dirty marker (written by
// `coi hosts add`; see internal/network/cache.go) is what tells the setup to
// clear.
func TestApplyNetworkIsolation_OpenModeClearsUserHosts(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	if err := network.NewCacheManager(home).MarkHostsDirty("c1"); err != nil {
		t.Fatal(err)
	}
	logPath := fakeIncusLog(t)
	cfg := config.GetDefaultConfig()
	cfg.Network.Mode = config.NetworkModeOpen
	off := false
	cfg.Network.BlockMetadataEndpoint = &off

	td, err := (&App{cfg: cfg}).applyNetworkIsolation(t.Context(), "c1")
	if err != nil || td != nil {
		t.Fatalf("applyNetworkIsolation = (%v, %v), want (nil, nil)", td, err)
	}
	logged, _ := os.ReadFile(logPath)
	const emptyBlock = "# BEGIN coi hosts (managed by coi — edits will be overwritten)\n# END coi hosts"
	if !strings.Contains(string(logged), emptyBlock) {
		t.Errorf("open-mode setup with the marker set must clear the user-hosts block, got:\n%s", logged)
	}
}

// Without a state record to clear (the container is recorded clean) the
// open-mode short-circuit must not exec: it runs on every `coi run`.
func TestApplyNetworkIsolation_OpenModeKnownCleanNoExec(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	if err := network.NewCacheManager(home).MarkHostsClean("c1"); err != nil {
		t.Fatal(err)
	}
	logPath := fakeIncusLog(t)
	cfg := config.GetDefaultConfig()
	cfg.Network.Mode = config.NetworkModeOpen
	off := false
	cfg.Network.BlockMetadataEndpoint = &off

	td, err := (&App{cfg: cfg}).applyNetworkIsolation(t.Context(), "c1")
	if err != nil || td != nil {
		t.Fatalf("applyNetworkIsolation = (%v, %v), want (nil, nil)", td, err)
	}
	logged, _ := os.ReadFile(logPath)
	if strings.Contains(string(logged), "exec") {
		t.Errorf("open-mode setup on a known-clean container must not exec, got:\n%s", logged)
	}
}

// fakeHostsAddFallback puts a fake incus and sudo on PATH: the running
// container has an address, every nft set listing fails (so the caller's mode
// stands) and the input chain cannot be read (so the caller's
// allow_host_access alone decides the closed-host warning).
func fakeHostsAddFallback(t *testing.T, c string) {
	t.Helper()
	dir := t.TempDir()
	scripts := map[string]string{
		"incus": fmt.Sprintf(`#!/bin/sh
case "$*" in
  *"query /1.0/instances/%[1]s?"*) echo '{"name":"%[1]s","state":{"network":{"eth0":{"host_name":"veth%[1]s","addresses":[{"family":"inet","address":"10.99.0.5"}]}}}}' ;;
  *"--columns=ns"*) echo '%[1]s,RUNNING' ;;
esac
exit 0
`, c),
		"sudo": `#!/bin/sh
case "$*" in
  *"list set ip coi"*) exit 1 ;;
  *"list chain ip coi input"*) echo "Error: permission denied" >&2; exit 1 ;;
esac
exit 0
`,
	}
	for name, script := range scripts {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
}

// coi hosts add falls back to the caller's allow_host_access when the
// container's input chain cannot be read: only then does the caller's value
// decide whether the closed-host warning is true.
func TestHostsAdd_HostAccessFallback(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	fakeHostsAddFallback(t, "coi-ha-1")
	const want = "names an address of this host and opens no port on it"
	for _, on := range []bool{false, true} {
		sl := logger.New("hosts-add-warn", t.TempDir())
		network.SetLogger(sl)
		a := restrictedApp()
		a.cfg.Network.AllowHostAccess = &on
		cmd := hostsAddCmd
		cmd.SetContext(t.Context())
		err := a.hostsAddCommand(cmd, []string{"coi-ha-1", "127.0.0.1", "h"})
		_ = sl.Close()
		network.SetLogger(nil)
		if err != nil {
			t.Fatalf("allow_host_access=%v: %v", on, err)
		}
		logged, lerr := os.ReadFile(sl.ErrPath())
		if lerr != nil {
			t.Fatal(lerr)
		}
		if got, wantWarn := strings.Contains(string(logged), want), !on; got != wantWarn {
			t.Errorf("allow_host_access=%v: warning present=%v, want %v. session log:\n%s", on, got, wantWarn, logged)
		}
	}
}
