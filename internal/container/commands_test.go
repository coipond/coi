package container

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// Under `go test` stdin is not a terminal (pipe or /dev/null), so the
// pass-through branch is exercised directly; the TTY branch is its logical
// complement (StdinIsTerminal() == true → nil).
func TestStreamedStdin_NonTerminalPassesThrough(t *testing.T) {
	if StdinIsTerminal() {
		t.Skip("test environment has a TTY stdin; cannot exercise the pipe branch")
	}
	if got := streamedStdin(); got != os.Stdin {
		t.Errorf("non-terminal stdin must be attached for piped input, got %v", got)
	}
}

// The invariant the streamed exec relies on: a TTY stdin must NOT be attached
// (nil keeps incus exec non-interactive: no PTY raw mode, Ctrl+C still
// signals coi, stdin-reading commands get EOF). This test pins the mapping
// between the two functions rather than the environment.
func TestStreamedStdin_TerminalMapsToNil(t *testing.T) {
	if StdinIsTerminal() {
		if got := streamedStdin(); got != nil {
			t.Errorf("terminal stdin must not be attached (would enter PTY mode), got %v", got)
		}
	} else {
		if got := streamedStdin(); got == nil {
			t.Error("non-terminal stdin should be attached")
		}
	}
}

// The IPv4-only networkd config (issue #548) must declare the directives that
// keep systemd-networkd from wedging when IPv6 is disabled, and sort before
// netplan's 10-netplan-eth0.network so networkd uses it.
func TestNetworkdIPv4OnlyConfig_HasKeyDirectives(t *testing.T) {
	for _, want := range []string{
		"Name=eth0",
		"DHCP=ipv4",
		"LinkLocalAddressing=no",
		"IPv6AcceptRA=no",
		"RequiredFamilyForOnline=ipv4",
		"UseMTU=true",    // don't drop the DHCP-supplied MTU (netplan would keep it)
		"UseDomains=yes", // don't drop DHCP search domains
	} {
		if !strings.Contains(networkdIPv4OnlyConfig, want) {
			t.Errorf("networkdIPv4OnlyConfig missing %q", want)
		}
	}
}

// The fix depends on this file sorting before netplan's generated
// 10-netplan-eth0.network; guard the load-bearing prefix so a rename can't
// silently revive the #548 hang (the directive test above would stay green).
func TestNetworkdConfigFilename_SortsBeforeNetplan(t *testing.T) {
	if !strings.HasSuffix(networkdConfigFilename, ".network") {
		t.Errorf("networkd config must be a .network file, got %q", networkdConfigFilename)
	}
	// systemd-networkd applies the lexicographically-first matching file; netplan
	// generates 10-netplan-*.network, so ours must sort strictly before "10".
	if networkdConfigFilename >= "10" {
		t.Errorf("networkd config filename %q must sort before netplan's 10-netplan-eth0.network", networkdConfigFilename)
	}
}

// TestIsIdmapMountUnsupported guards detection of the guest-kernel idmapped-mount
// failure that triggers the #678 shift→raw.idmap fallback. It must match the
// Incus message (case-insensitively) and nothing unrelated.
func TestIsIdmapMountUnsupported(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want bool
	}{
		{"nil", nil, false},
		{"exact incus message", errors.New(`Failed to setup device mount "workspace": idmapping abilities are required but aren't supported on system`), true},
		{"wrapped", fmt.Errorf("failed to launch container: %w", errors.New("idmapping abilities are required but aren't supported on system")), true},
		{"uppercase", errors.New("IDMAPPING ABILITIES ARE REQUIRED"), true},
		{"unrelated start failure", errors.New("exit status 1: some other error"), false},
		{"isolation failure", errors.New("security.idmap.isolated: not enough uid/gid available"), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := isIdmapMountUnsupported(tc.err); got != tc.want {
				t.Errorf("isIdmapMountUnsupported(%v) = %v, want %v", tc.err, got, tc.want)
			}
		})
	}
}

// TestWithDisableShiftHint verifies the #678 hint preserves the underlying error
// (errors.Is via %w) and points the user at the disable_shift escape hatch.
func TestWithDisableShiftHint(t *testing.T) {
	base := errors.New("idmapping abilities are required but aren't supported on system")
	wrapped := withDisableShiftHint(base)
	if !errors.Is(wrapped, base) {
		t.Error("withDisableShiftHint must wrap the original error (errors.Is)")
	}
	if !strings.Contains(wrapped.Error(), "disable_shift = true") {
		t.Errorf("hint must mention the disable_shift workaround, got: %s", wrapped.Error())
	}
}

// TestStartRetryError covers the #716 fix: a start-retry branch adds the
// disable_shift hint for the #678 idmapped-mount class (keyed on the ORIGINAL
// start error) and only then, matching the other retry paths — and returns
// anything else unchanged.
func TestStartRetryError(t *testing.T) {
	idmapErr := errors.New("idmapping abilities are required but aren't supported on system")
	otherErr := errors.New("Permission denied - Failed to mount .incus-systemd-credentials")
	retryErr := errors.New("retry start failed")

	// Successful retry -> nil regardless of the original error.
	if got := startRetryError(idmapErr, nil); got != nil {
		t.Errorf("successful retry should return nil, got %v", got)
	}

	// #678 original error + failed retry -> hinted, wrapping the retry error.
	got := startRetryError(idmapErr, retryErr)
	if !errors.Is(got, retryErr) {
		t.Error("must wrap the retry error (errors.Is)")
	}
	if !strings.Contains(got.Error(), "disable_shift = true") {
		t.Errorf("idmap-class failure must get the disable_shift hint, got: %s", got.Error())
	}

	// Non-idmap original error + failed retry -> returned unchanged (no hint,
	// no misattribution).
	got = startRetryError(otherErr, retryErr)
	if got != retryErr {
		t.Errorf("non-idmap failure must be returned unchanged, got: %v", got)
	}
	if strings.Contains(got.Error(), "disable_shift") {
		t.Errorf("non-idmap failure must NOT get the disable_shift hint, got: %s", got.Error())
	}
}

// buildIncusCommand must produce a plain argv (project flag first) with NO
// shell quoting or escaping: the argv is handed straight to exec.Command, so
// metacharacters must survive verbatim rather than being wrapped in quotes.
func TestBuildIncusCommand_ArgvNoShellQuoting(t *testing.T) {
	saved := IncusProject
	t.Cleanup(func() { IncusProject = saved })
	IncusProject = "proj space"

	tricky := "name; rm -rf / $(whoami) 'quoted' \"dq\" | pipe"
	got := buildIncusCommand("exec", "c", "--", "echo", tricky)
	want := []string{"--project", "proj space", "exec", "c", "--", "echo", tricky}

	if len(got) != len(want) {
		t.Fatalf("argv length: got %d %q, want %d %q", len(got), got, len(want), want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("argv[%d]: got %q, want %q (arguments must pass through unquoted)", i, got[i], want[i])
		}
	}
}

// execIncusCommand must invoke the incus binary directly, never via an
// intermediate "sh -c" — that is what removes the shell-injection surface.
func TestExecIncusCommand_RunsIncusDirectlyNotViaShell(t *testing.T) {
	cmd := execIncusCommand(buildIncusCommand("list"))
	if cmd.Args[0] != incusBinary {
		t.Errorf("argv[0]: got %q, want %q (must exec incus directly, not a shell)", cmd.Args[0], incusBinary)
	}
	if cmd.Args[0] == "sh" || cmd.Args[0] == "bash" {
		t.Fatalf("command is routed through a shell (%q); the shell wrapper must be gone", cmd.Args[0])
	}
	want := []string{"incus", "--project", IncusProject, "list"}
	if strings.Join(cmd.Args, " ") != strings.Join(want, " ") {
		t.Errorf("argv: got %q, want %q", cmd.Args, want)
	}
}

// The networkd config is root's, never the host user's.
func TestConfigureNetworkdIPv4Only_RootOwned(t *testing.T) {
	log := fakeIncusScript(t, "exit 0")
	if err := ConfigureNetworkdIPv4Only("c1"); err != nil {
		t.Fatalf("ConfigureNetworkdIPv4Only() error = %v", err)
	}
	logged := calls(t, log)
	prefix := "--project " + IncusProject + " file push --create-dirs --uid 0 --gid 0 --mode=0644 "
	if len(logged) != 1 || !strings.HasPrefix(logged[0], prefix) ||
		!strings.HasSuffix(logged[0], " c1/etc/systemd/network/"+networkdConfigFilename) {
		t.Errorf("incus calls = %q, want %q<tmp> c1/etc/systemd/network/%s", logged, prefix, networkdConfigFilename)
	}
}

// instanceConfigSample is what `incus config show` prints for a container coi
// set up: config and devices a PUT has to send back unchanged.
const instanceConfigSample = `architecture: x86_64
config:
  environment.STALE_KEY: stale-value
  limits.memory: 2GiB
  volatile.idmap.base: "0"
devices:
  root:
    path: /
    type: disk
ephemeral: true
profiles:
- default
stateful: false
description: coi
`

// fakeConfigShowPut answers `config show name` from a sample file and records
// the body of `config edit name`, returning the incus log and the two paths.
func fakeConfigShowPut(t *testing.T, name, sample string) (logPath, cfgPath, editPath string) {
	t.Helper()
	dir := t.TempDir()
	cfgPath = filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(cfgPath, []byte(sample), 0o644); err != nil {
		t.Fatal(err)
	}
	editPath = filepath.Join(dir, "edit.yaml")
	logPath = fakeIncusScript(t, `case "$*" in
  *"config show `+name+`") cat `+cfgPath+` ;;
  *"config edit `+name+`") cat > `+editPath+` ;;
esac`)
	return logPath, cfgPath, editPath
}

// The values reach Incus on stdin: no logged argv carries one, and the PUT
// keeps the fields Incus needs back — volatile.idmap.*, devices, profiles,
// ephemeral, description — while it applies the set keys and drops the unset
// ones.
func TestConfigUpdate_ValuesOnStdinNotArgv(t *testing.T) {
	const secret = "s3cr3t-model-value"
	logPath, _, editPath := fakeConfigShowPut(t, "cu-argv", instanceConfigSample)

	changed, err := ConfigUpdate(context.Background(), "cu-argv",
		map[string]string{"environment.SECRET_MODEL": secret, "user.coi.tool_env_keys": "SECRET_MODEL"},
		[]string{"environment.STALE_KEY"})
	if err != nil || !changed {
		t.Fatalf("ConfigUpdate() = %v, %v, want true, nil", changed, err)
	}

	assertNoSecretOnArgv(t, logPath, secret)
	assertNoSecretOnArgv(t, logPath, "stale-value")
	body, err := os.ReadFile(editPath)
	if err != nil {
		t.Fatalf("no config edit was written: %v", err)
	}
	var put containerPut
	if err := yaml.Unmarshal(body, &put); err != nil {
		t.Fatalf("edit body is not a container config: %v\n%s", err, body)
	}
	if put.Config["environment.SECRET_MODEL"] != secret || put.Config["user.coi.tool_env_keys"] != "SECRET_MODEL" {
		t.Errorf("set keys missing from the PUT: %v", put.Config)
	}
	if _, ok := put.Config["environment.STALE_KEY"]; ok {
		t.Errorf("unset key still in the PUT: %v", put.Config)
	}
	if put.Config["limits.memory"] != "2GiB" || put.Config["volatile.idmap.base"] != "0" {
		t.Errorf("existing config lost: %v", put.Config)
	}
	if put.Devices["root"]["type"] != "disk" || !put.Ephemeral || put.Description != "coi" ||
		!reflect.DeepEqual(put.Profiles, []string{"default"}) {
		t.Errorf("PUT dropped instance fields: %+v", put)
	}
}

// A container whose config already matches costs no write.
func TestConfigUpdate_NoChangeSkipsEdit(t *testing.T) {
	logPath, _, editPath := fakeConfigShowPut(t, "cu-same", instanceConfigSample)

	changed, err := ConfigUpdate(context.Background(), "cu-same",
		map[string]string{"limits.memory": "2GiB"}, []string{"environment.absent"})
	if err != nil || changed {
		t.Fatalf("ConfigUpdate() = %v, %v, want false, nil", changed, err)
	}
	if _, err := os.Stat(editPath); !os.IsNotExist(err) {
		t.Errorf("config edit ran for an unchanged config: %v", err)
	}
	for _, c := range incusCalls(t, logPath) {
		if strings.Contains(c, "config edit") {
			t.Errorf("unexpected write: %q", c)
		}
	}
}

// A `config show` that is not an instance config must not be PUT back: that
// would write an empty config and drop the container's keys.
func TestConfigUpdate_UnparseableConfigWritesNothing(t *testing.T) {
	for _, tc := range []struct{ name, show string }{
		{"empty", ""},
		{"foreign", "not-a-container-config\n"},
	} {
		logPath, _, editPath := fakeConfigShowPut(t, "cu-"+tc.name, tc.show)

		if _, err := ConfigUpdate(context.Background(), "cu-"+tc.name, map[string]string{"environment.K": "v"}, nil); err == nil {
			t.Errorf("%s: ConfigUpdate() on an unparseable config = nil, want error", tc.name)
		}
		if _, err := os.Stat(editPath); !os.IsNotExist(err) {
			t.Errorf("%s: config edit ran on an unparseable config: %v", tc.name, err)
		}
		for _, c := range incusCalls(t, logPath) {
			if strings.Contains(c, "config edit") {
				t.Errorf("%s: unexpected write: %q", tc.name, c)
			}
		}
	}
}

// freshConfigYAML is a one-key instance config whose volatile.idmap.base is
// base.
func freshConfigYAML(base string) string {
	return "architecture: x86_64\nconfig:\n  volatile.idmap.base: \"" + base +
		"\"\ndevices: {}\nephemeral: false\nprofiles:\n- default\nstateful: false\ndescription: \"\"\n"
}

// The read that feeds the PUT must be the container's current config: a cached
// one would write an outdated volatile.* back over Incus's value.
func TestConfigUpdate_ReadsFreshNotCached(t *testing.T) {
	_, cfgPath, editPath := fakeConfigShowPut(t, "cu-fresh", freshConfigYAML("0"))
	if _, err := ConfigGet(context.Background(), "cu-fresh", "volatile.idmap.base"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgPath, []byte(freshConfigYAML("1000")), 0o644); err != nil {
		t.Fatal(err)
	}

	if _, err := ConfigUpdate(context.Background(), "cu-fresh", map[string]string{"limits.memory": "2GiB"}, nil); err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(editPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(body), `volatile.idmap.base: "1000"`) {
		t.Errorf("the PUT wrote back a stale config:\n%s", body)
	}
}

// A plan that only removes keys still writes once, and the PUT leaves those
// keys out: the case of a lock turned off or a profile that sets no tool env.
func TestConfigUpdate_UnsetOnlyRemovesKeys(t *testing.T) {
	logPath, _, editPath := fakeConfigShowPut(t, "cu-unset", instanceConfigSample)

	changed, err := ConfigUpdate(context.Background(), "cu-unset", nil,
		[]string{"environment.STALE_KEY", "limits.memory"})
	if err != nil || !changed {
		t.Fatalf("ConfigUpdate() = %v, %v, want true, nil", changed, err)
	}
	body, err := os.ReadFile(editPath)
	if err != nil {
		t.Fatalf("no config edit was written: %v", err)
	}
	for _, gone := range []string{"environment.STALE_KEY", "limits.memory"} {
		if strings.Contains(string(body), gone) {
			t.Errorf("%s still in the PUT:\n%s", gone, body)
		}
	}
	if !strings.Contains(string(body), `volatile.idmap.base: "0"`) {
		t.Errorf("untouched key lost:\n%s", body)
	}
	edits := 0
	for _, c := range incusCalls(t, logPath) {
		if strings.Contains(c, "config edit") {
			edits++
		}
	}
	if edits != 1 {
		t.Errorf("config edit ran %d times, want 1", edits)
	}
}

// The snapshot and file-push incus calls classify a recognized failure with a
// sentinel while keeping the error text, so `coi snapshot …` and `coi file
// push` exit 3 or 4 with unchanged messages.
func TestSnapshotAndFilePush_ClassifyIncusFailures(t *testing.T) {
	tests := []struct {
		name     string
		stderr   string
		sentinel error
	}{
		{"daemon down", "Error: The incus daemon doesn't appear to be started (socket path: /x)", ErrIncusUnavailable},
		{"missing container", "Error: Not found: Instance not found", ErrContainerNotFound},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fakeIncusScript(t, "echo "+strconv.Quote(tt.stderr)+" >&2; exit 1")
			src := filepath.Join(t.TempDir(), "f")
			if err := os.WriteFile(src, []byte("x"), 0o644); err != nil {
				t.Fatal(err)
			}
			for _, call := range []func() error{
				func() error { return SnapshotCreate("c1", "snap1", false) },
				func() error { return SnapshotRestore("c1", "snap1", false) },
				func() error { return SnapshotDelete("c1", "snap1") },
				func() error { return IncusFilePush(src, "c1:/x") },
				func() error { return IncusFilePushWithOwner(src, "c1:/x", 1000, 1000, "0644") },
			} {
				err := call()
				if err == nil || !errors.Is(err, tt.sentinel) {
					t.Errorf("want %v, got %v", tt.sentinel, err)
					continue
				}
				if err.Error() != "exit status 1" {
					t.Errorf("error text = %q, want the bare exit status", err)
				}
			}
		})
	}
}
