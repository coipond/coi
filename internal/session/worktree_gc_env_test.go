package session

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/coipond/coi/internal/container"
)

const (
	gcTestCommon = "/repo/.git"
	gcTestSibRel = "worktrees/sib"
)

// gcTestSiblingDevice is the whole-dir read-only device that
// SetupCommonDirProtection creates for a sibling admin dir, keyed by the
// name it gives it.
func gcTestSiblingDevice(rel string) (string, container.DiskDevice) {
	p := gcTestCommon + "/" + rel
	return commonDirDeviceName(rel), container.DiskDevice{Source: p, Path: p, Readonly: true}
}

// gcTestCommonDevice is the read-write common-dir mount of a worktree layout.
func gcTestCommonDevice() (string, container.DiskDevice) {
	return "git-worktree-common", container.DiskDevice{Source: gcTestCommon, Path: gcTestCommon}
}

// gcTestDisksYAML renders the devices: section of a fake config show answer.
func gcTestDisksYAML(entries map[string]container.DiskDevice) string {
	if len(entries) == 0 {
		return "devices: {}\n"
	}
	names := make([]string, 0, len(entries))
	for n := range entries {
		names = append(names, n)
	}
	sort.Strings(names)
	var b strings.Builder
	b.WriteString("devices:\n")
	for _, n := range names {
		d := entries[n]
		b.WriteString("  " + n + ":\n    type: disk\n    source: " + d.Source + "\n    path: " + d.Path + "\n")
		if d.Readonly {
			b.WriteString("    readonly: \"true\"\n")
		}
	}
	return b.String()
}

// gcTestConfig is a fake config show answer: the given config lines (may be
// empty) plus the given devices.
func gcTestConfig(configLines string, disks map[string]container.DiskDevice) string {
	cfg := "config: {}\n"
	if configLines != "" {
		cfg = "config:\n" + configLines + "\n"
	}
	return cfg + gcTestDisksYAML(disks)
}

func TestSiblingAdminDirMounted(t *testing.T) {
	commonName, common := gcTestCommonDevice()
	sibName, sib := gcTestSiblingDevice(gcTestSibRel)

	cases := []struct {
		name  string
		disks map[string]container.DiskDevice
		want  bool
	}{
		{"read-only sibling", map[string]container.DiskDevice{commonName: common, sibName: sib}, true},
		{"no common device", map[string]container.DiskDevice{sibName: sib}, false},
		{"common only", map[string]container.DiskDevice{commonName: common}, false},
		{"per-file sinks only", map[string]container.DiskDevice{
			commonName: common,
			commonDirDeviceName("worktrees/sib/config.worktree"): {Source: gcTestCommon + "/worktrees/sib/config.worktree", Path: gcTestCommon + "/worktrees/sib/config.worktree", Readonly: true},
			commonDirDeviceName("worktrees/sib/commondir"):       {Source: gcTestCommon + "/worktrees/sib/commondir", Path: gcTestCommon + "/worktrees/sib/commondir", Readonly: true},
		}, false},
		{"rw parent pin of the per-file layout", map[string]container.DiskDevice{
			commonName: common,
			pinDeviceName(gcTestCommon + "/worktrees/sib"): {Source: gcTestCommon + "/worktrees/sib", Path: gcTestCommon + "/worktrees/sib"},
		}, false},
		{"worktree named worktrees, per-file protected", map[string]container.DiskDevice{
			commonName: common,
			pinDeviceName(gcTestCommon + "/worktrees/worktrees"):       {Source: gcTestCommon + "/worktrees/worktrees", Path: gcTestCommon + "/worktrees/worktrees"},
			commonDirDeviceName("worktrees/worktrees/config.worktree"): {Source: gcTestCommon + "/worktrees/worktrees/config.worktree", Path: gcTestCommon + "/worktrees/worktrees/config.worktree", Readonly: true},
		}, false},
		{"rw device carrying a sink name", map[string]container.DiskDevice{
			commonName:                        common,
			commonDirDeviceName(gcTestSibRel): {Source: sib.Source, Path: sib.Path},
		}, false},
		{"foreign device name at a sibling path", map[string]container.DiskDevice{
			commonName: common,
			"foreign":  sib,
		}, false},
		{"read-only device at worktrees itself", map[string]container.DiskDevice{
			commonName:                       common,
			commonDirDeviceName("worktrees"): {Source: gcTestCommon + "/worktrees", Path: gcTestCommon + "/worktrees", Readonly: true},
		}, false},
		{"deeper read-only device", map[string]container.DiskDevice{
			commonName: common,
			commonDirDeviceName("worktrees/sib/modules/x"): {Source: gcTestCommon + "/worktrees/sib/modules/x", Path: gcTestCommon + "/worktrees/sib/modules/x", Readonly: true},
		}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := siblingAdminDirMounted(tc.disks); got != tc.want {
				t.Errorf("siblingAdminDirMounted = %v, want %v", got, tc.want)
			}
		})
	}
}

const gcTestMarkerValue = "GIT_CONFIG_COUNT,GIT_CONFIG_KEY_0,GIT_CONFIG_KEY_1,GIT_CONFIG_VALUE_0,GIT_CONFIG_VALUE_1"

// gcTestSiblingConfig is a fake config whose devices mount a sibling admin dir
// read-only: the state ApplyWorktreeGCEnv must set the keys in.
func gcTestSiblingConfig() map[string]container.DiskDevice {
	commonName, common := gcTestCommonDevice()
	sibName, sib := gcTestSiblingDevice(gcTestSibRel)
	return map[string]container.DiskDevice{commonName: common, sibName: sib}
}

// A container with a read-only sibling gets the five GIT_CONFIG_* vars and the
// marker in one config edit; no value rides on any incus argv.
func TestApplyWorktreeGCEnv_SetsFiveVarsAndMarker(t *testing.T) {
	name := "gc-set"
	logPath, editPath := fakeEnvIncus(t, name, gcTestConfig("", gcTestSiblingConfig()))

	var warnings []string
	ApplyWorktreeGCEnv(context.Background(), name, func(s string) { warnings = append(warnings, s) })

	if len(warnings) != 0 {
		t.Errorf("warnings = %v, want none", warnings)
	}
	logged := mustRead(t, logPath)
	for _, v := range []string{"never", "gc.reflogExpire"} {
		if strings.Contains(logged, v) {
			t.Errorf("an incus argv carries %q:\n%s", v, logged)
		}
	}
	body := mustRead(t, editPath)
	for _, want := range []string{
		"environment.GIT_CONFIG_COUNT: \"2\"",
		"environment.GIT_CONFIG_KEY_0: gc.reflogExpire",
		"environment.GIT_CONFIG_VALUE_0: never",
		"environment.GIT_CONFIG_KEY_1: gc.reflogExpireUnreachable",
		"environment.GIT_CONFIG_VALUE_1: never",
		"user.coi.worktree_gc_env_keys: " + gcTestMarkerValue,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("edit body misses %q:\n%s", want, body)
		}
	}
}

// A reused container whose config already matches costs no write at all.
func TestApplyWorktreeGCEnv_UnchangedWritesNothing(t *testing.T) {
	name := "gc-same"
	logPath, _ := fakeEnvIncus(t, name, gcTestConfig(
		"  environment.GIT_CONFIG_COUNT: \"2\"\n"+
			"  environment.GIT_CONFIG_KEY_0: gc.reflogExpire\n"+
			"  environment.GIT_CONFIG_VALUE_0: never\n"+
			"  environment.GIT_CONFIG_KEY_1: gc.reflogExpireUnreachable\n"+
			"  environment.GIT_CONFIG_VALUE_1: never\n"+
			"  user.coi.worktree_gc_env_keys: "+gcTestMarkerValue,
		gcTestSiblingConfig()))

	var warnings []string
	ApplyWorktreeGCEnv(context.Background(), name, func(s string) { warnings = append(warnings, s) })

	if len(warnings) != 0 {
		t.Errorf("warnings = %v, want none", warnings)
	}
	logged := mustRead(t, logPath)
	for _, verb := range []string{"config set ", "config unset ", "config edit "} {
		if strings.Contains(logged, verb) {
			t.Errorf("unchanged container wrote (%s):\n%s", verb, logged)
		}
	}
}

// A reused container whose sibling is gone (removed or opted out) loses all
// five vars and the marker; the git identity and tool env keys stay.
func TestApplyWorktreeGCEnv_SiblingGoneUnsetsAll(t *testing.T) {
	name := "gc-gone"
	commonName, common := gcTestCommonDevice()
	_, editPath := fakeEnvIncus(t, name, gcTestConfig(
		"  environment.GIT_CONFIG_COUNT: \"2\"\n"+
			"  environment.GIT_CONFIG_KEY_0: gc.reflogExpire\n"+
			"  environment.GIT_CONFIG_VALUE_0: never\n"+
			"  environment.GIT_CONFIG_KEY_1: gc.reflogExpireUnreachable\n"+
			"  environment.GIT_CONFIG_VALUE_1: never\n"+
			"  user.coi.worktree_gc_env_keys: "+gcTestMarkerValue+"\n"+
			"  environment.GIT_AUTHOR_NAME: A Coder\n"+
			"  environment.ANTHROPIC_MODEL: opus",
		map[string]container.DiskDevice{commonName: common}))

	var warnings []string
	ApplyWorktreeGCEnv(context.Background(), name, func(s string) { warnings = append(warnings, s) })

	if len(warnings) != 0 {
		t.Errorf("warnings = %v, want none", warnings)
	}
	body := mustRead(t, editPath)
	for _, gone := range []string{"GIT_CONFIG", "gc.reflogExpire", "user.coi.worktree_gc_env_keys"} {
		if strings.Contains(body, gone) {
			t.Errorf("%s survived the sibling going away:\n%s", gone, body)
		}
	}
	for _, keep := range []string{"environment.GIT_AUTHOR_NAME: A Coder", "environment.ANTHROPIC_MODEL: opus"} {
		if !strings.Contains(body, keep) {
			t.Errorf("unrelated key dropped (%s):\n%s", keep, body)
		}
	}
}

// No sibling and no marker: nothing to reconcile, no write at all.
func TestApplyWorktreeGCEnv_NoSiblingNoMarkerWritesNothing(t *testing.T) {
	name := "gc-clean"
	commonName, common := gcTestCommonDevice()
	logPath, _ := fakeEnvIncus(t, name, gcTestConfig("", map[string]container.DiskDevice{commonName: common}))
	if err := os.WriteFile(logPath, nil, 0o644); err != nil {
		t.Fatal(err)
	}

	var warnings []string
	ApplyWorktreeGCEnv(context.Background(), name, func(s string) { warnings = append(warnings, s) })

	if len(warnings) != 0 {
		t.Errorf("warnings = %v, want none", warnings)
	}
	logged := mustRead(t, logPath)
	for _, verb := range []string{"config set ", "config unset ", "config edit "} {
		if strings.Contains(logged, verb) {
			t.Errorf("clean launch wrote (%s):\n%s", verb, logged)
		}
	}
}

// A GIT_CONFIG_COUNT set outside coi (a profile, a hand-set key) belongs to
// its owner: with no marker of ours the container is left alone, with one
// warning naming the two keys git keeps expiring.
func TestApplyWorktreeGCEnv_ForeignCountKept(t *testing.T) {
	name := "gc-foreign"
	logPath, _ := fakeEnvIncus(t, name, gcTestConfig("  environment.GIT_CONFIG_COUNT: \"1\"", gcTestSiblingConfig()))

	var warnings []string
	ApplyWorktreeGCEnv(context.Background(), name, func(s string) { warnings = append(warnings, s) })

	if len(warnings) != 1 || !strings.Contains(warnings[0], "GIT_CONFIG_COUNT is set outside coi") ||
		!strings.Contains(warnings[0], "gc.reflogExpire") || !strings.Contains(warnings[0], "gc.reflogExpireUnreachable") {
		t.Errorf("warnings = %v, want one naming the foreign count and the two keys", warnings)
	}
	logged := mustRead(t, logPath)
	for _, verb := range []string{"config set ", "config unset ", "config edit "} {
		if strings.Contains(logged, verb) {
			t.Errorf("foreign count was overwritten (%s):\n%s", verb, logged)
		}
	}
}

// Our own marker licenses the write: a count that differs from ours is
// replaced back, not left as a foreign key.
func TestApplyWorktreeGCEnv_OwnMarkerRewritesCount(t *testing.T) {
	name := "gc-own-marker"
	_, editPath := fakeEnvIncus(t, name, gcTestConfig(
		"  environment.GIT_CONFIG_COUNT: \"7\"\n"+
			"  user.coi.worktree_gc_env_keys: "+gcTestMarkerValue,
		gcTestSiblingConfig()))

	var warnings []string
	ApplyWorktreeGCEnv(context.Background(), name, func(s string) { warnings = append(warnings, s) })

	if len(warnings) != 0 {
		t.Errorf("warnings = %v, want none", warnings)
	}
	body := mustRead(t, editPath)
	if !strings.Contains(body, "environment.GIT_CONFIG_COUNT: \"2\"") {
		t.Errorf("our count not rewritten:\n%s", body)
	}
}

// A failed write is one warning, not a silent no-op.
func TestApplyWorktreeGCEnv_WriteFailureWarns(t *testing.T) {
	name := "gc-write-fail"
	fakeLimitsIncusCases(t, name, gcTestConfig("", gcTestSiblingConfig()), "",
		`  *"config edit "*`+name+`) exit 1 ;;
`)

	var warnings []string
	ApplyWorktreeGCEnv(context.Background(), name, func(s string) { warnings = append(warnings, s) })

	if len(warnings) != 1 || !strings.Contains(warnings[0], "failed to set git gc env") {
		t.Errorf("warnings = %v, want one naming the git gc env phase", warnings)
	}
}

// Unreadable devices: one warning, and no config write behind them.
func TestApplyWorktreeGCEnv_UnreadableDevicesWarn(t *testing.T) {
	name := "gc-devices-fail"
	logPath, _ := fakeEnvIncus(t, name, gcTestConfig("", gcTestSiblingConfig()))
	if err := os.WriteFile(logPath, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	fakeLimitsIncusCases(t, name, gcTestConfig("", gcTestSiblingConfig()), "",
		`  *"config show "*`+name+`) exit 1 ;;
`)

	var warnings []string
	ApplyWorktreeGCEnv(context.Background(), name, func(s string) { warnings = append(warnings, s) })

	if len(warnings) != 1 || !strings.Contains(warnings[0], "failed to read container devices") {
		t.Errorf("warnings = %v, want one naming the device read", warnings)
	}
	logged := mustRead(t, logPath)
	for _, verb := range []string{"config set ", "config unset ", "config edit "} {
		if strings.Contains(logged, verb) {
			t.Errorf("failed device read wrote (%s):\n%s", verb, logged)
		}
	}
}

func TestMergeWorktreeGCEnv(t *testing.T) {
	cases := []struct {
		name string
		env  map[string]string
		want map[string]string
	}{
		{"no count is left alone", map[string]string{"HOME": "/home/code"}, map[string]string{"HOME": "/home/code"}},
		{"zero count gets both keys", map[string]string{"GIT_CONFIG_COUNT": "0"}, map[string]string{
			"GIT_CONFIG_COUNT": "2", "GIT_CONFIG_KEY_0": "gc.reflogExpire", "GIT_CONFIG_VALUE_0": "never",
			"GIT_CONFIG_KEY_1": "gc.reflogExpireUnreachable", "GIT_CONFIG_VALUE_1": "never",
		}},
		{"one entry gets both appended", map[string]string{
			"GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "user.email", "GIT_CONFIG_VALUE_0": "me@x.dev",
		}, map[string]string{
			"GIT_CONFIG_COUNT": "3", "GIT_CONFIG_KEY_0": "user.email", "GIT_CONFIG_VALUE_0": "me@x.dev",
			"GIT_CONFIG_KEY_1": "gc.reflogExpire", "GIT_CONFIG_VALUE_1": "never",
			"GIT_CONFIG_KEY_2": "gc.reflogExpireUnreachable", "GIT_CONFIG_VALUE_2": "never",
		}},
		{"empty count counts as zero", map[string]string{"GIT_CONFIG_COUNT": ""}, map[string]string{
			"GIT_CONFIG_COUNT": "2", "GIT_CONFIG_KEY_0": "gc.reflogExpire", "GIT_CONFIG_VALUE_0": "never",
			"GIT_CONFIG_KEY_1": "gc.reflogExpireUnreachable", "GIT_CONFIG_VALUE_1": "never",
		}},
		{"non-numeric count untouched", map[string]string{"GIT_CONFIG_COUNT": "x"}, map[string]string{"GIT_CONFIG_COUNT": "x"}},
		{"negative count untouched", map[string]string{"GIT_CONFIG_COUNT": "-1"}, map[string]string{"GIT_CONFIG_COUNT": "-1"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			name := "gc-merge-" + strings.ReplaceAll(tc.name, " ", "-")
			fakeEnvIncus(t, name, "config:\n  user.coi.worktree_gc_env_keys: "+gcTestMarkerValue+"\ndevices: {}\n")
			MergeWorktreeGCEnv(context.Background(), name, tc.env)
			if len(tc.env) != len(tc.want) {
				t.Fatalf("env = %v, want %v", tc.env, tc.want)
			}
			for k, v := range tc.want {
				if tc.env[k] != v {
					t.Errorf("env[%s] = %q, want %q (env %v)", k, tc.env[k], v, tc.env)
				}
			}
		})
	}
}

// Without a count in the env there is nothing to merge and no Incus read at
// all; without the marker the container's env is not coi's to touch.
func TestMergeWorktreeGCEnv_NoCountNoRead(t *testing.T) {
	name := "gc-merge-noread"
	logPath, _ := fakeEnvIncus(t, name, "config:\n  user.coi.worktree_gc_env_keys: "+gcTestMarkerValue+"\ndevices: {}\n")
	if err := os.WriteFile(logPath, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	env := map[string]string{"HOME": "/home/code"}
	MergeWorktreeGCEnv(context.Background(), name, env)
	if logged := mustRead(t, logPath); strings.Contains(logged, "config") {
		t.Errorf("no-count merge read the config:\n%s", logged)
	}
}

func TestMergeWorktreeGCEnv_MarkerAbsent(t *testing.T) {
	name := "gc-merge-nomarker"
	fakeEnvIncus(t, name, "config: {}\ndevices: {}\n")
	env := map[string]string{"GIT_CONFIG_COUNT": "1"}
	MergeWorktreeGCEnv(context.Background(), name, env)
	if len(env) != 1 || env["GIT_CONFIG_COUNT"] != "1" {
		t.Errorf("env = %v, want it untouched", env)
	}
}

// Under the merged env git really reads the forwarded entry and both of coi's:
// a repo-level gc.reflogExpire loses to the env entry, as it must.
func TestMergeWorktreeGCEnv_GitReadsBoth(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	name := "gc-merge-git"
	fakeEnvIncus(t, name, "config:\n  user.coi.worktree_gc_env_keys: "+gcTestMarkerValue+"\ndevices: {}\n")
	repo := t.TempDir()
	if out, err := exec.Command("git", "init", "-q", repo).CombinedOutput(); err != nil {
		t.Fatalf("git init: %v %s", err, out)
	}
	if out, err := exec.Command("git", "-C", repo, "config", "gc.reflogExpire", "1.day").CombinedOutput(); err != nil {
		t.Fatalf("git config: %v %s", err, out)
	}

	env := map[string]string{
		"GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "user.email", "GIT_CONFIG_VALUE_0": "env@coi.test",
	}
	MergeWorktreeGCEnv(context.Background(), name, env)

	gitEnv := append([]string{"HOME=" + t.TempDir(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null"}, os.Environ()...)
	var kept []string
	for _, kv := range gitEnv {
		if strings.HasPrefix(kv, "GIT_CONFIG_COUNT") || strings.HasPrefix(kv, "GIT_CONFIG_KEY_") || strings.HasPrefix(kv, "GIT_CONFIG_VALUE_") {
			continue
		}
		kept = append(kept, kv)
	}
	for k, v := range env {
		kept = append(kept, k+"="+v)
	}
	get := func(key, want string) {
		cmd := exec.Command("git", "-C", repo, "config", "--get", key)
		cmd.Env = kept
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Errorf("git config --get %s: %v %s", key, err, out)
			return
		}
		if got := strings.TrimSpace(string(out)); got != want {
			t.Errorf("git config --get %s = %q, want %q", key, got, want)
		}
	}
	get("user.email", "env@coi.test")
	get("gc.reflogExpire", "never")
	get("gc.reflogExpireUnreachable", "never")
}

// The coi shell setup reaches the reconcile: configureGitIdentity sets the
// keys on a container whose devices mount a sibling read-only. Deleting the
// ApplyWorktreeGCEnv call there fails this test.
func TestConfigureGitIdentity_SetsWorktreeGCEnv(t *testing.T) {
	name := "gc-wire-shell"
	_, editPath := fakeEnvIncus(t, name, gcTestConfig("", gcTestSiblingConfig()))
	result := &SetupResult{Manager: container.NewManager(name), ContainerName: name, HomeDir: "/home/code"}
	opts := SetupOptions{Logger: func(string) {}}

	if err := configureGitIdentity(context.Background(), result, opts); err != nil {
		t.Fatalf("configureGitIdentity: %v", err)
	}
	body := mustRead(t, editPath)
	for _, want := range []string{"environment.GIT_CONFIG_COUNT: \"2\"", "user.coi.worktree_gc_env_keys: " + gcTestMarkerValue} {
		if !strings.Contains(body, want) {
			t.Errorf("the setup phase did not set the git gc env (%s):\n%s", want, body)
		}
	}
}

// gcTestAPI renders a DiskDevice in the API shape the PATCH GET carries.
func gcTestAPI(d container.DiskDevice) map[string]string {
	m := map[string]string{"type": "disk", "source": d.Source, "path": d.Path}
	if d.Shift {
		m["shift"] = "true"
	}
	if d.Readonly {
		m["readonly"] = "true"
	}
	return m
}

func TestWorktreeGCEnvPatchConfig(t *testing.T) {
	commonName, common := gcTestCommonDevice()
	sibName, sib := gcTestSiblingDevice(gcTestSibRel)
	sibAPI := map[string]map[string]string{commonName: gcTestAPI(common), sibName: gcTestAPI(sib)}
	noSibAPI := map[string]map[string]string{commonName: gcTestAPI(common)}
	markerSet := map[string]string{
		"environment.GIT_CONFIG_COUNT": "2",
		"environment.GIT_CONFIG_KEY_0": "gc.reflogExpire", "environment.GIT_CONFIG_VALUE_0": "never",
		"environment.GIT_CONFIG_KEY_1": "gc.reflogExpireUnreachable", "environment.GIT_CONFIG_VALUE_1": "never",
		worktreeGCEnvConfigKey: gcTestMarkerValue,
	}

	cases := []struct {
		name       string
		devices    map[string]map[string]string
		adding     map[string]container.DiskMount
		config     map[string]string
		expanded   map[string]string
		wantSet    bool
		wantHandle bool
		wantWarn   bool
	}{
		{
			"sibling in the batch", noSibAPI,
			map[string]container.DiskMount{sibName: {Source: sib.Source, Path: sib.Path, Readonly: true}},
			nil, nil, true, true, false,
		},
		{"sibling already mounted", sibAPI, nil, nil, nil, true, true, false},
		{"no sibling", noSibAPI, nil, nil, nil, false, false, false},
		{
			"foreign count without marker", sibAPI, nil, nil,
			map[string]string{"environment.GIT_CONFIG_COUNT": "1"},
			false, true, true,
		},
		{
			"own marker licenses past a foreign count", sibAPI, nil,
			map[string]string{worktreeGCEnvConfigKey: gcTestMarkerValue},
			map[string]string{"environment.GIT_CONFIG_COUNT": "1"},
			true, true, false,
		},
		{"already set sends nothing", sibAPI, nil, markerSet, nil, false, true, false},
		{
			"marker with a foreign extra key defers to the reconciler", sibAPI, nil,
			map[string]string{worktreeGCEnvConfigKey: gcTestMarkerValue + ",SOMETHING_ELSE"},
			nil, false, false, false,
		},
		{
			"a non-disk device at a sibling path is not a sibling mount",
			map[string]map[string]string{
				commonName: gcTestAPI(common),
				sibName:    {"type": "proxy", "listen": "x", "path": sib.Path, "readonly": "true"},
			},
			nil, nil, nil, false, false, false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var warnings []string
			info := &container.PatchConfigInfo{
				Devices: tc.devices, Config: tc.config, ExpandedConfig: tc.expanded,
			}
			got, handled := worktreeGCEnvPatchConfig(info, tc.adding, func(s string) { warnings = append(warnings, s) })
			if handled != tc.wantHandle {
				t.Errorf("handled = %v, want %v", handled, tc.wantHandle)
			}
			if tc.wantSet {
				if len(got) != 6 || got["environment.GIT_CONFIG_COUNT"] != "2" ||
					got["environment.GIT_CONFIG_KEY_1"] != "gc.reflogExpireUnreachable" ||
					got[worktreeGCEnvConfigKey] != gcTestMarkerValue {
					t.Errorf("fold config = %v", got)
				}
			} else if got != nil {
				t.Errorf("fold config = %v, want none", got)
			}
			if n := len(warnings); (n > 0) != tc.wantWarn {
				t.Errorf("warnings = %v, want any=%v", warnings, tc.wantWarn)
			}
			if tc.wantWarn && (!strings.Contains(warnings[0], "GIT_CONFIG_COUNT is set outside coi") ||
				!strings.Contains(warnings[0], "gc.reflogExpireUnreachable")) {
				t.Errorf("warning = %q", warnings[0])
			}
		})
	}
}

// The fold's config must equal what ApplyWorktreeGCEnv would have written,
// or the reconciler would see a mismatch and write again.
func TestWorktreeGCEnvPatchConfig_MatchesReconciler(t *testing.T) {
	commonName, common := gcTestCommonDevice()
	sibName, sib := gcTestSiblingDevice(gcTestSibRel)
	info := &container.PatchConfigInfo{Devices: map[string]map[string]string{
		commonName: gcTestAPI(common), sibName: gcTestAPI(sib),
	}}
	got, handled := worktreeGCEnvPatchConfig(info, nil, func(string) {})
	if !handled {
		t.Fatal("not handled")
	}
	plan := planContainerEnv("", worktreeGCEnv())
	if got[worktreeGCEnvConfigKey] != plan.marker {
		t.Errorf("marker %q != reconciler marker %q", got[worktreeGCEnvConfigKey], plan.marker)
	}
	for k, v := range plan.set {
		if got["environment."+k] != v {
			t.Errorf("fold %s = %q, reconciler %q", k, got["environment."+k], v)
		}
	}
}

// With the fold flag set, the shell setup phase must not write the gc env a
// second time: deleting the flag check in configureGitIdentity fails this.
func TestConfigureGitIdentity_SkipsWhenFolded(t *testing.T) {
	name := "gc-fold-shell"
	_, editPath := fakeEnvIncus(t, name, gcTestConfig("", gcTestSiblingConfig()))
	result := &SetupResult{
		Manager: container.NewManager(name), ContainerName: name,
		HomeDir: "/home/code", worktreeGCEnvFolded: true,
	}
	opts := SetupOptions{Logger: func(string) {}}

	if err := configureGitIdentity(context.Background(), result, opts); err != nil {
		t.Fatalf("configureGitIdentity: %v", err)
	}
	// The write rides `config edit` stdin, so the assertion reads the edit
	// body the fake saves, not the call log.
	body, err := os.ReadFile(editPath)
	if os.IsNotExist(err) {
		return // nothing written at all: correctly skipped
	}
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{"GIT_CONFIG", "gc.reflogExpire", "worktree_gc_env_keys"} {
		if strings.Contains(string(body), v) {
			t.Errorf("folded launch wrote the gc env (%s):\n%s", v, body)
		}
	}
}

// addSiblingWorktree synthesizes a second linked worktree's admin dir under
// common with its checkout outside the workspace: the fixture for the
// whole-dir read-only sibling mount.
func addSiblingWorktree(t *testing.T, common, name string) {
	t.Helper()
	admin := filepath.Join(common, "worktrees", name)
	checkout := filepath.Join(filepath.Dir(common), name+"-checkout")
	for _, d := range []string{admin, checkout} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write := func(p, c string) {
		if err := os.WriteFile(p, []byte(c), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(checkout, ".git"), filepath.Join(admin, "gitdir")+"\n")
	write(filepath.Join(admin, "HEAD"), "ref: refs/heads/"+name+"\n")
	write(filepath.Join(admin, "gitdir"), filepath.Join(checkout, ".git")+"\n")
}

// The fresh-launch create path records the fold on the SetupResult, so the
// identity phase skips the reconciler write: deleting the
// result.worktreeGCEnvFolded assignment in createAndStartContainer fails
// the sibling case here, hardcoding it true fails the plain case.
func TestCreateAndStartContainer_RecordsGcEnvFold(t *testing.T) {
	for _, sibling := range []bool{true, false} {
		t.Run(fmt.Sprintf("sibling=%v", sibling), func(t *testing.T) {
			t.Setenv("HOME", t.TempDir())
			ws := t.TempDir()
			if sibling {
				var common string
				ws, common, _ = makeWorktree(t, t.TempDir())
				addSiblingWorktree(t, common, "sib")
			}
			name := fmt.Sprintf("csc-fold-%v", sibling)
			fakeLimitsIncusCases(t, name, "config: {}\ndevices: {}\n", "", "")
			opts := &SetupOptions{WorkspacePath: ws, Logger: func(string) {}}
			opts.Security.ProtectedPaths = []string{".husky"}
			result := &SetupResult{ContainerName: name, Manager: container.NewManager(name)}
			if err := createAndStartContainer(context.Background(), result, opts, "img", name); err != nil {
				t.Fatal(err)
			}
			if result.worktreeGCEnvFolded != sibling {
				t.Errorf("worktreeGCEnvFolded = %v, want %v", result.worktreeGCEnvFolded, sibling)
			}
		})
	}
}

// The stopped-restart reconcile records the fold the same way: deleting the
// result.worktreeGCEnvFolded assignment in restartStoppedContainer fails
// the sibling case here, hardcoding it true fails the plain case.
func TestRestartStoppedContainer_RecordsGcEnvFold(t *testing.T) {
	for _, sibling := range []bool{true, false} {
		t.Run(fmt.Sprintf("sibling=%v", sibling), func(t *testing.T) {
			t.Setenv("HOME", t.TempDir())
			ws := t.TempDir()
			var common string
			if sibling {
				ws, common, _ = makeWorktree(t, t.TempDir())
				addSiblingWorktree(t, common, "sib")
			}
			name := fmt.Sprintf("rsc-fold-%v", sibling)
			// The workspace device sits at the host path: a worktree layout
			// forces preserve-path, and the restart must see no move. The
			// instance GET carries the RW common-dir mount a real reused
			// worktree container has from its creation: the fold's sibling
			// check reads the container's devices, not the host layout.
			cases := ""
			if sibling {
				cases = `  *"query -X GET /1.0/instances/"*) echo '{"description":"","devices":{"git-worktree-common":{"type":"disk","source":"` +
					common + `","path":"` + common + `"}}}' ;;
`
			}
			logPath := fakeLimitsIncusCases(t, name,
				"config: {}\ndevices:\n  workspace:\n    path: "+ws+"\n    source: "+ws+"\n    type: disk\n", "", cases)
			opts := &SetupOptions{ContainerName: name, WorkspacePath: ws, Logger: func(string) {}}
			opts.Security.ProtectedPaths = []string{".husky"}
			result := &SetupResult{ContainerName: name, Manager: container.NewManager(name)}
			if err := restartStoppedContainer(context.Background(), result, opts, name); err != nil {
				t.Fatal(err)
			}
			if result.worktreeGCEnvFolded != sibling {
				b, _ := os.ReadFile(logPath)
				t.Errorf("worktreeGCEnvFolded = %v, want %v; calls:\n%s", result.worktreeGCEnvFolded, sibling, b)
			}
		})
	}
}
