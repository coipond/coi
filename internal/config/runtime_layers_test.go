package config

import (
	"cmp"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const runtimeUser = `
[limits.runtime]
max_duration = "2h"
max_processes = 100
auto_stop = true
restart_on_max_duration = false
stop_idle_wait = "30s"
stop_idle_max_wait = "5m"
`

const runtimeWeak = `
[limits.runtime]
max_duration = "999h"
max_processes = 99999
auto_stop = false
restart_on_max_duration = true
stop_idle_wait = "998h"
stop_idle_max_wait = "997h"
`

const runtimeStrict = `
[limits.runtime]
max_duration = "1h"
max_processes = 50
auto_stop = true
restart_on_max_duration = false
stop_idle_wait = "10s"
stop_idle_max_wait = "1m"
`

var runtimeWeakRefusals = []string{
	"limits.runtime.max_duration=999h",
	"limits.runtime.auto_stop",
	"limits.runtime.stop_idle_wait=998h",
	"limits.runtime.stop_idle_max_wait=997h",
	"limits.runtime.max_processes=99999",
	"limits.runtime.restart_on_max_duration",
}

// assertRuntime checks the [limits.runtime] keys a project may only tighten.
func assertRuntime(t *testing.T, cfg *Config, maxDuration string, autoStop bool, idleWait, idleMaxWait string, maxProcesses int, restart bool) {
	t.Helper()
	r := cfg.Limits.Runtime
	if r.MaxDuration != maxDuration {
		t.Errorf("max_duration = %q, want %q", r.MaxDuration, maxDuration)
	}
	if got := r.AutoStop == nil || *r.AutoStop; got != autoStop {
		t.Errorf("auto_stop = %v, want %v", got, autoStop)
	}
	if r.StopIdleWait != idleWait {
		t.Errorf("stop_idle_wait = %q, want %q", r.StopIdleWait, idleWait)
	}
	if r.StopIdleMaxWait != idleMaxWait {
		t.Errorf("stop_idle_max_wait = %q, want %q", r.StopIdleMaxWait, idleMaxWait)
	}
	if got := IntVal(r.MaxProcesses); got != maxProcesses {
		t.Errorf("max_processes = %d, want %d", got, maxProcesses)
	}
	if got := r.RestartOnMaxDuration != nil && *r.RestartOnMaxDuration; got != restart {
		t.Errorf("restart_on_max_duration = %v, want %v", got, restart)
	}
}

// assertRefusals checks that the settings refused are exactly want, all from
// source and none because the value in force is invalid, and that stderr warned
// about each once, naming source.
func assertRefusals(t *testing.T, cfg *Config, stderr, source string, want []string) {
	t.Helper()
	var got []string
	for _, r := range cfg.UntrustedRefusals() {
		if r.Source != source {
			t.Errorf("refusal from %s, want only %s: %+v", r.Source, source, r)
		}
		if strings.Contains(r.Reason, "not a valid duration") {
			t.Errorf("a valid value in force reported as invalid: %+v", r)
		}
		got = append(got, r.Setting)
	}
	if !slices.Equal(got, want) {
		t.Errorf("refusals = %q, want %q", got, want)
	}
	for _, s := range want {
		if n := strings.Count(stderr, "ignoring '"+s+"' in project config "+source); n != 1 {
			t.Errorf("warned %d times about %s, want 1:\n%s", n, s, stderr)
		}
	}
	if n := strings.Count(stderr, "ignoring '"); n != len(want) {
		t.Errorf("%d warnings, want %d:\n%s", n, len(want), stderr)
	}
}

func TestApplyProfile_ProjectProfileRuntimeLimits(t *testing.T) {
	tests := map[string]struct {
		env     bool   // the user's config is $COI_CONFIG, not ~/.coi/config.toml
		user    string // the user's config
		trusted string // a profile "trusted" in ~/.coi/profiles ("" = none)
		profile string // the project profile
		check   func(t *testing.T, cfg *Config)
		refused []string
	}{
		"weaker than the user config": {
			user: runtimeUser, profile: runtimeWeak, refused: runtimeWeakRefusals,
			check: func(t *testing.T, cfg *Config) { assertRuntime(t, cfg, "2h", true, "30s", "5m", 100, false) },
		},
		"weaker than $COI_CONFIG": {
			env: true, user: runtimeUser, profile: runtimeWeak, refused: runtimeWeakRefusals,
			check: func(t *testing.T, cfg *Config) { assertRuntime(t, cfg, "2h", true, "30s", "5m", 100, false) },
		},
		"idle wait between the user's wait and its cap": {
			user: runtimeUser, profile: "[limits.runtime]\nstop_idle_wait = \"1m\"\n",
			refused: []string{"limits.runtime.stop_idle_wait=1m"},
			check:   func(t *testing.T, cfg *Config) { assertRuntime(t, cfg, "2h", true, "30s", "5m", 100, false) },
		},
		// No max_duration is unlimited, so any limit is stricter; the other
		// keys are judged against their defaults (10000, true, false, 0 and 15m).
		"weaker than the defaults": {
			profile: runtimeWeak, refused: runtimeWeakRefusals[1:],
			check: func(t *testing.T, cfg *Config) { assertRuntime(t, cfg, "999h", true, "0", "15m", 10000, false) },
		},
		"stricter": {
			user: runtimeUser, profile: runtimeStrict,
			check: func(t *testing.T, cfg *Config) { assertRuntime(t, cfg, "1h", true, "10s", "1m", 50, false) },
		},
		"stricter switches auto_stop on": {
			user: "[limits.runtime]\nauto_stop = false\n", profile: "[limits.runtime]\nauto_stop = true\n",
			check: func(t *testing.T, cfg *Config) { assertRuntime(t, cfg, "", true, "0", "15m", 10000, false) },
		},
		"stricter switches restart_on_max_duration off": {
			user:    "[limits.runtime]\nrestart_on_max_duration = true\n",
			profile: "[limits.runtime]\nrestart_on_max_duration = false\n",
			check:   func(t *testing.T, cfg *Config) { assertRuntime(t, cfg, "", true, "0", "15m", 10000, false) },
		},
		"max_processes lifted over the user limit": {
			user: runtimeUser, profile: "[limits.runtime]\nmax_processes = 0\n",
			refused: []string{"limits.runtime.max_processes=0"},
			check:   func(t *testing.T, cfg *Config) { assertRuntime(t, cfg, "2h", true, "30s", "5m", 100, false) },
		},
		"max_processes over the user's lifted limit": {
			user: "[limits.runtime]\nmax_processes = 0\n", profile: "[limits.runtime]\nmax_processes = 5000\n",
			check: func(t *testing.T, cfg *Config) { assertRuntime(t, cfg, "", true, "0", "15m", 5000, false) },
		},
		"equal": {
			user: runtimeUser, profile: runtimeUser,
			check: func(t *testing.T, cfg *Config) { assertRuntime(t, cfg, "2h", true, "30s", "5m", 100, false) },
		},
		"inherits hardened": {
			profile: "inherits = \"hardened\"\n" + runtimeWeak, refused: runtimeWeakRefusals,
			check: func(t *testing.T, cfg *Config) { assertRuntime(t, cfg, "4h", true, "0", "15m", 10000, false) },
		},
		"inherits default": {
			user: runtimeUser, profile: "inherits = \"default\"\n" + runtimeWeak, refused: runtimeWeakRefusals,
			check: func(t *testing.T, cfg *Config) { assertRuntime(t, cfg, "2h", true, "30s", "5m", 100, false) },
		},
		// The trusted parent's own weaker values are the user's choice; the
		// project profile is judged against them.
		"inherits a trusted profile that loosens the user config": {
			user:    runtimeUser,
			trusted: "[limits.runtime]\nmax_duration = \"8h\"\nauto_stop = false\n",
			profile: "inherits = \"trusted\"\n" + runtimeWeak,
			refused: []string{
				runtimeWeakRefusals[0], runtimeWeakRefusals[2], runtimeWeakRefusals[3],
				runtimeWeakRefusals[4], runtimeWeakRefusals[5],
			},
			check: func(t *testing.T, cfg *Config) { assertRuntime(t, cfg, "8h", false, "30s", "5m", 100, false) },
		},
		// Other limits apply freely; a stricter max_processes applies too.
		"other limits": {
			user:    runtimeUser,
			profile: "[limits.cpu]\ncount = \"3\"\n[limits.runtime]\nmax_processes = 77\n",
			check: func(t *testing.T, cfg *Config) {
				assertRuntime(t, cfg, "2h", true, "30s", "5m", 77, false)
				if cfg.Limits.CPU.Count != "3" {
					t.Errorf("cpu.count = %q, want 3", cfg.Limits.CPU.Count)
				}
			},
		},
	}
	for name, tt := range tests {
		for lname, load := range monLoaders {
			t.Run(name+"/"+lname, func(t *testing.T) {
				project, userCoi := monSetup(t)
				if tt.env {
					t.Setenv("COI_CONFIG", writeMonConfig(t, t.TempDir(), "config.toml", tt.user))
				} else {
					writeMonConfig(t, userCoi, "config.toml", tt.user)
				}
				if tt.trusted != "" {
					writeMonConfig(t, userCoi, "profiles/trusted/config.toml", tt.trusted)
				}
				path := writeMonConfig(t, project, ".coi/profiles/repo/config.toml", tt.profile)

				cfg, stderr := loadAndApply(t, load, "repo")
				tt.check(t, cfg)
				assertRefusals(t, cfg, stderr, path, tt.refused)
			})
		}
	}
}

func TestApplyProfile_TrustedProfileRuntimeLimitsApply(t *testing.T) {
	for lname, load := range monLoaders {
		t.Run(lname, func(t *testing.T) {
			_, userCoi := monSetup(t)
			writeMonConfig(t, userCoi, "config.toml", runtimeUser)
			path := writeMonConfig(t, userCoi, "profiles/mine/config.toml", runtimeWeak)
			cfg, stderr := loadAndApply(t, load, "mine")
			assertRuntime(t, cfg, "999h", false, "998h", "997h", 99999, true)
			assertRefusals(t, cfg, stderr, path, nil)
		})
	}
}

// A trusted profile inheriting a project profile keeps its own weaker values;
// the parent's are dropped.
func TestApplyProfile_TrustedChildOfUntrustedParentRuntimeLimits(t *testing.T) {
	for lname, load := range monLoaders {
		t.Run(lname, func(t *testing.T) {
			project, userCoi := monSetup(t)
			writeMonConfig(t, userCoi, "config.toml", runtimeUser)
			parent := writeMonConfig(t, project, ".coi/profiles/repo/config.toml", runtimeWeak)
			writeMonConfig(t, userCoi, "profiles/kid/config.toml", "inherits = \"repo\"\n[limits.runtime]\nmax_duration = \"6h\"\n")
			cfg, stderr := loadAndApply(t, load, "kid")
			assertRuntime(t, cfg, "6h", true, "30s", "5m", 100, false)
			assertRefusals(t, cfg, stderr, parent, runtimeWeakRefusals)
		})
	}
}

// Re-applying after a -w overlay keeps the strictest project value, restores
// a trusted parent's own, and warns about nothing the first apply accepted.
func TestReapplyProfileOverWorkspace_ProjectProfileRuntimeLimits(t *testing.T) {
	tests := map[string]struct {
		user, parent, child, overlay string
		want                         string
		refused                      []string
	}{
		"weaker values stay out":           {user: runtimeUser, child: runtimeWeak, want: "2h", refused: runtimeWeakRefusals},
		"stricter value over hardened":     {child: "inherits = \"hardened\"\n[limits.runtime]\nmax_duration = \"1h\"\n", want: "1h"},
		"a chain that tightens twice":      {parent: "[limits.runtime]\nmax_duration = \"2h\"\n", child: "inherits = \"parent\"\n[limits.runtime]\nmax_duration = \"1h\"\n", want: "1h"},
		"stricter workspace config wins":   {child: "[limits.runtime]\nmax_duration = \"2h\"\n", overlay: "[limits.runtime]\nmax_duration = \"30m\"\n", want: "30m"},
		"stricter workspace, default kid":  {user: runtimeUser, child: "inherits = \"default\"\n", overlay: "[limits.runtime]\nmax_duration = \"30m\"\n", want: "30m"},
		"monitoring chain, no new warning": {parent: "[monitoring]\npoll_interval_sec = 2\n", child: "inherits = \"parent\"\n[monitoring]\npoll_interval_sec = 1\n", want: "", refused: []string{"monitoring.poll_interval_sec"}},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			project, userCoi := monSetup(t)
			writeMonConfig(t, userCoi, "config.toml", tt.user)
			if tt.parent != "" {
				writeMonConfig(t, project, ".coi/profiles/parent/config.toml", tt.parent)
			}
			path := writeMonConfig(t, project, ".coi/profiles/repo/config.toml", tt.child)
			workspace := t.TempDir()
			writeMonConfig(t, workspace, ".coi/config.toml", tt.overlay)

			cfg, stderr := loadAndApply(t, LoadOnDemand, "repo")
			stderr += captureStderr(t, func() {
				if err := cfg.OverlayProjectConfig(workspace); err != nil {
					t.Fatal(err)
				}
				if err := cfg.ReapplyProfileOverWorkspace("repo"); err != nil {
					t.Fatal(err)
				}
			})
			if got := cfg.Limits.Runtime.MaxDuration; got != tt.want {
				t.Errorf("max_duration = %q, want %q", got, tt.want)
			}
			assertRefusals(t, cfg, stderr, path, tt.refused)
		})
	}
}

// A trusted profile that inherits default keeps yielding to a stricter
// workspace config.
func TestReapplyProfileOverWorkspace_TrustedDefaultChildRuntimeLimits(t *testing.T) {
	_, userCoi := monSetup(t)
	writeMonConfig(t, userCoi, "profiles/mine/config.toml", "inherits = \"default\"\n[limits.runtime]\nmax_duration = \"8h\"\n")
	workspace := t.TempDir()
	writeMonConfig(t, workspace, ".coi/config.toml", "[limits.runtime]\nmax_duration = \"30m\"\n")
	cfg, _ := loadAndApply(t, LoadOnDemand, "mine")
	if err := cfg.OverlayProjectConfig(workspace); err != nil {
		t.Fatal(err)
	}
	if err := cfg.ReapplyProfileOverWorkspace("mine"); err != nil {
		t.Fatal(err)
	}
	if got := cfg.Limits.Runtime.MaxDuration; got != "30m" {
		t.Errorf("max_duration = %q, want the workspace's 30m", got)
	}
}

// ApplyProfile judges a copy: the stored profile still holds what the file
// said.
func TestApplyProfile_DoesNotChangeStoredRuntimeLimits(t *testing.T) {
	project, userCoi := monSetup(t)
	writeMonConfig(t, userCoi, "config.toml", runtimeUser)
	writeMonConfig(t, project, ".coi/profiles/repo/config.toml", runtimeWeak)
	cfg, _ := loadAndApply(t, Load, "repo")
	if p := cfg.GetProfile("repo"); p == nil || p.Limits == nil || p.Limits.Runtime.MaxDuration != "999h" || p.Limits.Runtime.AutoStop == nil {
		t.Errorf("stored profile changed: %+v", p)
	}
}

// The built-in default profile brings back the config's own limits when it is
// applied over changed ones.
func TestApplyProfile_DefaultProfileRestoresRuntimeLimits(t *testing.T) {
	_, userCoi := monSetup(t)
	writeMonConfig(t, userCoi, "config.toml", runtimeUser)
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	cfg.Limits.Runtime = RuntimeLimits{MaxDuration: "30m"}
	if err := cfg.ApplyProfile("default"); err != nil {
		t.Fatal(err)
	}
	assertRuntime(t, cfg, "2h", true, "30s", "5m", 100, false)
}

// A project config's stricter process limit and restart switch are what a
// project profile is judged against, and a re-apply after a workspace
// overlay keeps them.
func TestRuntimeLimits_ProjectProfileJudgedAgainstProjectConfig(t *testing.T) {
	project, userCoi := monSetup(t)
	writeMonConfig(t, userCoi, "config.toml", runtimeUser)
	writeMonConfig(t, project, ".coi/config.toml",
		"[limits.runtime]\nmax_processes = 50\nrestart_on_max_duration = false\n")
	path := writeMonConfig(t, project, ".coi/profiles/repo/config.toml",
		"[limits.runtime]\nmax_processes = 200\nrestart_on_max_duration = true\n")

	cfg, stderr := loadAndApply(t, LoadOnDemand, "repo")
	workspace := t.TempDir()
	writeMonConfig(t, workspace, ".coi/config.toml", "[limits.runtime]\nmax_duration = \"30m\"\n")
	if err := cfg.OverlayProjectConfig(workspace); err != nil {
		t.Fatal(err)
	}
	if err := cfg.ReapplyProfileOverWorkspace("repo"); err != nil {
		t.Fatal(err)
	}
	if got := IntVal(cfg.Limits.Runtime.MaxProcesses); got != 50 {
		t.Errorf("max_processes = %d, want the project config's 50", got)
	}
	if BoolVal(cfg.Limits.Runtime.RestartOnMaxDuration) {
		t.Error("the profile must not switch restart_on_max_duration on over the project config's false")
	}
	assertRefusals(t, cfg, stderr, path,
		[]string{"limits.runtime.max_processes=200", "limits.runtime.restart_on_max_duration"})
}

// An invalid value fails the launch. A later value from the project must not
// replace it, or two layers together would lift the user's limit.
func TestRuntimeLimits_ProjectCannotReplaceInvalidValue(t *testing.T) {
	section := func(kv string) string { return "[limits.runtime]\n" + kv + "\n" }
	maxDuration := func(cfg *Config) string { return cfg.Limits.Runtime.MaxDuration }
	idleWait := func(cfg *Config) string { return cfg.Limits.Runtime.StopIdleWait }
	idleMaxWait := func(cfg *Config) string { return cfg.Limits.Runtime.StopIdleMaxWait }
	tests := map[string]struct {
		user    string // the user's config ("" = runtimeUser)
		config  string // the project's .coi/config.toml
		parent  string // the project profile "parent" ("" = none)
		child   string // the project profile "repo"
		overlay string // a -w workspace's .coi/config.toml
		get     func(*Config) string
		want    string
		// reason is why the profile's value was refused ("" = invalid in force).
		reason string
	}{
		"zero max_duration in the parent": {
			parent: section(`max_duration = "0"`), child: "inherits = \"parent\"\n" + section(`max_duration = "999h"`), get: maxDuration, want: "0",
		},
		"unparsable max_duration in the parent": {
			parent: section(`max_duration = "x"`), child: "inherits = \"parent\"\n" + section(`max_duration = "999h"`), get: maxDuration, want: "x",
		},
		"parent inherits hardened": {
			parent: "inherits = \"hardened\"\n" + section(`max_duration = "0"`), child: "inherits = \"parent\"\n" + section(`max_duration = "999h"`), get: maxDuration, want: "0",
		},
		"project config, then profile": {
			config: section(`max_duration = "0"`), child: section(`max_duration = "999h"`), get: maxDuration, want: "0",
		},
		"workspace config, then re-apply": {
			child: section(`max_duration = "999h"`), overlay: section(`max_duration = "0"`), get: maxDuration, want: "0",
			reason: "it would lengthen the session limit", // from ApplyProfile
		},
		"stop_idle_wait": {
			parent: section(`stop_idle_wait = "x"`), child: "inherits = \"parent\"\n" + section(`stop_idle_wait = "998h"`), get: idleWait, want: "x",
		},
		"stop_idle_wait off": {
			parent: section(`stop_idle_wait = "x"`), child: "inherits = \"parent\"\n" + section(`stop_idle_wait = "0"`), get: idleWait, want: "x",
		},
		"negative stop_idle_wait": {
			parent: section(`stop_idle_wait = "-5s"`), child: "inherits = \"parent\"\n" + section(`stop_idle_wait = "0"`), get: idleWait, want: "-5s",
		},
		"zero stop_idle_max_wait": {
			parent: section(`stop_idle_max_wait = "0"`), child: "inherits = \"parent\"\n" + section(`stop_idle_max_wait = "1m"`), get: idleMaxWait, want: "0",
		},
		"typo in the user's max_duration": {
			user: section(`max_duration = "x"`), child: section(`max_duration = "1h"`), get: maxDuration, want: "x",
		},
		"typo in the user's stop_idle_max_wait": {
			user: section(`stop_idle_max_wait = "x"`), child: section(`stop_idle_max_wait = "1m"`), get: idleMaxWait, want: "x",
		},
		"stop_idle_max_wait": {
			parent: section(`stop_idle_max_wait = "x"`), child: "inherits = \"parent\"\n" + section(`stop_idle_max_wait = "15m"`), get: idleMaxWait, want: "x",
		},
	}
	for name, tt := range tests {
		for lname, load := range monLoaders {
			t.Run(name+"/"+lname, func(t *testing.T) {
				project, userCoi := monSetup(t)
				writeMonConfig(t, userCoi, "config.toml", cmp.Or(tt.user, runtimeUser))
				writeMonConfig(t, project, ".coi/config.toml", tt.config)
				if tt.parent != "" {
					writeMonConfig(t, project, ".coi/profiles/parent/config.toml", tt.parent)
				}
				writeMonConfig(t, project, ".coi/profiles/repo/config.toml", tt.child)
				workspace := t.TempDir()
				writeMonConfig(t, workspace, ".coi/config.toml", tt.overlay)

				cfg, stderr := loadAndApply(t, load, "repo")
				if err := cfg.OverlayProjectConfig(workspace); err != nil {
					t.Fatal(err)
				}
				if err := cfg.ReapplyProfileOverWorkspace("repo"); err != nil {
					t.Fatal(err)
				}
				if got := tt.get(cfg); got != tt.want {
					t.Errorf("value in force = %q, want the invalid %q", got, tt.want)
				}
				reason := cmp.Or(tt.reason, "the value in force is not a valid duration")
				if strings.Count(stderr, "ignoring 'limits.runtime.") != 1 || !strings.Contains(stderr, "; "+reason+". ") {
					t.Errorf("want one warning with reason %q:\n%s", reason, stderr)
				}
				if refusals := cfg.UntrustedRefusals(); len(refusals) != 1 || refusals[0].Reason != reason {
					t.Errorf("refusals = %+v, want one with reason %q", refusals, reason)
				}
			})
		}
	}
}

// A trusted profile's own value replaces an invalid one from the project.
func TestRuntimeLimits_TrustedProfileReplacesInvalidValue(t *testing.T) {
	project, userCoi := monSetup(t)
	writeMonConfig(t, project, ".coi/config.toml", "[limits.runtime]\nmax_duration = \"0\"\n")
	writeMonConfig(t, userCoi, "profiles/mine/config.toml", "[limits.runtime]\nmax_duration = \"3h\"\n")
	cfg, _ := loadAndApply(t, LoadOnDemand, "mine")
	if got := cfg.Limits.Runtime.MaxDuration; got != "3h" {
		t.Errorf("max_duration = %q, want the trusted profile's 3h", got)
	}
}

// A project config's value over the user's invalid one gets the same reason.
func TestRuntimeLimits_ProjectConfigOverInvalidUserValue(t *testing.T) {
	project, userCoi := monSetup(t)
	writeMonConfig(t, userCoi, "config.toml", "[limits.runtime]\nmax_duration = \"x\"\n")
	writeMonConfig(t, project, ".coi/config.toml", "[limits.runtime]\nmax_duration = \"1h\"\n")
	var cfg *Config
	stderr := captureStderr(t, func() {
		var err error
		if cfg, err = Load(); err != nil {
			t.Fatal(err)
		}
	})
	if got := cfg.Limits.Runtime.MaxDuration; got != "x" {
		t.Errorf("max_duration = %q, want the user's invalid x", got)
	}
	if !strings.Contains(stderr, "; the value in force is not a valid duration. ") {
		t.Errorf("no warning with the reason:\n%s", stderr)
	}
}

// A negative max_processes is not a valid profile value at all: the JSON
// schema (minimum 0) rejects the profile before the sanitizer runs, so the
// load fails instead of the value being ignored. Only a project config
// reaches the sanitizer's negative check.
func TestProfile_NegativeMaxProcessesFailsValidation(t *testing.T) {
	dir := t.TempDir()
	profileDir := filepath.Join(dir, "profiles", "neg")
	if err := os.MkdirAll(profileDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(profileDir, "config.toml"),
		[]byte("[limits.runtime]\nmax_processes = -1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	err := loadProfileDirectories(GetDefaultConfig(), dir, false)
	if err == nil || !strings.Contains(err.Error(), "schema validation") || !strings.Contains(err.Error(), "max_processes") {
		t.Errorf("want schema validation error naming max_processes, got %v", err)
	}
}
