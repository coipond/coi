package cli

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/container"
	"github.com/coipond/coi/internal/image"
)

// The user's own Incus cap on eth0 of every instance below, and the cases a
// rate has to meet: a rate a project config set that is looser than it is
// refused before any write or start, a tighter one and a trusted looser one
// are applied.
const userIncusCap = "5Mbit"

var projectRateCases = []struct {
	name        string
	rate        string
	fromProject bool
	wantErr     bool
}{
	{"project looser", "10Gbit", true, true},
	{"project tighter", "2Mbit", true, false},
	{"trusted looser", "10Gbit", false, false},
}

func projectRateApp(persistent bool, rate string, fromProject bool) *App {
	a := runWorkspaceKeyApp(persistent)
	a.cfg.Limits.Network.Egress = rate
	a.cfg.Limits.Network.EgressFromProject = fromProject
	return a
}

// withCap is the config with the user's cap on eth0, or with rate once written.
func withCap(base, rate string) string { return base + "    limits.egress: " + rate + "\n" }

func assertProjectOutcome(t *testing.T, logPath, name, rate string, wantErr bool, err error) {
	t.Helper()
	b, _ := os.ReadFile(logPath)
	log := string(b)
	if wantErr {
		if err == nil {
			t.Fatalf("want a refusal; calls:\n%s", log)
		}
		for _, s := range []string{"limits.network.egress", rate, userIncusCap, "~/.coi/config.toml"} {
			if !strings.Contains(err.Error(), s) {
				t.Errorf("error lacks %q: %v", s, err)
			}
		}
		if strings.Contains(err.Error(), "needs a bridged") || strings.Count(err.Error(), rate) != 1 || strings.Contains(err.Error(), "looser than it") {
			t.Errorf("want the plain refusal, no NIC hint, the rate once: %v", err)
		}
		if strings.Contains(err.Error(), "device set") {
			t.Errorf("the refusal must not tell the user to raise the Incus cap: %v", err)
		}
		if strings.Contains(log, "start "+name) || strings.Contains(log, "limits.egress=") || strings.Contains(log, "user.coi.egress") {
			t.Errorf("want no cap write and no start; calls:\n%s", log)
		}
		return
	}
	set, start := strings.Index(log, "config device set "+name+" eth0 limits.egress="+rate), strings.Index(log, "start "+name)
	if set < 0 || start < 0 || set > start {
		t.Errorf("want the cap set before the start (err %v); calls:\n%s", err, log)
	}
}

// coi run: a fresh launch and a persistent restart.
func TestLaunchContainerRunPhase_ProjectEgressRate(t *testing.T) {
	for i, tc := range projectRateCases {
		t.Run("create/"+tc.name, func(t *testing.T) {
			t.Setenv("HOME", t.TempDir())
			name := fmt.Sprintf("run-pr-create-%d", i)
			before := withCap(nicBareConfig, userIncusCap)
			logPath := fakeIncusCases(t, name, before, "", runEgressSetCase(tc.rate, withCap(nicBareConfig, tc.rate)))
			a := projectRateApp(false, tc.rate, tc.fromProject)
			s := &runState{absWorkspace: t.TempDir(), containerName: name, img: "coi-default", slot: 1}
			_, err := a.launchContainerRunPhase(s).Run(context.Background())
			assertProjectOutcome(t, logPath, name, tc.rate, tc.wantErr, err)
		})
		t.Run("restart/"+tc.name, func(t *testing.T) {
			t.Setenv("HOME", t.TempDir())
			ws := t.TempDir()
			name := fmt.Sprintf("run-pr-restart-%d", i)
			logPath := fakeIncusCases(t, name, runEgressWorkspace(ws, "    limits.egress: "+userIncusCap+"\n"), "STOPPED",
				runEgressSetCase(tc.rate, runEgressWorkspace(ws, "    limits.egress: "+tc.rate+"\n")))
			a := projectRateApp(true, tc.rate, tc.fromProject)
			s := &runState{absWorkspace: ws, containerName: name, img: "coi-default", slot: 1}
			_, err := a.launchContainerRunPhase(s).Run(context.Background())
			assertProjectOutcome(t, logPath, name, tc.rate, tc.wantErr, err)
		})
	}
}

// coi container launch (before the first boot) and coi container start (a
// stopped instance is capped, a running one is checked).
func TestContainerLaunchAndStart_ProjectEgressRate(t *testing.T) {
	for i, tc := range projectRateCases {
		cases := runEgressSetCase(tc.rate, withCap(nicBareConfig, tc.rate))
		t.Run("launch/"+tc.name, func(t *testing.T) {
			name := fmt.Sprintf("plain-pr-launch-%d", i)
			logPath := fakeIncusCases(t, name, withCap(nicBareConfig, userIncusCap), "", cases)
			err := projectRateApp(false, tc.rate, tc.fromProject).enableNICSecurityBeforeBoot(name)
			b, _ := os.ReadFile(logPath)
			if tc.wantErr {
				assertProjectOutcome(t, logPath, name, tc.rate, true, err)
			} else if err != nil || !strings.Contains(string(b), "limits.egress="+tc.rate) {
				t.Errorf("want the cap set (err %v); calls:\n%s", err, b)
			}
		})
		t.Run("start stopped/"+tc.name, func(t *testing.T) {
			name := fmt.Sprintf("plain-pr-stopped-%d", i)
			logPath := fakeIncusCases(t, name, withCap(nicBareConfig, userIncusCap), "STOPPED", cases)
			err := projectRateApp(false, tc.rate, tc.fromProject).reconcileNICBeforeStart(name, true, true, nil)
			b, _ := os.ReadFile(logPath)
			if tc.wantErr {
				assertProjectOutcome(t, logPath, name, tc.rate, true, err)
			} else if err != nil || !strings.Contains(string(b), "limits.egress="+tc.rate) {
				t.Errorf("want the cap set (err %v); calls:\n%s", err, b)
			}
		})
		t.Run("start running/"+tc.name, func(t *testing.T) {
			name := fmt.Sprintf("plain-pr-running-%d", i)
			logPath := fakeIncusCases(t, name, withCap(nicBareConfig, userIncusCap), "RUNNING", cases)
			err := projectRateApp(false, tc.rate, tc.fromProject).reconcileNICBeforeStart(name, true, false, nil)
			b, _ := os.ReadFile(logPath)
			if strings.Contains(string(b), "limits.egress=") {
				t.Errorf("a running instance must not be written; calls:\n%s", b)
			}
			if tc.wantErr {
				assertProjectOutcome(t, logPath, name, tc.rate, true, err)
			} else if err == nil {
				t.Error("a running instance whose cap is not the configured rate is refused")
			}
		})
	}
}

// The build container carries the marker too: the cap of the config, and of
// each profile `coi build --all` builds.
func TestBuildOptions_CarryTheEgressMarker(t *testing.T) {
	cfg := config.GetDefaultConfig()
	cfg.Limits.Network.Egress = "10Mbit"
	cfg.Limits.Network.EgressFromProject = true
	if got := imageBuildOptions(cfg, image.BuildOptions{}).EgressRate; got != (container.EgressCap{Rate: "10Mbit", FromProject: true}) {
		t.Errorf("config cap = %+v", got)
	}
	profileLimits := &config.LimitsConfig{}
	profileLimits.Network.Egress = "2Mbit"
	profileLimits.Network.EgressFromProject = true
	cfg.Profiles = map[string]config.ProfileConfig{
		"proj":    {Limits: profileLimits},
		"trusted": {Limits: &config.LimitsConfig{Network: config.NetworkLimits{Egress: "3Mbit"}}},
		"plain":   {},
	}
	for profile, want := range map[string]container.EgressCap{
		"proj":    {Rate: "2Mbit", FromProject: true},
		"trusted": {Rate: "3Mbit"},
		"plain":   {Rate: "10Mbit", FromProject: true},
	} {
		if got := profileBuildOptions(cfg, profile, image.BuildOptions{}).EgressRate; got != want {
			t.Errorf("profile %s cap = %+v, want %+v", profile, got, want)
		}
	}
}
