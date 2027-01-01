package image

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/container"
)

const buildEgressName = "coi-build-egress-t"

const bareNIC = "config: {}\ndevices:\n  eth0:\n    type: nic\n    network: incusbr0\n"

// fakeBuildIncus puts an `incus` first on PATH that logs every call, serves
// eth0 with no cap until a limits.egress= write stores it (or refuses that
// write when failSet), and accepts everything else.
func fakeBuildIncus(t *testing.T, failSet bool) (logPath string) {
	t.Helper()
	return fakeBuildIncusWith(t, failSet, bareNIC, bareNIC+"    limits.egress: 10Mbit\n")
}

// fakeBuildIncusWith is fakeBuildIncus with the config served before the cap
// is written and the one served after.
func fakeBuildIncusWith(t *testing.T, failSet bool, bare, capped string) (logPath string) {
	t.Helper()
	dir := t.TempDir()
	logPath = filepath.Join(dir, "calls")
	set := filepath.Join(dir, "set")
	for name, body := range map[string]string{"bare": bare, "capped": capped} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write := "touch " + set
	if failSet {
		write = "echo refused >&2; exit 1"
	}
	script := `#!/bin/sh
echo "$*" >> ` + logPath + `
case "$*" in
  *"config device set "*"limits.egress="*) ` + write + ` ;;
  *"config device override "*) ;;
  *"config show "*) if [ -f ` + set + ` ]; then cat ` + filepath.Join(dir, "capped") + `; else cat ` + filepath.Join(dir, "bare") + `; fi ;;
esac
exit 0
`
	if err := os.WriteFile(filepath.Join(dir, "incus"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return logPath
}

func callAt(log, sub string) int { return strings.Index(log, sub) }

// The build container runs [container.build] commands that can come from an
// untrusted project config, so it is capped before its first boot.
func TestBuildContainerIsCappedBeforeBoot(t *testing.T) {
	logPath := fakeBuildIncus(t, false)
	b := NewBuilder(BuildOptions{BaseImage: "img", EgressRate: container.EgressCap{Rate: "10Mbit"}, Logger: func(string) {}})
	b.mgr = container.NewManager(buildEgressName)
	b.net = &fakeBuildNetwork{mode: config.NetworkModeOpen}
	if err := b.launchCapped("img"); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(logPath)
	log := string(raw)
	set, start := callAt(log, "config device set "+buildEgressName+" eth0 limits.egress=10Mbit"), callAt(log, "start "+buildEgressName)
	if set < 0 || start < 0 || set > start {
		t.Errorf("want the cap set before the start; calls:\n%s", log)
	}
}

// A cap that cannot be applied fails the build loudly: the instance is deleted
// and never booted uncapped.
func TestBuildContainerCapFailureRefusesBoot(t *testing.T) {
	logPath := fakeBuildIncus(t, true)
	b := NewBuilder(BuildOptions{BaseImage: "img", EgressRate: container.EgressCap{Rate: "10Mbit"}, Logger: func(string) {}})
	b.mgr = container.NewManager(buildEgressName)
	b.net = &fakeBuildNetwork{mode: config.NetworkModeOpen}
	err := b.launchCapped("img")
	if err == nil || !strings.Contains(err.Error(), "limits.network.egress") {
		t.Fatalf("err = %v, want a refusal naming limits.network.egress", err)
	}
	raw, _ := os.ReadFile(logPath)
	log := string(raw)
	if callAt(log, "start "+buildEgressName) >= 0 {
		t.Errorf("must not boot uncapped; calls:\n%s", log)
	}
	if callAt(log, "delete "+buildEgressName) < 0 {
		t.Errorf("want the created instance deleted; calls:\n%s", log)
	}
}

// An invalid rate is refused before any instance exists.
func TestBuildContainerInvalidRateRefusedBeforeInit(t *testing.T) {
	logPath := fakeBuildIncus(t, false)
	b := NewBuilder(BuildOptions{BaseImage: "img", EgressRate: container.EgressCap{Rate: "63kbit"}, Logger: func(string) {}})
	b.mgr = container.NewManager(buildEgressName)
	b.net = &fakeBuildNetwork{mode: config.NetworkModeOpen}
	err := b.launchCapped("img")
	if err == nil || !strings.Contains(err.Error(), "64kbit") {
		t.Fatalf("err = %v, want the 64kbit floor", err)
	}
	raw, _ := os.ReadFile(logPath)
	if strings.Contains(string(raw), "init ") {
		t.Errorf("no instance may be created; calls:\n%s", raw)
	}
}

// The build container runs a project's [container.build] commands: a rate a
// project config set never replaces a tighter cap the user set in Incus (the
// build is refused and its instance deleted, never booted), a tighter one and
// a trusted looser one are applied.
func TestBuildContainerProjectEgressRate(t *testing.T) {
	const userCap = "5Mbit"
	for _, tc := range []struct {
		name, rate  string
		fromProject bool
		wantErr     bool
	}{
		{"project looser", "10Gbit", true, true},
		{"project tighter", "2Mbit", true, false},
		{"trusted looser", "10Gbit", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logPath := fakeBuildIncusWith(t, false, bareNIC+"    limits.egress: "+userCap+"\n", bareNIC+"    limits.egress: "+tc.rate+"\n")
			b := NewBuilder(BuildOptions{BaseImage: "img", EgressRate: container.EgressCap{Rate: tc.rate, FromProject: tc.fromProject}, Logger: func(string) {}})
			b.mgr = container.NewManager(buildEgressName)
			b.net = &fakeBuildNetwork{mode: config.NetworkModeOpen}
			err := b.launchCapped("img")
			raw, _ := os.ReadFile(logPath)
			log := string(raw)
			if tc.wantErr {
				if err == nil || !container.IsProjectEgressConflict(err) || !strings.Contains(err.Error(), userCap) {
					t.Fatalf("want a refusal naming the Incus cap, got %v", err)
				}
				if callAt(log, "start "+buildEgressName) >= 0 || callAt(log, "limits.egress=") >= 0 {
					t.Errorf("no cap write and no start; calls:\n%s", log)
				}
				if callAt(log, "delete "+buildEgressName) < 0 {
					t.Errorf("want the created instance deleted; calls:\n%s", log)
				}
				return
			}
			set, start := callAt(log, "limits.egress="+tc.rate), callAt(log, "start "+buildEgressName)
			if err != nil || set < 0 || start < 0 || set > start {
				t.Errorf("want the cap set before the start (err %v); calls:\n%s", err, log)
			}
		})
	}
}

// The real launch step sets both the anti-spoofing keys and the cap on eth0
// before the first boot, and blocks the network only after it.
func TestLaunchBuildContainer_KeysAndCapBeforeBoot(t *testing.T) {
	capped := filepath.Join(t.TempDir(), "capped")
	fake := &fakeBuildNetwork{mode: config.NetworkModeRestricted}
	logPath := useFakeNetwork(t, fake, `*"limits.egress=10Mbit"*) touch `+capped+` ;;
*"config show"*) printf 'config: {}\ndevices:\n  eth0:\n    type: nic\n'; [ ! -f `+capped+` ] || echo '    limits.egress: 10Mbit' ;;`)
	b := NewBuilder(BuildOptions{BaseImage: "coi-base", EgressRate: container.EgressCap{Rate: "10Mbit"}, Logger: func(string) {}})
	if err := b.launchBuildContainer(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = b.cleanup() })
	log := readLog(t, logPath)
	start := "start " + BuildContainer
	for _, key := range []string{"security.mac_filtering", "limits.egress=10Mbit"} {
		if !before(log, key, start) {
			t.Errorf("%s must be set before the first boot:\n%s", key, log)
		}
	}
	if !before(log, start, "net boot") {
		t.Errorf("the boot block follows the start:\n%s", log)
	}
}
