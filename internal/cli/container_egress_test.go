package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const egressName = "coi-abc12345-1"

// egressCases are fakeIncusCases cases where `config show` serves eth0 with no
// limits.egress until a `config device set .. limits.egress=` write stores it,
// or, with fail, where that write is refused.
func egressCases(t *testing.T, fail bool) string {
	t.Helper()
	dir := t.TempDir()
	bare, capped, set := filepath.Join(dir, "bare"), filepath.Join(dir, "capped"), filepath.Join(dir, "set")
	if err := os.WriteFile(bare, []byte(nicBareConfig), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(capped, []byte(nicBareConfig+"    limits.egress: 10Mbit\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	write := "touch " + set
	if fail {
		write = "echo refused >&2; exit 1"
	}
	return `  *"config device set "*"limits.egress="*) ` + write + ` ;;
  *"config device override "*) ;;
  *"config show "*) if [ -f ` + set + ` ]; then cat ` + capped + `; else cat ` + bare + `; fi ;;
`
}

const egressUserConfig = "[network]\nmode = \"open\"\nuse_sudo = false\nblock_metadata_endpoint = false\n\n[limits.network]\negress = \"10Mbit\"\n"

func runEgress(t *testing.T, cfg, status string, fail bool, args ...string) (log string, err error) {
	t.Helper()
	return runEgressNamed(t, egressName, cfg, status, fail, args...)
}

func runEgressNamed(t *testing.T, name, cfg, status string, fail bool, args ...string) (log string, err error) {
	t.Helper()
	setupProfilesHome(t, nil, cfg)
	logPath := fakeIncusCases(t, name, nicBareConfig, status, egressCases(t, fail))
	captureOutput(t, &os.Stderr, func() { err = executeArgs(t, args...) })
	b, _ := os.ReadFile(logPath)
	return string(b), err
}

// coi container start applies the configured cap to a stopped coi container
// before it boots it, in every network mode, and refuses to boot it when the
// cap cannot be applied.
func TestContainerStart_AppliesEgressCapBeforeStart(t *testing.T) {
	log, err := runEgress(t, egressUserConfig, "STOPPED", false, "container", "start", egressName)
	if err != nil {
		t.Fatal(err)
	}
	set, start := callIndex(log, "config device set "+egressName+" eth0 limits.egress=10Mbit"), callIndex(log, "start "+egressName)
	if set < 0 || start < 0 || set > start {
		t.Errorf("want the cap set before the start; calls:\n%s", log)
	}
}

func TestContainerStart_EgressCapFailureRefusesBoot(t *testing.T) {
	log, err := runEgress(t, egressUserConfig, "STOPPED", true, "container", "start", egressName)
	if err == nil || !strings.Contains(err.Error(), "limits.network.egress") {
		t.Fatalf("err = %v, want a refusal naming limits.network.egress", err)
	}
	if callIndex(log, "start "+egressName) >= 0 {
		t.Errorf("the container must not boot uncapped; calls:\n%s", log)
	}
}

// A running coi container is not changed (coi does not touch a live NIC); one
// whose cap differs from the configured one is refused.
func TestContainerStart_RunningWithoutCapIsRefused(t *testing.T) {
	log, err := runEgress(t, egressUserConfig, "RUNNING", false, "container", "start", egressName)
	if err == nil || !strings.Contains(err.Error(), "limits.network.egress") {
		t.Fatalf("err = %v, want a mismatch refusal", err)
	}
	if strings.Contains(log, "limits.egress=") || callIndex(log, "start "+egressName) >= 0 {
		t.Errorf("a running container must be neither changed nor started; calls:\n%s", log)
	}
}

// coi container start validates the rate itself, whatever the state: the error
// names the 64kbit floor, and nothing is changed or started.
func TestContainerStart_InvalidEgressRateRefused(t *testing.T) {
	cfg := "[network]\nmode = \"open\"\nuse_sudo = false\nblock_metadata_endpoint = false\n\n[limits.network]\negress = \"63kbit\"\n"
	for _, status := range []string{"RUNNING", "STOPPED"} {
		t.Run(status, func(t *testing.T) {
			log, err := runEgress(t, cfg, status, false, "container", "start", egressName)
			if err == nil || !strings.Contains(err.Error(), "64kbit") {
				t.Fatalf("err = %v, want the 64kbit floor", err)
			}
			if strings.Contains(log, "limits.egress=") || callIndex(log, "start "+egressName) >= 0 {
				t.Errorf("want no cap written and no start; calls:\n%s", log)
			}
		})
	}
}

// With no cap configured and none on the container, start is unchanged.
func TestContainerStart_NoCapConfigured(t *testing.T) {
	log, err := runEgress(t, "[network]\nmode = \"open\"\nuse_sudo = false\nblock_metadata_endpoint = false\n", "STOPPED", false, "container", "start", egressName)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(log, "config device set") || callIndex(log, "start "+egressName) < 0 {
		t.Errorf("want a plain start; calls:\n%s", log)
	}
}

// coi container launch validates the rate before any Incus call: 63kbit is
// below the 64kbit floor and must never reach eth0.
func TestContainerLaunch_InvalidEgressRateRefusedBeforeIncus(t *testing.T) {
	cfg := "[network]\nmode = \"open\"\nuse_sudo = false\nblock_metadata_endpoint = false\n\n[limits.network]\negress = \"63kbit\"\n"
	log, err := runEgress(t, cfg, "RUNNING", false, "container", "launch", "coi-default", egressName)
	if err == nil || !strings.Contains(err.Error(), "64kbit") {
		t.Fatalf("err = %v, want the 64kbit floor", err)
	}
	if strings.Contains(log, "init ") || strings.Contains(log, "limits.egress=") {
		t.Errorf("no instance may be created or capped; calls:\n%s", log)
	}
}

// When the cap cannot be applied the freshly created instance is deleted, not
// left stopped for a later start to boot uncapped.
func TestContainerLaunch_EgressFailureDeletesCreatedInstance(t *testing.T) {
	log, err := runEgress(t, egressUserConfig, "RUNNING", true, "container", "launch", "coi-default", egressName)
	if err == nil || !strings.Contains(err.Error(), "limits.network.egress") {
		t.Fatalf("err = %v, want the egress refusal", err)
	}
	if callIndex(log, "start "+egressName) >= 0 {
		t.Errorf("must not start; calls:\n%s", log)
	}
	if !strings.Contains(log, "delete "+egressName) {
		t.Errorf("want the created instance deleted; calls:\n%s", log)
	}
}

// The cap does not depend on the instance name: a container without the coi-
// prefix is capped (or refused) like any other when egress is configured.
const plainName = "plain-aud1"

func TestContainerLaunch_NonCoiNameIsCapped(t *testing.T) {
	log, err := runEgressNamed(t, plainName, egressUserConfig, "RUNNING", false, "container", "launch", "coi-default", plainName)
	if err != nil {
		t.Fatal(err)
	}
	set := callIndex(log, "config device set "+plainName+" eth0 limits.egress=10Mbit")
	start := callIndex(log, "start "+plainName)
	if set < 0 || (start >= 0 && set > start) {
		t.Errorf("want the cap set before any start; calls:\n%s", log)
	}
}

func TestContainerLaunch_NonCoiNameCapFailureDeletesInstance(t *testing.T) {
	log, err := runEgressNamed(t, plainName, egressUserConfig, "RUNNING", true, "container", "launch", "coi-default", plainName)
	if err == nil || !strings.Contains(err.Error(), "limits.network.egress") {
		t.Fatalf("err = %v, want the egress refusal", err)
	}
	if callIndex(log, "start "+plainName) >= 0 || !strings.Contains(log, "delete "+plainName) {
		t.Errorf("must not start and must delete the instance; calls:\n%s", log)
	}
}

func TestContainerStart_NonCoiNameIsCapped(t *testing.T) {
	log, err := runEgressNamed(t, plainName, egressUserConfig, "STOPPED", false, "container", "start", plainName)
	if err != nil {
		t.Fatal(err)
	}
	set, start := callIndex(log, "config device set "+plainName+" eth0 limits.egress=10Mbit"), callIndex(log, "start "+plainName)
	if set < 0 || start < 0 || set > start {
		t.Errorf("want the cap set before the start; calls:\n%s", log)
	}
}

func TestContainerStart_NonCoiNameCapFailureRefusesBoot(t *testing.T) {
	log, err := runEgressNamed(t, plainName, egressUserConfig, "STOPPED", true, "container", "start", plainName)
	if err == nil || !strings.Contains(err.Error(), "limits.network.egress") {
		t.Fatalf("err = %v, want a refusal naming limits.network.egress", err)
	}
	if callIndex(log, "start "+plainName) >= 0 {
		t.Errorf("must not boot uncapped; calls:\n%s", log)
	}
}

func TestContainerStart_NonCoiNameRunningWithoutCapIsRefused(t *testing.T) {
	log, err := runEgressNamed(t, plainName, egressUserConfig, "RUNNING", false, "container", "start", plainName)
	if err == nil || !strings.Contains(err.Error(), "limits.network.egress") {
		t.Fatalf("err = %v, want a mismatch refusal", err)
	}
	if callIndex(log, "start "+plainName) >= 0 {
		t.Errorf("must not start; calls:\n%s", log)
	}
}

// With no cap configured a non-coi container is left exactly as before.
func TestContainerStart_NonCoiNameNoCapConfigured(t *testing.T) {
	log, err := runEgressNamed(t, plainName, "[network]\nmode = \"open\"\nuse_sudo = false\nblock_metadata_endpoint = false\n", "STOPPED", false, "container", "start", plainName)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(log, "config device set") || callIndex(log, "start "+plainName) < 0 {
		t.Errorf("want a plain start; calls:\n%s", log)
	}
}

// Removing the setting lifts the cap coi set on a non-coi instance too, before
// it boots; a running one still carrying it is refused, as a coi one is.
func TestContainerStart_NonCoiNameLiftsCoisOwnCap(t *testing.T) {
	const noCap = "[network]\nmode = \"open\"\nuse_sudo = false\nblock_metadata_endpoint = false\n"
	owned := strings.Replace(nicBareConfig, "config: {}", "config:\n  user.coi.egress: 10Mbit", 1) + "    limits.egress: 10Mbit\n"
	run := func(status string) (string, error) {
		setupProfilesHome(t, nil, noCap)
		dir := t.TempDir()
		before, after, unset := filepath.Join(dir, "before"), filepath.Join(dir, "after"), filepath.Join(dir, "unset")
		for path, body := range map[string]string{before: owned, after: nicBareConfig} {
			if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		cases := `  *"config device unset "*" limits.egress"*) touch ` + unset + ` ;;
  *"config device override "*) ;;
  *"config unset "*) ;;
  *"config show "*) if [ -f ` + unset + ` ]; then cat ` + after + `; else cat ` + before + `; fi ;;
`
		logPath := fakeIncusCases(t, plainName, nicBareConfig, status, cases)
		var err error
		captureOutput(t, &os.Stderr, func() { err = executeArgs(t, "container", "start", plainName) })
		b, _ := os.ReadFile(logPath)
		return string(b), err
	}

	log, err := run("STOPPED")
	if err != nil {
		t.Fatal(err)
	}
	lift, start := callIndex(log, "config device unset "+plainName+" eth0 limits.egress"), callIndex(log, "start "+plainName)
	if lift < 0 || start < 0 || lift > start {
		t.Errorf("want coi's cap lifted before the start; calls:\n%s", log)
	}

	log, err = run("RUNNING")
	if err == nil || !strings.Contains(err.Error(), "limits.network.egress") {
		t.Fatalf("running: err = %v, want a mismatch refusal", err)
	}
	if callIndex(log, "start "+plainName) >= 0 {
		t.Errorf("running: must not start; calls:\n%s", log)
	}
}

// A name `incus list ^<name>$` cannot match (remote-qualified, or missing) is
// not listed; with a cap configured the start is refused, never booted
// uncapped.
func TestContainerStart_UnlistedNameWithCapIsRefused(t *testing.T) {
	for _, name := range []string{"local:" + egressName, egressName} {
		log, err := runEgressNamed(t, name, egressUserConfig, "", false, "container", "start", name)
		if err == nil || !strings.Contains(err.Error(), "limits.network.egress") {
			t.Fatalf("%s: err = %v, want a refusal naming limits.network.egress", name, err)
		}
		if callIndex(log, "start "+name) >= 0 {
			t.Errorf("%s: must not boot uncapped; calls:\n%s", name, log)
		}
	}
}
