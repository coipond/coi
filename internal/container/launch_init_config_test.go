package container

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// incusCalls returns the logged incus calls, project prefix stripped.
func incusCalls(t *testing.T, logPath string) []string {
	t.Helper()
	out := calls(t, logPath)
	for i, c := range out {
		out[i] = strings.TrimPrefix(c, "--project default ")
	}
	return out
}

// initCalls returns the logged `incus init` calls, project prefix stripped.
func initCalls(t *testing.T, logPath string) []string {
	t.Helper()
	var out []string
	for _, c := range incusCalls(t, logPath) {
		if strings.HasPrefix(c, "init ") {
			out = append(out, c)
		}
	}
	return out
}

// defaultPolicyInit is the init argv tail of DefaultHardeningPolicy.
var defaultPolicyInit = " " + strings.Join(InitConfigArgs(DefaultHardeningPolicy()), " ")

// initAndConfigureContainer calls the creation hook once per created
// container, with the image alias (see OnContainerCreated).
func TestInitAndConfigureContainer_CreationHook(t *testing.T) {
	fakeIncusScript(t, "exit 0")
	var got []string
	prev := OnContainerCreated
	OnContainerCreated = func(name, alias string) { got = append(got, name+" "+alias) }
	t.Cleanup(func() { OnContainerCreated = prev })
	if err := initAndConfigureContainer("img", "hook-1", "", true, nil, DefaultHardeningPolicy(), initOptions{}); err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0] != "hook-1 img" {
		t.Errorf("creation hook calls = %q, want [hook-1 img]", got)
	}
}

func TestInitAndConfigureContainer_SetsManagedAndInitConfig(t *testing.T) {
	logPath := fakeIncusScript(t, "exit 0")

	for _, tc := range []struct {
		name       string
		initConfig []string
		want       string
	}{
		{"no init config", nil, "init img lic-1 --ephemeral -c user.coi.managed=true -c user.coi.image=img" + defaultPolicyInit},
		{"workspace", []string{"user.coi.workspace=/home/u/my proj"}, "init img lic-1 --ephemeral -c user.coi.managed=true -c user.coi.image=img -c user.coi.workspace=/home/u/my proj" + defaultPolicyInit},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_ = os.Remove(logPath)
			if err := initAndConfigureContainer("img", "lic-1", "", true, nil, DefaultHardeningPolicy(), initOptions{config: tc.initConfig}); err != nil {
				t.Fatal(err)
			}
			if got := initCalls(t, logPath); len(got) != 1 || got[0] != tc.want {
				t.Errorf("init calls = %q, want [%q]", got, tc.want)
			}
		})
	}
}

// The kernel-surface policy and the guest API go in the `incus init` call;
// no `config set` runs before preStart.
func TestInitAndConfigureContainer_SettingsAtInit(t *testing.T) {
	logPath := fakeIncusScript(t, "exit 0")
	if err := initAndConfigureContainer("img", "c1", "pool1", true, nil, HardeningPolicy{}, initOptions{}); err != nil {
		t.Fatal(err)
	}
	got := incusCalls(t, logPath)
	if len(got) == 0 || got[0] != "init img c1 --ephemeral -s pool1 -c user.coi.managed=true -c user.coi.image=img -c security.guestapi=false" {
		t.Fatalf("first call = %q", got)
	}
	for _, c := range got[1:] {
		if strings.HasPrefix(c, "config set") || strings.HasPrefix(c, "init") {
			t.Errorf("unexpected write after init: %q", c)
		}
	}
}

func TestManagerLaunch_PassesInitConfig(t *testing.T) {
	logPath := fakeIncusScript(t, "exit 0")

	want := "init img mli-1 --ephemeral -c user.coi.managed=true -c user.coi.image=img -c user.coi.workspace=/home/u/proj" + defaultPolicyInit
	m := &Manager{ContainerName: "mli-1", InitConfig: []string{"user.coi.workspace=/home/u/proj"}}
	for name, launch := range map[string]func() error{
		"LaunchWithPolicy":         func() error { return m.LaunchWithPolicy("img", true, "", DefaultHardeningPolicy()) },
		"LaunchWithPreStartPolicy": func() error { return m.LaunchWithPreStartPolicy("img", true, "", nil, DefaultHardeningPolicy()) },
	} {
		t.Run(name, func(t *testing.T) {
			_ = os.Remove(logPath)
			if err := launch(); err != nil {
				t.Fatal(err)
			}
			if got := initCalls(t, logPath); len(got) != 1 || got[0] != want {
				t.Errorf("init calls = %q, want [%q]", got, want)
			}
		})
	}
}

func TestLaunchContainer_RecreateKeepsInitConfig(t *testing.T) {
	origTimeout, origInterval := startSettleTimeout, startSettleInterval
	t.Cleanup(func() { startSettleTimeout, startSettleInterval = origTimeout, origInterval })
	startSettleTimeout, startSettleInterval = time.Second, time.Millisecond

	// The first start fails and Incus deletes the ephemeral container (list
	// is empty), so coi recreates it; the second start succeeds.
	failed := filepath.Join(t.TempDir(), "failed")
	logPath := fakeIncusScript(t, "case \"$*\" in\n  *\"start rli-1\"*) [ -f "+failed+" ] && exit 0; touch "+failed+"; exit 1 ;;\nesac\nexit 0")

	if err := launchContainer("img", "rli-1", "", true, nil, DefaultHardeningPolicy(), initOptions{config: []string{"user.coi.workspace=/home/u/proj"}}); err != nil {
		t.Fatal(err)
	}
	want := "init img rli-1 --ephemeral -c user.coi.managed=true -c user.coi.image=img -c user.coi.workspace=/home/u/proj" + defaultPolicyInit
	got := initCalls(t, logPath)
	if len(got) != 2 || got[0] != want || got[1] != want {
		t.Errorf("init calls = %q, want the first init and the recreate both %q", got, want)
	}
}

// Incus matches the list filter as a case-insensitive regex: after Incus
// deletes the ephemeral container, a case variant (RLI-2 for rli-2), a
// prefix or a regex match (rliX4 for the unquoted rli.4) may still answer
// the query. A listed name that is not the container means deleted, so the
// recreate runs.
func TestLaunchContainer_RecreateWhenTheListedNameIsNotTheContainer(t *testing.T) {
	tests := []struct {
		name      string
		container string
		cases     string
	}{
		{"case variant", "rli-2", `  *"list ^rli-2$ --format=csv --columns=n") echo RLI-2 ;;
  *"list ^rli-2$ --format=csv --columns=ns") echo RLI-2,Stopped ;;
`},
		{"prefix", "rli-3", `  *"list ^rli-3$ --format=csv --columns=ns") echo rli-30,Stopped ;;
`},
		{"metacharacter", "rli.4", `  *"list ^rli.4$ --format=csv --columns=n") echo rliX4 ;;
  *"list ^rli.4$ --format=csv --columns=ns") echo rliX4,Stopped ;;
`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			origTimeout, origInterval := startSettleTimeout, startSettleInterval
			t.Cleanup(func() { startSettleTimeout, startSettleInterval = origTimeout, origInterval })
			startSettleTimeout, startSettleInterval = time.Second, time.Millisecond

			failed := filepath.Join(t.TempDir(), "failed")
			logPath := fakeIncusScript(t, "case \"$*\" in\n"+
				"  *\"start "+tt.container+"\"*) [ -f "+failed+" ] && exit 0; touch "+failed+"; exit 1 ;;\n"+
				tt.cases+"esac\nexit 0")

			if err := launchContainer("img", tt.container, "", true, nil, DefaultHardeningPolicy(), initOptions{}); err != nil {
				t.Fatal(err)
			}
			got := initCalls(t, logPath)
			if len(got) != 2 {
				t.Errorf("init calls = %q, want the first init and the recreate (%s is not %s)", got, tt.name, tt.container)
			}
		})
	}
}

// Manager.PreBootArgs ride on the one `incus init` when Incus takes them, and
// preStart sees PreBootApplied true.
func TestManagerLaunch_PreBootArgsAtInit(t *testing.T) {
	logPath := fakeIncusScript(t, "exit 0")
	m := &Manager{ContainerName: "pba-1", PreBootArgs: PreBootInitArgs()}
	var seen []bool
	preStart := func() error { seen = append(seen, m.PreBootApplied); return nil }
	if err := m.LaunchWithPreStartPolicy("img", true, "", preStart, DefaultHardeningPolicy()); err != nil {
		t.Fatal(err)
	}
	want := "init img pba-1 --ephemeral -c user.coi.managed=true -c user.coi.image=img" + defaultPolicyInit + " " + strings.Join(PreBootInitArgs(), " ")
	if got := initCalls(t, logPath); len(got) != 1 || got[0] != want {
		t.Errorf("init calls = %q, want [%q]", got, want)
	}
	if len(seen) != 1 || !seen[0] {
		t.Errorf("PreBootApplied seen by preStart = %v, want [true]", seen)
	}
}

// When Incus refuses the creation with PreBootArgs, coi creates the container
// without them, and preStart sees PreBootApplied false so it sets the keys
// itself before first boot.
func TestManagerLaunch_PreBootArgsRefused(t *testing.T) {
	logPath := fakeIncusScript(t, "case \"$*\" in\n  *\"init img \"*\"-d eth0,\"*) exit 1 ;;\nesac\nexit 0")
	m := &Manager{ContainerName: "pbr-1", PreBootArgs: PreBootInitArgs(), PreBootApplied: true}
	var seen []bool
	preStart := func() error { seen = append(seen, m.PreBootApplied); return nil }
	if err := m.LaunchWithPreStartPolicy("img", true, "", preStart, DefaultHardeningPolicy()); err != nil {
		t.Fatal(err)
	}
	plain := "init img pbr-1 --ephemeral -c user.coi.managed=true -c user.coi.image=img" + defaultPolicyInit
	got := initCalls(t, logPath)
	if len(got) != 2 || got[0] != plain+" "+strings.Join(PreBootInitArgs(), " ") || got[1] != plain {
		t.Errorf("init calls = %q, want the init with the pre-boot keys, then %q", got, plain)
	}
	if len(seen) != 1 || seen[0] {
		t.Errorf("PreBootApplied seen by preStart = %v, want [false]", seen)
	}
}

// Without PreBootArgs there is one plain init and PreBootApplied stays false.
func TestManagerLaunch_NoPreBootArgs(t *testing.T) {
	logPath := fakeIncusScript(t, "exit 0")
	m := &Manager{ContainerName: "pbn-1"}
	if err := m.LaunchWithPreStartPolicy("img", true, "", nil, DefaultHardeningPolicy()); err != nil {
		t.Fatal(err)
	}
	want := "init img pbn-1 --ephemeral -c user.coi.managed=true -c user.coi.image=img" + defaultPolicyInit
	if got := initCalls(t, logPath); len(got) != 1 || got[0] != want {
		t.Errorf("init calls = %q, want [%q]", got, want)
	}
	if m.PreBootApplied {
		t.Error("PreBootApplied = true, want false")
	}
}

// With initOptions.startRetry set, launchContainer runs the container's start
// through it: the first start fails with the address error, the wrapper
// retries, and the launch succeeds.
func TestLaunchContainer_StartRetryWrapsStart(t *testing.T) {
	origTimeout, origInterval := startSettleTimeout, startSettleInterval
	t.Cleanup(func() { startSettleTimeout, startSettleInterval = origTimeout, origInterval })
	startSettleTimeout, startSettleInterval = 60*time.Millisecond, 10*time.Millisecond

	for _, tc := range []struct {
		name      string
		ephemeral bool
	}{{"ephemeral", true}, {"persistent", false}} {
		t.Run(tc.name, func(t *testing.T) {
			containerName := "srw-" + strconv.FormatBool(tc.ephemeral)
			started := filepath.Join(t.TempDir(), "started")
			logPath := fakeIncusScript(t, "case \"$*\" in\n  *\" start "+containerName+"\"*) [ -f "+started+" ] && exit 0; touch "+started+"; echo '"+addressErr+"' >&2; exit 1 ;;\nesac\nexit 0")
			var retryCalls int
			var gotName string
			opts := initOptions{startRetry: func(name string, start func(string) error) error {
				retryCalls++
				gotName = name
				if err := start(name); err != nil {
					return start(name)
				}
				return nil
			}}
			if err := launchContainer("img", containerName, "", tc.ephemeral, nil, DefaultHardeningPolicy(), opts); err != nil {
				t.Fatal(err)
			}
			if retryCalls != 1 || gotName != containerName {
				t.Errorf("startRetry calls = %d for %q, want 1 for %q", retryCalls, gotName, containerName)
			}
			if n := countCalls(t, logPath, " start "+containerName); n != 2 {
				t.Errorf("start calls = %d, want 2 (failed start + retry)", n)
			}
		})
	}
}

// An ephemeral launch whose start fails on the network device returns the
// address error at once: no settle poll, no isolation unset, no recreate.
func TestLaunchContainer_EphemeralAddressFailureReturnsAtOnce(t *testing.T) {
	origTimeout, origInterval := startSettleTimeout, startSettleInterval
	t.Cleanup(func() { startSettleTimeout, startSettleInterval = origTimeout, origInterval })
	startSettleTimeout, startSettleInterval = 60*time.Millisecond, 10*time.Millisecond

	logPath := fakeIncusScript(t, "case \"$*\" in\n  *\" start eaf-1\"*) echo '"+addressErr+"' >&2; exit 1 ;;\nesac\nexit 0")
	err := launchContainer("img", "eaf-1", "", true, nil, DefaultHardeningPolicy(), initOptions{})
	if err == nil || !strings.Contains(err.Error(), "No available IP") {
		t.Fatalf("want the incus address error, got %v", err)
	}
	if n := countCalls(t, logPath, " start eaf-1"); n != 1 {
		t.Errorf("start attempts = %d, want 1", n)
	}
	if n := countCalls(t, logPath, "config unset eaf-1 security.idmap.isolated"); n != 0 {
		t.Errorf("isolation unset = %d, want 0", n)
	}
	if got := initCalls(t, logPath); len(got) != 1 {
		t.Errorf("init calls = %q, want 1 (no recreate)", got)
	}
}
