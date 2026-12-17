package container

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coipond/coi/internal/instance"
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
	if err := initAndConfigureContainer(instance.Container(), "img", "hook-1", "", true, nil, DefaultHardeningPolicy(), initOptions{}); err != nil {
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
			if err := initAndConfigureContainer(instance.Container(), "img", "lic-1", "", true, nil, DefaultHardeningPolicy(), initOptions{config: tc.initConfig}); err != nil {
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
	if err := initAndConfigureContainer(instance.Container(), "img", "c1", "pool1", true, nil, HardeningPolicy{}, initOptions{}); err != nil {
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
	m := &Manager{ContainerName: "mli-1", InitConfig: []string{"user.coi.workspace=/home/u/proj"}, Instance: instance.Container()}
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

// A Manager with no instance type must fail, not quietly create a container.
func TestManagerLaunch_RequiresInstanceType(t *testing.T) {
	logPath := fakeIncusScript(t, "exit 0")
	m := &Manager{ContainerName: "mli-2"}
	for name, launch := range map[string]func() error{
		"Launch":                   func() error { return m.Launch("img", true, "") },
		"LaunchWithPreStart":       func() error { return m.LaunchWithPreStart("img", true, "", nil) },
		"LaunchWithPreStartPolicy": func() error { return m.LaunchWithPreStartPolicy("img", true, "", nil, DefaultHardeningPolicy()) },
	} {
		t.Run(name, func(t *testing.T) {
			if err := launch(); err == nil || !strings.Contains(err.Error(), "no instance type") {
				t.Errorf("err = %v, want one naming the missing instance type", err)
			}
			if got := initCalls(t, logPath); len(got) != 0 {
				t.Errorf("incus init ran: %q", got)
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

	if err := launchContainer(instance.Container(), "img", "rli-1", "", true, nil, DefaultHardeningPolicy(), initOptions{config: []string{"user.coi.workspace=/home/u/proj"}}); err != nil {
		t.Fatal(err)
	}
	want := "init img rli-1 --ephemeral -c user.coi.managed=true -c user.coi.image=img -c user.coi.workspace=/home/u/proj" + defaultPolicyInit
	got := initCalls(t, logPath)
	if len(got) != 2 || got[0] != want || got[1] != want {
		t.Errorf("init calls = %q, want the first init and the recreate both %q", got, want)
	}
}

// Manager.PreBootArgs ride on the one `incus init` when Incus takes them, and
// preStart sees PreBootApplied true.
func TestManagerLaunch_PreBootArgsAtInit(t *testing.T) {
	logPath := fakeIncusScript(t, "exit 0")
	m := &Manager{Instance: instance.Container(), ContainerName: "pba-1", PreBootArgs: PreBootInitArgs()}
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
	m := &Manager{Instance: instance.Container(), ContainerName: "pbr-1", PreBootArgs: PreBootInitArgs(), PreBootApplied: true}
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
	m := &Manager{Instance: instance.Container(), ContainerName: "pbn-1"}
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

func TestCheckInstanceType(t *testing.T) {
	for _, tc := range []struct {
		name, incusType string
		want            instance.Type
		wantErr         string
	}{
		{"container under container", "container", instance.Container(), ""},
		{"vm under vm", "virtual-machine", instance.VM(), ""},
		{"vm under container", "virtual-machine", instance.Container(), `ci-1 is an Incus "virtual-machine" instance but the configured backend is "container"`},
		{"container under vm", "container", instance.VM(), `ci-1 is an Incus "container" instance but the configured backend is "vm"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logPath := fakeIncusScript(t, `echo '{"type":"`+tc.incusType+`"}'`)
			err := CheckInstanceType("ci-1", tc.want)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("err = %v, want containing %q", err, tc.wantErr)
			}
			if b, _ := os.ReadFile(logPath); strings.Contains(string(b), "config set") || strings.Contains(string(b), "start") {
				t.Errorf("the check changed the instance:\n%s", b)
			}
		})
	}
}

// An instance record without a type is an error, never read as a container.
func TestCheckInstanceType_NoTypeIsAnError(t *testing.T) {
	fakeIncusScript(t, `echo '{}'`)
	if err := CheckInstanceType("ci-1", instance.Container()); err == nil || !strings.Contains(err.Error(), "has no type") {
		t.Fatalf("err = %v", err)
	}
}

// NewManager must not pick an instance type for its caller: a Manager that
// was never given one refuses to launch.
func TestNewManager_HasNoInstanceType(t *testing.T) {
	logPath := fakeIncusScript(t, "exit 0")
	m := NewManager("mli-3")
	if m.Instance != nil {
		t.Fatalf("NewManager defaulted Instance to %v", m.Instance.Kind())
	}
	if err := m.Launch("img", true, ""); err == nil || !strings.Contains(err.Error(), "no instance type") {
		t.Errorf("Launch err = %v, want one naming the missing instance type", err)
	}
	if got := initCalls(t, logPath); len(got) != 0 {
		t.Errorf("incus init ran: %q", got)
	}
}

// vmExpandedCases answers `incus config get --expanded <vm> <key>` for the three
// VM hardening keys.
func vmExpandedCases(nesting, guestapi, metrics string) string {
	return vmExpandedCasesIdmap(nesting, guestapi, metrics, VMRawIdmap())
}

// vmExpandedCasesIdmap is vmExpandedCases with the raw.idmap the instance reports.
func vmExpandedCasesIdmap(nesting, guestapi, metrics, idmap string) string {
	return `case "$*" in
  *"config get --expanded"*security.nesting) echo ` + nesting + ` ;;
  *"config get --expanded"*security.guestapi) echo ` + guestapi + ` ;;
  *"config get --expanded"*security.agent.metrics) echo ` + metrics + ` ;;
  *"config get --expanded"*raw.idmap) echo "` + idmap + `" ;;
esac
exit 0`
}

// A profile that widens a VM hardening key (or a key Incus left unset) stops
// the launch after init and before the VM is started.
func TestLaunchContainer_VMHardeningFailsClosed(t *testing.T) {
	for _, tc := range []struct {
		name                       string
		nesting, guestapi, metrics string
		wantErr                    string
	}{
		{"nesting widened", "true", "false", "false", "security.nesting"},
		{"nesting unset", "", "false", "false", "security.nesting"},
		{"guestapi on", "false", "true", "false", "security.guestapi"},
		{"metrics on", "false", "false", "true", "security.agent.metrics"},
		{"metrics unset", "false", "false", "", "security.agent.metrics"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fakeVMDevices(t)
			logPath := fakeIncusScript(t, vmExpandedCases(tc.nesting, tc.guestapi, tc.metrics))
			err := launchContainer(instance.VM(), "vm-img", "vm-2", "", false, nil, DefaultHardeningPolicy(), initOptions{})
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("err = %v, want one naming %s", err, tc.wantErr)
			}
			if b, _ := os.ReadFile(logPath); strings.Contains(string(b), "start vm-2") {
				t.Errorf("the VM was started despite the violation:\n%s", b)
			}
		})
	}
}

// fakeVMDevices points the VM host preflight at fixture files that exist.
func fakeVMDevices(t *testing.T) {
	t.Helper()
	orig := vmHostDevices
	origFS := virtiofsdPaths
	t.Cleanup(func() { vmHostDevices, virtiofsdPaths = orig, origFS })
	dir := t.TempDir()
	fs := filepath.Join(dir, "virtiofsd")
	if err := os.WriteFile(fs, nil, 0o755); err != nil {
		t.Fatal(err)
	}
	virtiofsdPaths = []string{fs}
	vmHostDevices = nil
	for _, d := range orig {
		p := filepath.Join(dir, filepath.Base(d.path))
		if err := os.WriteFile(p, nil, 0o644); err != nil {
			t.Fatal(err)
		}
		vmHostDevices = append(vmHostDevices, struct{ path, hint string }{p, d.hint})
	}
}

// A VM without the raw.idmap mapping (or with another one) is refused before
// its first boot: without it the guest's root writes the workspace as host root.
func TestLaunchContainer_VMRawIdmapVerified(t *testing.T) {
	for _, tc := range []struct{ name, idmap string }{
		{"absent", ""},
		{"other mapping", "both 4242 1000"},
		{"legacy both line", "both 1000 1000"},
		{"uid line only", strings.SplitN(VMRawIdmap(), "\n", 2)[0]},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fakeVMDevices(t)
			logPath := fakeIncusScript(t, vmExpandedCasesIdmap("false", "false", "false", tc.idmap))
			err := launchContainer(instance.VM(), "vm-img", "vm-3", "", false, nil, DefaultHardeningPolicy(), initOptions{})
			if err == nil || !strings.Contains(err.Error(), "raw.idmap") {
				t.Fatalf("err = %v, want one naming raw.idmap", err)
			}
			if b, _ := os.ReadFile(logPath); strings.Contains(string(b), "start vm-3") {
				t.Errorf("the VM was started:\n%s", b)
			}
		})
	}
}

// A host without virtiofsd fails before any Incus call, naming it and where
// Incus looks.
func TestLaunchContainer_VMHostPreflightNeedsVirtiofsd(t *testing.T) {
	fakeVMDevices(t)
	virtiofsdPaths = []string{filepath.Join(t.TempDir(), "virtiofsd")}
	t.Setenv("PATH", t.TempDir())
	logPath := fakeIncusScript(t, "exit 0")
	t.Setenv("PATH", filepath.Dir(logPath)+string(os.PathListSeparator)+os.Getenv("PATH"))
	err := launchContainer(instance.VM(), "vm-img", "vm-7", "", false, nil, DefaultHardeningPolicy(), initOptions{})
	if err == nil || !strings.Contains(err.Error(), "virtiofsd not available") || !strings.Contains(err.Error(), virtiofsdPaths[0]) {
		t.Fatalf("err = %v", err)
	}
	if b, _ := os.ReadFile(logPath); strings.TrimSpace(string(b)) != "" {
		t.Errorf("incus was called:\n%s", b)
	}
}

// VMHostRequirements reports each requirement; a missing /dev/kvm hint names the
// nested-virtualization case on a Colima/Lima/OrbStack VM only.
func TestVMHostRequirements(t *testing.T) {
	fakeVMDevices(t)
	reqs := VMHostRequirements()
	if len(reqs) != 3 || reqs[0].Name == "" || reqs[2].Name != "virtiofsd" {
		t.Fatalf("requirements = %+v", reqs)
	}
	for _, r := range reqs {
		if !r.OK() {
			t.Errorf("%s not found with fixtures in place", r.Name)
		}
	}
	vmHostDevices[0].path = filepath.Join(t.TempDir(), "kvm")
	reqs = VMHostRequirements()
	if reqs[0].OK() || !strings.Contains(reqs[0].Missing, "nested virt") {
		t.Errorf("kvm requirement = %+v", reqs[0])
	}
}

// A host without /dev/kvm or /dev/vhost-vsock fails before any Incus call,
// naming the device.
func TestLaunchContainer_VMHostPreflight(t *testing.T) {
	for i, want := range []string{"/dev/kvm", "/dev/vhost-vsock"} {
		t.Run(want, func(t *testing.T) {
			fakeVMDevices(t)
			if err := os.Remove(vmHostDevices[i].path); err != nil {
				t.Fatal(err)
			}
			vmHostDevices[i].path = filepath.Join(filepath.Dir(vmHostDevices[i].path), "missing", filepath.Base(want))
			// Keep the real device name in the message.
			logPath := fakeIncusScript(t, "exit 0")
			err := launchContainer(instance.VM(), "vm-img", "vm-4", "", false, nil, DefaultHardeningPolicy(), initOptions{})
			if err == nil || !strings.Contains(err.Error(), "vm instance: ") || !strings.Contains(err.Error(), filepath.Base(want)) {
				t.Fatalf("err = %v, want one naming %s", err, want)
			}
			if b, _ := os.ReadFile(logPath); strings.TrimSpace(string(b)) != "" {
				t.Errorf("incus was called:\n%s", b)
			}
		})
	}
}

// vmNICShow answers `incus config show --expanded <vm>` (which the config
// cache also serves `config get` from) with the VM hardening keys and an eth0
// carrying the given value for every anti-spoofing key.
func vmNICShow(v string) string {
	return `  *"config show"*) printf 'config:\n  security.nesting: "false"\n  security.guestapi: "false"\n  security.agent.metrics: "false"\n  raw.idmap: "` + strings.ReplaceAll(VMRawIdmap(), "\n", `\\n`) + `"\ndevices:\n  eth0:\n    network: incusbr0\n    type: nic\n    security.ipv4_filtering: "` + v + `"\n    security.mac_filtering: "` + v + `"\n    security.port_isolation: "` + v + `"\n' ;;
`
}

// A new VM gets the eth0 anti-spoofing keys at init in every network mode, and
// the launch verifies them on the expanded device before the VM starts.
func TestLaunchContainer_VMNICSecuritySetAndVerified(t *testing.T) {
	fakeVMDevices(t)
	body := strings.Replace(vmExpandedCases("false", "false", "false"), "esac", vmNICShow("true")+"esac", 1)
	logPath := fakeIncusScript(t, body)
	if err := launchContainer(instance.VM(), "vm-img", "vm-5", "", false, nil, DefaultHardeningPolicy(), initOptions{}); err != nil {
		t.Fatalf("launch: %v", err)
	}
	b, _ := os.ReadFile(logPath)
	log := string(b)
	for _, k := range []string{"security.ipv4_filtering=true", "security.mac_filtering=true", "security.port_isolation=true"} {
		if !strings.Contains(log, "config device override vm-5 eth0") || !strings.Contains(log, k) {
			t.Errorf("incus calls lack %s on eth0:\n%s", k, log)
		}
	}
	if i, j := strings.Index(log, "config device override"), strings.Index(log, "start vm-5"); i < 0 || j < 0 || i > j {
		t.Errorf("the NIC keys were not set before the start:\n%s", log)
	}
}

// A key an Incus profile or NIC leaves off (not true on the expanded eth0)
// stops the launch before the VM is started.
func TestLaunchContainer_VMNICSecurityNotInEffectFailsClosed(t *testing.T) {
	fakeVMDevices(t)
	body := strings.Replace(vmExpandedCases("false", "false", "false"), "esac", vmNICShow("false")+"esac", 1)
	logPath := fakeIncusScript(t, body)
	err := launchContainer(instance.VM(), "vm-img", "vm-6", "", false, nil, DefaultHardeningPolicy(), initOptions{})
	if err == nil || !strings.Contains(err.Error(), "anti-spoofing is not in effect") || !strings.Contains(err.Error(), "security.ipv4_filtering") {
		t.Fatalf("err = %v", err)
	}
	if b, _ := os.ReadFile(logPath); strings.Contains(string(b), "start vm-6") {
		t.Errorf("the VM was started:\n%s", b)
	}
}
