package session

import (
	"context"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/container"
	"github.com/coipond/coi/internal/instance"
)

// vmConfigYAML is the expanded `config show` of a VM: the VM key set (or the
// overrides in bad: key -> value), the right raw.idmap, and an eth0 with or
// without the anti-spoofing keys.
func vmConfigYAML(bad map[string]string, nicKeys bool) string {
	val := map[string]string{"security.nesting": "false", "security.guestapi": "false", "security.agent.metrics": "false", container.RawIdmapKey: container.VMRawIdmap()}
	for k, v := range bad {
		val[k] = v
	}
	var b strings.Builder
	b.WriteString("config:\n")
	for k, v := range val {
		b.WriteString("  " + k + ": " + strconv.Quote(v) + "\n")
	}
	b.WriteString("devices:\n  eth0:\n    type: nic\n")
	if nicKeys {
		b.WriteString(nicKeysYAML)
	}
	return b.String()
}

// overrideVMNICCase answers `config device override` by writing the NIC keys
// into the fake's config (the VM's, with the same key set).
func overrideVMNICCase() string {
	return `  *"config device override "*) printf '` + strings.ReplaceAll(vmConfigYAML(nil, true), "\n", "\\n") + `' > "$d/config.yaml" ;;
`
}

func noVMPreflight(t *testing.T) {
	t.Helper()
	orig := vmHostPreflight
	t.Cleanup(func() { vmHostPreflight = orig })
	vmHostPreflight = func() error { return nil }
}

// A VM created by a session in OPEN mode gets the VM key set + raw.idmap at
// init, none of the container-only keys, and the eth0 anti-spoofing keys set
// and verified before it starts.
func TestCreateAndStartContainer_VMOpenModeHardenedBeforeStart(t *testing.T) {
	noVMPreflight(t)
	logPath := fakeLimitsIncusCases(t, "vm-open", vmConfigYAML(nil, false), "", overrideVMNICCase())
	result := &SetupResult{ContainerName: "vm-open", Manager: container.NewManager("vm-open")}
	opts := &SetupOptions{Instance: instance.VM(), WorkspacePath: t.TempDir(), Logger: func(string) {}}
	opts.Network.Config = &config.NetworkConfig{Mode: config.NetworkModeOpen}
	_ = createAndStartContainer(context.Background(), result, opts, "img", "vm-open")

	b, _ := os.ReadFile(logPath)
	calls := string(b)
	initLine, startAt := "", strings.Index(calls, " start vm-open")
	for _, l := range strings.Split(calls, "\n") {
		if strings.Contains(l, " init ") {
			initLine = l
		}
	}
	for _, want := range []string{"security.nesting=false", "security.guestapi=false", "security.agent.metrics=false", "raw.idmap="} {
		if !strings.Contains(initLine, want) {
			t.Errorf("init lacks %s: %s", want, initLine)
		}
	}
	for _, bad := range []string{"security.privileged", "security.syscalls", "security.idmap.isolated", "raw.lxc", "linux.sysctl"} {
		if strings.Contains(calls, bad) {
			t.Errorf("a container-only key %s reached a VM:\n%s", bad, calls)
		}
	}
	override := strings.Index(calls, "config device override vm-open eth0 security.ipv4_filtering=true")
	if override < 0 {
		t.Fatalf("the NIC keys were not set in open mode:\n%s", calls)
	}
	if startAt >= 0 && override > startAt {
		t.Errorf("NIC keys set after the start:\n%s", calls)
	}
}

// A VM whose hardening cannot be verified is never started, in open mode too.
func TestCreateAndStartContainer_VMHardeningViolationStopsBeforeStart(t *testing.T) {
	noVMPreflight(t)
	logPath := fakeLimitsIncusCases(t, "vm-bad", vmConfigYAML(map[string]string{"security.nesting": "true"}, false), "", overrideVMNICCase())
	result := &SetupResult{ContainerName: "vm-bad", Manager: container.NewManager("vm-bad")}
	opts := &SetupOptions{Instance: instance.VM(), WorkspacePath: t.TempDir(), Logger: func(string) {}}
	opts.Network.Config = &config.NetworkConfig{Mode: config.NetworkModeOpen}
	err := createAndStartContainer(context.Background(), result, opts, "img", "vm-bad")
	if err == nil || !strings.Contains(err.Error(), "security.nesting") {
		t.Fatalf("err = %v", err)
	}
	if b, _ := os.ReadFile(logPath); strings.Contains(string(b), " start vm-bad") {
		t.Errorf("started:\n%s", b)
	}
}

// A host that cannot run a VM stops the session create before any Incus call.
func TestCreateAndStartContainer_VMHostPreflightFailsBeforeInit(t *testing.T) {
	orig := vmHostPreflight
	t.Cleanup(func() { vmHostPreflight = orig })
	vmHostPreflight = func() error { return os.ErrNotExist }
	logPath := fakeLimitsIncus(t, "vm-pre", "")
	result := &SetupResult{ContainerName: "vm-pre", Manager: container.NewManager("vm-pre")}
	opts := &SetupOptions{Instance: instance.VM(), WorkspacePath: t.TempDir(), Logger: func(string) {}}
	if err := createAndStartContainer(context.Background(), result, opts, "img", "vm-pre"); err == nil {
		t.Fatal("want the preflight error")
	}
	if b, _ := os.ReadFile(logPath); strings.Contains(string(b), " init ") {
		t.Errorf("init ran:\n%s", b)
	}
}

// Reuse of a VM whose NIC keys are off, in OPEN mode: reconciled and verified.
func TestReconcileNICSecurityFor_VMOpenModeReconciles(t *testing.T) {
	logPath := fakeLimitsIncusCases(t, "vm-reuse", vmConfigYAML(nil, false), "", overrideVMNICCase())
	var logs []string
	if err := ReconcileNICSecurityFor(instance.VM(), "vm-reuse", config.NetworkModeOpen, func(s string) { logs = append(logs, s) }); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(logPath)
	if !strings.Contains(string(b), "config device override vm-reuse eth0 security.ipv4_filtering=true") {
		t.Errorf("keys not written:\n%s", b)
	}
	if len(logs) != 1 || !strings.Contains(logs[0], "VM") {
		t.Errorf("logs = %q", logs)
	}
}

// Reuse of a VM whose NIC keys cannot be set, or whose key set was widened, is
// an error in open mode: never a warning.
func TestReconcileNICSecurityFor_VMRefusals(t *testing.T) {
	err := func() error {
		fakeLimitsIncusCases(t, "vm-ref1", vmConfigYAML(nil, false), "", refuseNICCase)
		return ReconcileNICSecurityFor(instance.VM(), "vm-ref1", config.NetworkModeOpen, func(string) {})
	}()
	if err == nil || !strings.Contains(err.Error(), "anti-spoofing") {
		t.Errorf("unsettable NIC keys: err = %v", err)
	}
	fakeLimitsIncusCases(t, "vm-ref2", vmConfigYAML(map[string]string{"security.guestapi": "true"}, true), "", "")
	err = ReconcileNICSecurityFor(instance.VM(), "vm-ref2", config.NetworkModeOpen, func(string) {})
	if err == nil || !strings.Contains(err.Error(), "security.guestapi") {
		t.Errorf("widened key set: err = %v", err)
	}
}

// A container keeps the mode-gated behaviour: open mode makes no incus call.
func TestReconcileNICSecurityFor_ContainerUnchanged(t *testing.T) {
	logPath := fakeLimitsIncus(t, "c-open", nicMissingYAML)
	if err := ReconcileNICSecurityFor(instance.Container(), "c-open", config.NetworkModeOpen, func(string) {}); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(logPath); len(b) != 0 {
		t.Errorf("incus called:\n%s", b)
	}
}

func incusCalls(t *testing.T, logPath string) string {
	t.Helper()
	b, _ := os.ReadFile(logPath)
	return string(b)
}

// Reuse of a stopped VM, Docker on or off: the container kernel-surface
// reconcile makes no incus call at all (no nesting, syscalls or sysctl key is
// read or written); the VM key set is left to ReconcileVMHardening.
func TestReconcileKernelSurfaceFor_VMTouchesNothing(t *testing.T) {
	for _, docker := range []bool{true, false} {
		logPath := fakeLimitsIncus(t, "vm-ks", vmConfigYAML(nil, true))
		changed, err := ReconcileKernelSurfaceFor(instance.VM(), "vm-ks", container.HardeningPolicy{Docker: docker})
		if err != nil || changed {
			t.Errorf("docker=%v: changed=%v err=%v", docker, changed, err)
		}
		if c := incusCalls(t, logPath); c != "" {
			t.Errorf("docker=%v: incus called:\n%s", docker, c)
		}
	}
}

// A container still reconciles (it reads its instance config).
func TestReconcileKernelSurfaceFor_ContainerReconciles(t *testing.T) {
	logPath := fakeLimitsIncus(t, "c-ks", "config: {}\n")
	_, _ = ReconcileKernelSurfaceFor(instance.Container(), "c-ks", container.HardeningPolicy{Docker: true})
	if incusCalls(t, logPath) == "" {
		t.Error("a container's kernel-surface reconcile made no incus call")
	}
}

// A running VM reused: no kernel-surface comparison, so no mismatch warning.
func TestWarnHardeningMismatchFor_VMSilent(t *testing.T) {
	logPath := fakeLimitsIncus(t, "vm-warn", vmConfigYAML(nil, true))
	var logs []string
	warnHardeningMismatchFor(instance.VM(), "vm-warn", container.HardeningPolicy{Docker: true}, func(s string) { logs = append(logs, s) })
	if len(logs) != 0 || incusCalls(t, logPath) != "" {
		t.Errorf("logs=%q calls=%q", logs, incusCalls(t, logPath))
	}
}

// refuseDockerWithoutSudo reads container Docker keys; a VM has none.
func TestRefuseDockerWithoutSudoFor_VMSkips(t *testing.T) {
	logPath := fakeLimitsIncus(t, "vm-sudo", vmConfigYAML(nil, true))
	if err := refuseDockerWithoutSudoFor(instance.VM(), "vm-sudo", container.HardeningPolicy{NoSudo: true}, "r"); err != nil {
		t.Fatal(err)
	}
	if c := incusCalls(t, logPath); c != "" {
		t.Errorf("incus called:\n%s", c)
	}
}

// A running or frozen VM, open mode: refused when the NIC keys are off, or the
// VM key set was widened; accepted when both hold. Never a warning.
func TestRefuseMissingNICSecurityFor_VMEveryMode(t *testing.T) {
	fakeLimitsIncus(t, "vm-off", vmConfigYAML(nil, false))
	err := RefuseMissingNICSecurityFor(instance.VM(), "vm-off", config.NetworkModeOpen, "stop it")
	if err == nil || !strings.Contains(err.Error(), "NIC anti-spoofing") || !strings.Contains(err.Error(), "stop it") {
		t.Errorf("NIC keys off in open mode: err = %v", err)
	}
	fakeLimitsIncus(t, "vm-wide", vmConfigYAML(map[string]string{"security.nesting": "true"}, true))
	err = RefuseMissingNICSecurityFor(instance.VM(), "vm-wide", config.NetworkModeOpen, "stop it")
	if err == nil || !strings.Contains(err.Error(), "security.nesting") {
		t.Errorf("widened key set: err = %v", err)
	}
	fakeLimitsIncus(t, "vm-ok", vmConfigYAML(nil, true))
	if err := RefuseMissingNICSecurityFor(instance.VM(), "vm-ok", config.NetworkModeOpen, "stop it"); err != nil {
		t.Errorf("hardened VM refused: %v", err)
	}
}

// A container in open mode keeps the mode gate: no check, no incus call.
func TestRefuseMissingNICSecurityFor_ContainerOpenUnchanged(t *testing.T) {
	logPath := fakeLimitsIncus(t, "c-open2", nicMissingYAML)
	if err := RefuseMissingNICSecurityFor(instance.Container(), "c-open2", config.NetworkModeOpen, "r"); err != nil {
		t.Fatal(err)
	}
	if c := incusCalls(t, logPath); c != "" {
		t.Errorf("incus called:\n%s", c)
	}
}

// A VM's guest always has Docker: the VM's own security.nesting=false (nested
// virtualisation) must not read as "Docker off".
func TestDockerUnavailable_VMNeverFollowsNesting(t *testing.T) {
	applied := &SetupResult{applied: &container.AppliedState{Nesting: false}}
	opts := SetupOptions{Instance: instance.VM()}
	opts.Security.Docker = true
	if dockerUnavailable(applied, opts) {
		t.Error("a VM's Docker is always available")
	}
	opts = SetupOptions{Instance: instance.Container()}
	opts.Security.Docker = true
	if !dockerUnavailable(applied, opts) {
		t.Error("a container without nesting must stay Docker-unavailable")
	}
}
