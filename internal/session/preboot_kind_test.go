package session

import (
	"os"
	"strings"
	"testing"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/instance"
)

// A container in restricted mode gets IPv6 off (linux.sysctl) and the networkd
// IPv4-only file pushed before boot; a VM gets neither, in any mode; open mode
// gets neither for a container either.
func TestPreBootIPv4Only_ByKind(t *testing.T) {
	for _, tc := range []struct {
		name     string
		typ      instance.Type
		mode     config.NetworkMode
		wantRuns bool
	}{
		{"container restricted", instance.Container(), config.NetworkModeRestricted, true},
		{"container allowlist", instance.Container(), config.NetworkModeAllowlist, true},
		{"container open", instance.Container(), config.NetworkModeOpen, false},
		{"vm restricted", instance.VM(), config.NetworkModeRestricted, false},
		{"vm allowlist", instance.VM(), config.NetworkModeAllowlist, false},
		{"vm open", instance.VM(), config.NetworkModeOpen, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logPath := fakeLimitsIncus(t, "pb-1", "")
			PreBootIPv4Only(tc.typ, tc.mode, false, "pb-1", func(string) {})
			b, _ := os.ReadFile(logPath)
			got := string(b)
			sysctl := strings.Contains(got, "linux.sysctl.net.ipv6.conf.all.disable_ipv6=1")
			push := strings.Contains(got, "file push") && strings.Contains(got, "05-coi-ipv4-only.network")
			if sysctl != tc.wantRuns || push != tc.wantRuns {
				t.Errorf("sysctl=%v push=%v, want both %v; incus calls:\n%s", sysctl, push, tc.wantRuns, got)
			}
		})
	}
}

// The IPv6 sysctls that already rode on `incus init` are not set again; the
// networkd config still is.
func TestPreBootIPv4Only_SysctlsAtInit(t *testing.T) {
	logPath := fakeLimitsIncus(t, "pb-2", "")
	PreBootIPv4Only(instance.Container(), config.NetworkModeRestricted, true, "pb-2", func(string) {})
	b, _ := os.ReadFile(logPath)
	got := string(b)
	if strings.Contains(got, "linux.sysctl") {
		t.Errorf("the sysctls were set again after init:\n%s", got)
	}
	if !strings.Contains(got, "05-coi-ipv4-only.network") {
		t.Errorf("no networkd config push:\n%s", got)
	}
}

// UID namespace isolation (security.idmap.isolated) is set on a container and
// never touched on a VM.
func TestIsolateUIDNamespaceFor_ByKind(t *testing.T) {
	logPath := fakeLimitsIncus(t, "iso-1", "")
	if !IsolateUIDNamespaceFor(instance.Container(), "iso-1", func(string) {}) {
		t.Error("container: not isolated")
	}
	if b, _ := os.ReadFile(logPath); !strings.Contains(string(b), "security.idmap.isolated") {
		t.Errorf("container: no idmap call:\n%s", b)
	}
	logPath = fakeLimitsIncus(t, "iso-2", "")
	if IsolateUIDNamespaceFor(instance.VM(), "iso-2", func(string) {}) {
		t.Error("vm: reported isolated")
	}
	if b, _ := os.ReadFile(logPath); strings.TrimSpace(string(b)) != "" {
		t.Errorf("vm: incus was called:\n%s", b)
	}
}
