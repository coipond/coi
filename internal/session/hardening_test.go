package session

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/coipond/coi/internal/container"
)

// hardeningPolicyFrom passes the raw flags through; the docker-vs-hardening
// precedence is resolved by HardeningPolicy.DockerEnabled, not here. So the
// mapping is a straight copy, and DockerEnabled applies "reduce wins".
func TestHardeningPolicyFrom(t *testing.T) {
	tests := []struct {
		docker, reduce  bool
		wantDockerAfter bool // DockerEnabled() result
	}{
		{true, false, true},
		{false, false, false},
		{true, true, false},
		{false, true, false},
	}
	for _, tt := range tests {
		opts := &SetupOptions{Security: SecurityOptions{Docker: tt.docker, ReduceKernelSurface: tt.reduce}}
		got := hardeningPolicyFrom(opts)
		if got.Docker != tt.docker || got.ReduceKernelSurface != tt.reduce {
			t.Errorf("docker=%v reduce=%v: got %+v, want raw flags copied", tt.docker, tt.reduce, got)
		}
		if got.DockerEnabled() != tt.wantDockerAfter {
			t.Errorf("docker=%v reduce=%v: DockerEnabled()=%v, want %v", tt.docker, tt.reduce, got.DockerEnabled(), tt.wantDockerAfter)
		}
	}
}

// A fresh coi shell container gets the kernel-surface policy and the disabled
// guest API in its `incus init` call. The fake `incus` fails the init, so the
// create stops right after it.
func TestCreateAndStartContainer_SettingsAtInit(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "calls")
	script := "#!/bin/sh\nshift 2\necho \"$*\" >> " + logPath + "\nexit 1\n"
	if err := os.WriteFile(filepath.Join(dir, "incus"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))

	result := &SetupResult{ContainerName: "c1"}
	opts := &SetupOptions{StoragePool: "pool1", Logger: func(string) {}}
	opts.Security.Docker = true
	if err := createAndStartContainer(context.Background(), result, opts, "img", "c1"); err == nil {
		t.Fatal("want the failed init to fail the create")
	}
	b, _ := os.ReadFile(logPath)
	want := "init img c1 -s pool1 -c user.coi.managed=true -c user.coi.image=img" +
		" -c user.coi.persistent=false" +
		" -c security.nesting=true" +
		" -c security.syscalls.intercept.mknod=true" +
		" -c security.syscalls.intercept.setxattr=true" +
		" -c linux.sysctl.net.ipv4.ip_unprivileged_port_start=0" +
		" -c security.guestapi=false\n"
	if string(b) != want {
		t.Errorf("calls = %q, want %q", b, want)
	}
}

// A running container whose kernel-surface settings differ from the policy
// gets a restart remedy that keeps it: coi shutdown deletes a persistent one.
func TestWarnHardeningMismatch_RemedyKeepsContainer(t *testing.T) {
	fakeLimitsIncus(t, "hm-running", "")
	var logged []string
	warnHardeningMismatch("hm-running", container.HardeningPolicy{Docker: true}, func(s string) { logged = append(logged, s) })
	if len(logged) != 1 || !strings.Contains(logged[0], "stop it (coi container stop hm-running) and launch again to apply them") ||
		strings.Contains(logged[0], "coi shutdown") {
		t.Errorf("log = %q, want one warning naming coi container stop", logged)
	}
}

// expandedSurfaceCase is a fakeLimitsIncusCases arm answering the expanded
// config show with the base deny list as init writes it, plus a pinned
// security.nesting when nesting is true — the surface VerifyKernelSurfacePolicy
// sees.
func expandedSurfaceCase(name string, nesting bool) string {
	var b strings.Builder
	b.WriteString(`  *"config show --expanded "*` + name + `) printf 'config:\n`)
	if nesting {
		b.WriteString(`  security.nesting: "true"\n`)
	}
	b.WriteString("  security.syscalls.deny: |-\\n")
	for _, s := range strings.Fields(container.KernelSurfaceDenySyscalls) {
		b.WriteString("    " + s + ` errno 1\n`)
	}
	b.WriteString("devices: {}\\n' ;;\n")
	return b.String()
}

// A fresh coi shell refuses to boot when an attached Incus profile pins a
// kernel-surface key the policy needs unset: the check runs after init and
// before the start, and the error names the key.
func TestCreateAndStartContainer_RefusesProfilePinnedSurface(t *testing.T) {
	logPath := fakeLimitsIncusCases(t, "ks-refuse", "config: {}\ndevices: {}\n", "",
		expandedSurfaceCase("ks-refuse", true))
	opts := &SetupOptions{Logger: func(string) {}}
	opts.Security.ReduceKernelSurface = true
	result := &SetupResult{ContainerName: "ks-refuse", Manager: container.NewManager("ks-refuse")}

	err := createAndStartContainer(context.Background(), result, opts, "img", "ks-refuse")
	if err == nil || !strings.Contains(err.Error(), "kernel-surface policy cannot be enforced") ||
		!strings.Contains(err.Error(), "security.nesting=true") {
		t.Fatalf("want the profile-violation refusal, got %v", err)
	}
	b, _ := os.ReadFile(logPath)
	if strings.Contains(string(b), "start ks-refuse") {
		t.Errorf("container started despite the violation; calls:\n%s", b)
	}
}

// With the hardening on and no profile pinning a surface key, the check
// passes and the fresh shell boots the container.
func TestCreateAndStartContainer_StartsWithCleanProfileUnderHardening(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	logPath := fakeLimitsIncusCases(t, "ks-clean", "config: {}\ndevices: {}\n", "",
		expandedSurfaceCase("ks-clean", false))
	opts := &SetupOptions{WorkspacePath: t.TempDir(), Logger: func(string) {}}
	opts.Security.ReduceKernelSurface = true
	result := &SetupResult{ContainerName: "ks-clean", Manager: container.NewManager("ks-clean")}

	if err := createAndStartContainer(context.Background(), result, opts, "img", "ks-clean"); err != nil {
		t.Fatalf("clean expanded config must pass the check: %v", err)
	}
	b, _ := os.ReadFile(logPath)
	if !strings.Contains(string(b), "start ks-clean") {
		t.Errorf("container was not started; calls:\n%s", b)
	}
}

// The default (docker-on) policy performs no expanded reads: the check is
// free when no hardening tier is requested.
func TestCreateAndStartContainer_DefaultPolicySkipsSurfaceReads(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	logPath := fakeLimitsIncus(t, "ks-default", "config: {}\ndevices: {}\n")
	opts := &SetupOptions{WorkspacePath: t.TempDir(), Logger: func(string) {}}
	opts.Security.Docker = true
	result := &SetupResult{ContainerName: "ks-default", Manager: container.NewManager("ks-default")}

	if err := createAndStartContainer(context.Background(), result, opts, "img", "ks-default"); err != nil {
		t.Fatalf("default policy must start: %v", err)
	}
	b, _ := os.ReadFile(logPath)
	if strings.Contains(string(b), "config show --expanded") {
		t.Errorf("default policy must not read the expanded config; calls:\n%s", b)
	}
	if !strings.Contains(string(b), "start ks-default") {
		t.Errorf("container was not started; calls:\n%s", b)
	}
}
