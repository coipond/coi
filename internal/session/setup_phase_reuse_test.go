package session

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/container"
)

// A `coi trust` given after the launch's early check — an image build can wait
// minutes for one in another terminal — is caught by the gate's own check,
// before the container is created; the trusted setting allows the mount.
func TestPhaseFilterTrusted_RefusesMountApprovedAfterEarlyCheck(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv(TrustEnvVar, "")
	ws := t.TempDir()
	mc := &MountConfig{Mounts: []MountEntry{{
		HostPath: filepath.Join(home, ".coi"), ContainerPath: "/mnt/coi",
		DeviceName: "mount-0", Untrusted: true, SourcePath: filepath.Join(ws, ".coi", "config.toml"),
	}}}
	st := &setupState{
		opts:   SetupOptions{MountConfig: mc, WorkspacePath: ws, Logger: func(string) {}},
		result: &SetupResult{ContainerName: "coi-abc12345-1"},
	}
	runPhase := func() error {
		st.opts.MountConfig = mc
		for _, p := range st.phases() {
			if p.Name() == "filter-trusted" {
				_, err := p.Run(context.Background())
				return err
			}
		}
		t.Fatal("no filter-trusted phase")
		return nil
	}

	if err := runPhase(); err != nil {
		t.Fatalf("unapproved mount: err = %v, want the gate to drop it unchecked", err)
	}
	if _, err := TrustSources(mc, nil, nil, nil, ws); err != nil {
		t.Fatal(err)
	}
	err := runPhase()
	if err == nil || !strings.Contains(err.Error(), "allow_coi_dir_mounts") {
		t.Fatalf("err = %v, want the refusal of the mount approved after the early check", err)
	}

	on := true
	st.opts.Security.Config = &config.SecurityConfig{AllowCoiDirMounts: &on}
	if err := runPhase(); err != nil {
		t.Errorf("with allow_coi_dir_mounts = true: err = %v, want the mount kept", err)
	}
	if st.opts.MountConfig == nil || len(st.opts.MountConfig.Mounts) != 1 {
		t.Errorf("kept mounts %+v, want the approved mount", st.opts.MountConfig)
	}
}

// A `coi image publish` reading a stopped leftover into an image holds its
// publish lock. The launch that reuses the slot (a `coi shell --resume` or a
// plain launch finding the container stopped) refuses before the leftover
// save and delete, so the publish's image stays complete and the container
// survives for the publish to delete.
func TestPhaseReconcileExisting_RefusesLeftoverBeingPublished(t *testing.T) {
	useTempLaunchLocks(t)
	name := "coi-9b9b9b9b-1"
	logPath := fakeLimitsIncusStatus(t, name, "", "STOPPED")
	release, err := TryLockForPublish(name)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	st := &setupState{
		opts:   SetupOptions{WorkspacePath: t.TempDir(), Logger: func(string) {}},
		result: &SetupResult{Manager: container.NewManager(name), ContainerName: name},
	}
	if _, err := st.phaseReconcileExisting(context.Background()); err == nil ||
		!strings.Contains(err.Error(), "publishing") {
		t.Fatalf("err = %v, want the publish refusal", err)
	}
	b, _ := os.ReadFile(logPath)
	if strings.Contains(string(b), "delete ") {
		t.Errorf("a container being published must not be deleted; calls:\n%s", b)
	}
}
