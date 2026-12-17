package cli

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/container"
	"github.com/coipond/coi/internal/image"
	"github.com/coipond/coi/internal/instance"
	"github.com/spf13/cobra"
)

func TestLaunchContainerRunPhase_UnsetTypeRefusedBeforeIncus(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	logPath := fakeIncusCases(t, "run-unset", "", "", "")
	a := runWorkspaceKeyApp(false)
	a.cfg.Container.Backend = ""
	s := &runState{absWorkspace: t.TempDir(), containerName: "run-unset", img: "coi-default", slot: 1}

	if _, err := a.launchContainerRunPhase(s).Run(context.Background()); err == nil || !strings.Contains(err.Error(), `allowed values are "container" and "vm"`) {
		t.Fatalf("err = %v, want the invalid-type error", err)
	}
	if b, _ := os.ReadFile(logPath); strings.TrimSpace(string(b)) != "" {
		t.Errorf("incus was called:\n%s", b)
	}
}

// Reusing an instance whose Incus type is not the configured backend's is
// refused before it is touched.
func TestLaunchContainerRunPhase_ReuseOfOtherKindRefused(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("FAKE_INSTANCE_TYPE", "virtual-machine")
	logPath := fakeIncusCases(t, "run-mm", "config: {}\ndevices: {}\n", "STOPPED", "")
	s := &runState{absWorkspace: t.TempDir(), containerName: "run-mm", img: "coi-default", slot: 1}

	_, err := runWorkspaceKeyApp(true).launchContainerRunPhase(s).Run(context.Background())
	if err == nil || !strings.Contains(err.Error(), `run-mm is an Incus "virtual-machine" instance but the configured backend is "container"`) {
		t.Fatalf("err = %v, want the kind mismatch", err)
	}
	b, _ := os.ReadFile(logPath)
	for _, w := range []string{"start ", "init ", "config set"} {
		if strings.Contains(string(b), w) {
			t.Errorf("incus %q ran after the mismatch:\n%s", w, b)
		}
	}
}

// `coi run` with a VM backend and a setting a VM cannot honour refuses before
// choosing a slot: no slot message, no Incus call, no launch lock.
func TestValidateEnvRunPhase_VMUnsupportedKeyRefusedBeforeSlot(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	logPath := fakeIncusCases(t, "run-vm", "", "", `  *"image list"*) echo "[]" ;;
`)
	a := runWorkspaceKeyApp(false)
	a.cfg.Container.Backend = "vm"
	a.cfg.Container.Image = "coi-vmtest-absent"
	a.cfg.Ports.Pool = 3
	s := &runState{absWorkspace: t.TempDir()}

	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	orig := os.Stderr
	os.Stderr = w
	_, runErr := a.validateEnvRunPhase(s).Run(context.Background())
	os.Stderr = orig
	_ = w.Close()
	out, _ := io.ReadAll(r)

	if runErr == nil || !strings.Contains(runErr.Error(), "[ports] is not supported with [container] backend = \"vm\"") {
		t.Fatalf("err = %v, want the [ports] refusal", runErr)
	}
	if strings.Contains(string(out), "slot") || s.slot != 0 || s.containerName != "" {
		t.Errorf("a slot was allocated: stderr=%q slot=%d name=%q", out, s.slot, s.containerName)
	}
	// Only the read-only image lookup ran: no launch, no config, no start.
	b, _ := os.ReadFile(logPath)
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		if line != "" && !strings.Contains(line, "image list") {
			t.Errorf("incus ran %q before the refusal:\n%s", line, b)
		}
	}
}

// The launch path resolves the image through the instance kind's alias, the
// one `coi build` stores it under: a VM backend asks for coi-default-vm, a
// container for coi-default, and a custom image gets the same suffix rule.
func TestResolveLaunchImage(t *testing.T) {
	for _, tc := range []struct{ backend, image, want string }{
		{"container", "", "coi-default"},
		{"vm", "", "coi-default-vm"},
		{"container", "my-image", "my-image"},
		{"vm", "my-image", "my-image-vm"},
	} {
		cfg := config.GetDefaultConfig()
		cfg.Container.Backend, cfg.Container.Image = tc.backend, tc.image
		got, err := image.ResolveLaunchImage(cfg)
		if err != nil || got != tc.want {
			t.Errorf("backend %q image %q: %q, %v; want %q", tc.backend, tc.image, got, err, tc.want)
		}
	}
	cfg := config.GetDefaultConfig()
	cfg.Container.Backend = ""
	if _, err := image.ResolveLaunchImage(cfg); err == nil {
		t.Error("an unset backend must be an error, not a default")
	}
}

// AutoBuildIfNeeded looks the image up under the launch alias: with a VM
// backend the VM image coi-default-vm is found (and kind-checked), the
// container image coi-default is not taken for it.
func TestAutoBuildIfNeeded_UsesTheKindsImageAlias(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	images := `  *"image list"*) echo '[{"fingerprint":"aa","type":"virtual-machine","aliases":[{"name":"coi-default-vm"}]},{"fingerprint":"bb","type":"container","aliases":[{"name":"coi-default"}]}]' ;;
`
	fakeIncusCases(t, "x", "", "", images)
	cfg := config.GetDefaultConfig()
	cfg.Container.Backend = "vm"
	if err := AutoBuildIfNeeded(cfg, image.ResolveImageName(cfg)); err != nil {
		t.Fatalf("vm backend, coi-default-vm present: %v", err)
	}
	cfg.Container.Backend = "container"
	if err := AutoBuildIfNeeded(cfg, image.ResolveImageName(cfg)); err != nil {
		t.Fatalf("container backend, coi-default present: %v", err)
	}
	// Only the container image exists: a VM backend must not find it.
	fakeIncusCases(t, "x", "", "", `  *"image list"*) echo '[{"fingerprint":"bb","type":"container","aliases":[{"name":"only-container-img"}]}]' ;;
`)
	cfg.Container.Backend = "vm"
	cfg.Container.Image = "only-container-img"
	if err := AutoBuildIfNeeded(cfg, image.ResolveImageName(cfg)); err == nil || !strings.Contains(err.Error(), "coi build") {
		t.Fatalf("vm backend with only coi-default: err = %v, want image-not-found", err)
	}
}

// `coi shell` with a VM backend and a setting a VM cannot honour is refused in
// configure-session before the sessions directory is created or Incus is
// asked to do anything: only the read-only image lookup runs.
func TestConfigureSessionPhase_VMUnsupportedKeyRefusedBeforeSideEffects(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	logPath := fakeIncusCases(t, "shell-vm", "", "", `  *"image list"*) echo "[]" ;;
`)
	a := runWorkspaceKeyApp(false)
	a.cfg.Container.Backend = "vm"
	a.cfg.Container.Image = "coi-vmtest-absent"
	a.cfg.Ports.Pool = 3
	s := &shellState{absWorkspace: t.TempDir()}
	cmd := &cobra.Command{}
	cmd.SetContext(t.Context())

	_, err := a.configureSessionPhase(cmd, s).Run(context.Background())
	if err == nil || !strings.Contains(err.Error(), "[ports] is not supported with [container] backend = \"vm\"") {
		t.Fatalf("err = %v, want the [ports] refusal", err)
	}
	if _, statErr := os.Stat(filepath.Join(home, ".coi")); !os.IsNotExist(statErr) {
		t.Errorf("~/.coi was created before the refusal (stat err = %v)", statErr)
	}
	if s.sessionsDir != "" {
		t.Errorf("sessionsDir = %q, want unset", s.sessionsDir)
	}
	b, _ := os.ReadFile(logPath)
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		if line != "" && !strings.Contains(line, "image list") {
			t.Errorf("incus ran %q before the refusal:\n%s", line, b)
		}
	}
}

// `coi container launch` of a VM image with a setting a VM cannot honour lists
// the keys and never reaches the launch: no `incus init`.
func TestContainerLaunch_VMUnsupportedKeysRefusedBeforeLaunch(t *testing.T) {
	setupProfilesHome(t, nil, "")
	logPath := fakeIncusCases(t, "launch-vm", "", "", `  *" version"*) printf 'Client version: 7.7\nServer version: 7.7\n' ;;
  *"image list"*) echo "[]" ;;
`)
	cfg := config.GetDefaultConfig()
	cfg.Container.Backend = "vm"
	cfg.Ports.Pool = 3
	orig := app
	app = &App{cfg: cfg}
	t.Cleanup(func() { app = orig })

	cmd := &cobra.Command{}
	cmd.Flags().Bool("ephemeral", false, "")
	cmd.Flags().String("storage", "", "")
	cmd.SetContext(t.Context())
	err := containerLaunchCmd.RunE(cmd, []string{"coi-vmtest-absent-vm", "launch-vm"})
	if err == nil || !strings.Contains(err.Error(), "[ports] is not supported with [container] backend = \"vm\"") {
		t.Fatalf("err = %v, want the [ports] refusal", err)
	}
	b, _ := os.ReadFile(logPath)
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		if line != "" && !strings.Contains(line, "image list") && !strings.Contains(line, "image alias") && !strings.HasSuffix(line, " version") && !strings.HasSuffix(line, " info") {
			t.Errorf("incus ran %q before the refusal:\n%s", line, b)
		}
	}
}

// `coi container launch` of a VM refuses an Incus below the VM minimum (7.7),
// or one whose version it cannot read, before any `incus init`; the same refusal
// `coi shell` and `coi run` make.
func TestContainerLaunch_VMRefusesIncusBelowMinimum(t *testing.T) {
	for _, tc := range []struct{ name, versionCase, want string }{
		{"below the minimum", `  *" version"*) printf 'Client version: 7.6\nServer version: 7.6\n' ;;`, "below the minimum 7.7 for VMs"},
		{"unreadable", `  *" version"*) echo "no version here" ;;`, "a VM needs Incus >= 7.7"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setupProfilesHome(t, nil, "")
			logPath := fakeIncusCases(t, "launch-vm", "", "", tc.versionCase+"\n"+`  *"image list"*) echo "[]" ;;
`)
			cfg := config.GetDefaultConfig()
			cfg.Container.Backend = "vm"
			// What a loaded VM config has: the shipped container-only limits unset.
			cfg.Limits.CPU.Allowance, cfg.Limits.CPU.Priority = "", 0
			cfg.Limits.Memory.Enforce, cfg.Limits.Memory.Swap = "", ""
			noProcessCap := 0
			cfg.Limits.Runtime.MaxProcesses = &noProcessCap
			orig := app
			app = &App{cfg: cfg}
			t.Cleanup(func() { app = orig })

			cmd := &cobra.Command{}
			cmd.Flags().Bool("ephemeral", false, "")
			cmd.Flags().String("storage", "", "")
			cmd.SetContext(t.Context())
			err := containerLaunchCmd.RunE(cmd, []string{"coi-vmtest-absent-vm", "launch-vm"})
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want it to contain %q", err, tc.want)
			}
			b, _ := os.ReadFile(logPath)
			for _, bad := range []string{" init ", " launch ", " start "} {
				if strings.Contains(string(b), bad) {
					t.Errorf("incus ran %q before the refusal:\n%s", bad, b)
				}
			}
		})
	}
}

// A container launch keeps its own minimum: 7.6 is fine for it.
func TestContainerLaunch_ContainerBackendKeepsTheContainerMinimum(t *testing.T) {
	if err := checkIncusAfterVersion(t, "7.6", instance.Container()); err != nil {
		t.Errorf("container, Incus 7.6: %v, want none", err)
	}
	if err := checkIncusAfterVersion(t, "7.6", instance.VM()); err == nil {
		t.Error("vm, Incus 7.6: want the VM minimum refusal")
	}
}

func checkIncusAfterVersion(t *testing.T, version string, kind instance.Type) error {
	t.Helper()
	fakeVersionIncus(t, version)
	return checkIncus(kind)
}

// forgetKnownImages drops the aliases container.ImageExists remembers having
// found, so a test that needs them missing is not told otherwise by an earlier
// test (DeleteImageAlias clears the cache entry; the fake incus ignores the call).
func forgetKnownImages(t *testing.T, aliases ...string) {
	t.Helper()
	for _, a := range aliases {
		_ = container.DeleteImageAlias(a)
	}
}

// A missing image is reported under the name it is stored under, and with the
// command that builds it: coi-default-vm for a VM, coi-default for a container.
func TestAutoBuildIfNeeded_MissingImageNamesTheStoredImage(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	fakeIncusCases(t, "x", "", "", `  *"image list"*) echo "[]" ;;
`)
	forgetKnownImages(t, "coi-default", "coi-default-vm", "my-img", "my-img-vm")
	for _, tc := range []struct {
		name, backend, configured string
		want                      []string
		notWant                   string
	}{
		{"vm default", "vm", "", []string{"image 'coi-default-vm' not found", "run 'coi build' first"}, "'coi-default' not found"},
		{"container default", "container", "", []string{"image 'coi-default' not found", "run 'coi build' first"}, "coi-default-vm"},
		{"container custom", "container", "my-img", []string{"image 'my-img' not found", "run 'coi build --profile <profile>' first"}, "my-img-vm"},
		{"vm custom", "vm", "my-img", []string{"image 'my-img-vm' not found", "cannot build a custom image", "coi-default-vm"}, "run 'coi build --profile"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := config.GetDefaultConfig()
			cfg.Container.Backend = tc.backend
			cfg.Container.Image = tc.configured
			err := AutoBuildIfNeeded(cfg, image.ResolveImageName(cfg))
			if err == nil {
				t.Fatal("want an image-not-found error")
			}
			for _, w := range tc.want {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("err = %q, want it to contain %q", err, w)
				}
			}
			if strings.Contains(err.Error(), tc.notWant) {
				t.Errorf("err = %q, must not contain %q", err, tc.notWant)
			}
		})
	}
}
