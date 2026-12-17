package session

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/instance"
)

// vmBase is a config that a VM supports: backend vm, the shipped defaults with
// the container-only limits unset.
func vmBase(t *testing.T) *config.Config {
	t.Helper()
	cfg := loadVMConfig(t, "")
	if got := vmUnsupported(cfg, ""); len(got) != 0 {
		t.Fatalf("baseline vm config is refused: %v", got)
	}
	return cfg
}

func boolp(b bool) *bool { return &b }

// One row per refused key: the entry names the key, and no other key.
func TestVMUnsupported_OneRowPerKey(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "f.txt")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name  string
		want  string
		apply func(*config.Config)
	}{
		{"secret_paths", "[security] secret_paths", func(c *config.Config) { c.Security.SecretPaths = []string{".env"} }},
		{"protected paths without host_immutable", "[security] protected_paths", func(c *config.Config) { c.Security.HostImmutable = boolp(false) }},
		{"reduce_kernel_surface", "[security] reduce_kernel_surface is", func(c *config.Config) { c.Security.ReduceKernelSurface = boolp(true) }},
		{"reduce_kernel_surface_strict", "[security] reduce_kernel_surface_strict", func(c *config.Config) { c.Security.ReduceKernelSurfaceStrict = boolp(true) }},
		{"git readonly", "[git] readonly", func(c *config.Config) { c.Git.Readonly = boolp(true) }},
		{"ssh forward_agent", "[ssh] forward_agent", func(c *config.Config) { c.SSH.ForwardAgent = boolp(true) }},
		{"sockets", "[[sockets]]", func(c *config.Config) { c.Sockets = []config.SocketEntry{{Host: "/a", Container: "/b"}} }},
		{"ports pool", "[ports]", func(c *config.Config) { c.Ports.Pool = 2 }},
		{"ports map", "[ports]", func(c *config.Config) { c.Ports.Map = []config.PortEntry{{Container: 80}} }},
		{"passwordless_sudo false", "[security] passwordless_sudo = false is not supported", func(c *config.Config) { c.Security.PasswordlessSudo = boolp(false) }},
		{"docker false", "[container] docker = false is not supported", func(c *config.Config) { c.Container.Docker = boolp(false) }},
		{"monitoring", "[monitoring] enabled", func(c *config.Config) { c.Monitoring.Enabled = boolp(true) }},
		{"file mount", "mounts.default[0] (" + file + ") is a file", func(c *config.Config) {
			c.Mounts.Default = []config.MountEntry{{Host: file, Container: "/f"}}
		}},
		{"mount shift", "mounts.default[0].shift", func(c *config.Config) {
			c.Mounts.Default = []config.MountEntry{{Host: dir, Container: "/d", Shift: boolp(true)}}
		}},
		{"cpu allowance", `limits.cpu.allowance is not supported with [container] backend = "vm"`, func(c *config.Config) { c.Limits.CPU.Allowance = "50%" }},
		{"max processes", "limits.processes", func(c *config.Config) { n := 10; c.Limits.Runtime.MaxProcesses = &n }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := vmBase(t)
			tc.apply(cfg)
			got := vmUnsupported(cfg, "")
			if len(got) != 1 || !strings.Contains(got[0], tc.want) {
				t.Fatalf("got %q, want exactly one entry containing %q", got, tc.want)
			}
		})
	}
}

func TestVMUnsupported_WorktreeLayout(t *testing.T) {
	cfg := vmBase(t)
	// A linked worktree: .git is a file pointing at a git dir outside the workspace.
	main := t.TempDir()
	gitCmd(t, main, "init", "-q")
	gitCmd(t, main, "commit", "-q", "--allow-empty", "-m", "i")
	wt := filepath.Join(t.TempDir(), "wt")
	gitCmd(t, main, "worktree", "add", "-q", wt)
	got := vmUnsupported(cfg, wt)
	if len(got) != 1 || !strings.Contains(got[0], "git worktree workspace") {
		t.Fatalf("worktree: %q", got)
	}
	if got := vmUnsupported(cfg, main); len(got) != 0 {
		t.Errorf("plain repo: %q", got)
	}
}

// Every offending key is in the one error, not just the first.
func TestCheckVMSupported_ListsEveryKey(t *testing.T) {
	cfg := vmBase(t)
	cfg.Security.SecretPaths = []string{".env"}
	cfg.SSH.ForwardAgent = boolp(true)
	cfg.Limits.CPU.Allowance = "50%"
	cfg.Ports.Pool = 1
	err := CheckVMSupported(cfg, "", "")
	if err == nil {
		t.Fatal("no error")
	}
	for _, k := range []string{"secret_paths", "forward_agent", "limits.cpu.allowance", "[ports]", "4 settings"} {
		if !strings.Contains(err.Error(), k) {
			t.Errorf("error lacks %q:\n%v", k, err)
		}
	}
}

func TestCheckVMSupported_SingleKeyIsTheBareEntry(t *testing.T) {
	cfg := vmBase(t)
	cfg.Limits.CPU.Allowance = "50%"
	err := CheckVMSupported(cfg, "", "")
	if err == nil || !strings.HasPrefix(err.Error(), `limits.cpu.allowance is not supported with [container] backend = "vm": `) || strings.Contains(err.Error(), "\n") {
		t.Fatalf("err = %v", err)
	}
}

func TestCheckVMSupported_ContainerBackendIsNeverRefused(t *testing.T) {
	cfg := config.GetDefaultConfig()
	cfg.Security.SecretPaths = []string{".env"}
	cfg.SSH.ForwardAgent = boolp(true)
	if err := CheckVMSupported(cfg, "", "img"); err != nil {
		t.Errorf("container backend: %v", err)
	}
}

func TestCheckVMSupported_ImageKindMismatchJoinsTheList(t *testing.T) {
	old := checkImageKind
	t.Cleanup(func() { checkImageKind = old })
	checkImageKind = func(name string, ty instance.Type) error {
		if ty.Kind() != instance.KindVM {
			t.Errorf("kind %v", ty.Kind())
		}
		return errors.New(`image "` + name + `" is of type "container" but [container] backend = "vm" needs a "virtual-machine" image`)
	}
	cfg := vmBase(t)
	if err := CheckVMSupported(cfg, "", "img"); err == nil || !strings.Contains(err.Error(), `image "img" is of type "container"`) {
		t.Errorf("image mismatch alone: %v", err)
	}
	cfg.SSH.ForwardAgent = boolp(true)
	err := CheckVMSupported(cfg, "", "img")
	if err == nil || !strings.Contains(err.Error(), "forward_agent") || !strings.Contains(err.Error(), `image "img"`) || !strings.Contains(err.Error(), "2 settings") {
		t.Errorf("both: %v", err)
	}
}
