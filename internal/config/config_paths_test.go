package config

import (
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// writeCoiMountConfig writes trustTestMountConfig to dir/.coi/config.toml.
func writeCoiMountConfig(t *testing.T, dir string) string {
	t.Helper()
	path := filepath.Join(dir, ".coi", "config.toml")
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(trustTestMountConfig), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLoadUserConfigOnceWhenCwdIsHome(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("COI_CONFIG", "")
	writeCoiMountConfig(t, home)
	t.Chdir(home)

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() failed: %v", err)
	}
	if len(cfg.Mounts.Default) != 1 {
		t.Errorf("mounts = %+v, want the one mount of ~/.coi/config.toml", cfg.Mounts.Default)
	}
}

func TestLoadUserConfigOnceWhenCOIConfigNamesIt(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	path := writeCoiMountConfig(t, home)
	t.Setenv("COI_CONFIG", path)
	t.Chdir(t.TempDir())

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() failed: %v", err)
	}
	if len(cfg.Mounts.Default) != 1 {
		t.Errorf("mounts = %+v, want the one mount of ~/.coi/config.toml", cfg.Mounts.Default)
	}
}

func TestLoadRelativeCOIConfigNamingProjectConfig(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	ws := t.TempDir()
	writeCoiMountConfig(t, ws)
	profileDir := filepath.Join(ws, ".coi", "profiles", "p")
	if err := os.MkdirAll(profileDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(profileDir, "config.toml"), []byte("[container]\nimage = \"p-image\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Chdir(ws)
	t.Setenv("COI_CONFIG", filepath.Join(".coi", "config.toml"))

	for name, load := range map[string]func() (*Config, error){
		"Load":                Load,
		"LoadOnDemand":        LoadOnDemand,
		"LoadWithoutProfiles": LoadWithoutProfiles,
	} {
		t.Run(name, func(t *testing.T) {
			cfg, err := load()
			if err != nil {
				t.Fatalf("%s() failed: %v", name, err)
			}
			if len(cfg.Mounts.Default) != 1 {
				t.Errorf("mounts = %+v, want the one mount of .coi/config.toml", cfg.Mounts.Default)
			}
		})
	}
}

func TestGetConfigPathsCOIConfigAbsoluteAndUnique(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	ws := t.TempDir()
	t.Chdir(ws)
	userConfig := filepath.Join(home, ".coi", "config.toml")
	projectConfig := filepath.Join(ws, ".coi", "config.toml")

	tests := []struct {
		name      string
		coiConfig string
		want      []string
	}{
		{"relative", "other.toml", []string{userConfig, projectConfig, filepath.Join(ws, "other.toml")}},
		{"user config", filepath.Join(home, ".coi", "..", ".coi", "config.toml"), []string{projectConfig, userConfig}},
		{"relative project config", "./.coi/config.toml", []string{userConfig, projectConfig}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("COI_CONFIG", tt.coiConfig)
			got := GetConfigPaths()
			if !slices.Equal(got, tt.want) {
				t.Fatalf("GetConfigPaths() = %v, want %v", got, tt.want)
			}
			if !isTrustedConfigPath(got[len(got)-1]) {
				t.Errorf("COI_CONFIG path %s is not trusted", got[len(got)-1])
			}
		})
	}
}

func TestLoadRelativeCOIConfigTrustsItsProfiles(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	ws := t.TempDir()
	profileDir := filepath.Join(ws, ".coi", "profiles", "p")
	if err := os.MkdirAll(profileDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(profileDir, "config.toml"), []byte("forward_env = [\"TOKEN\"]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Chdir(ws)
	t.Setenv("COI_CONFIG", filepath.Join(".coi", "config.toml"))

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() failed: %v", err)
	}
	p := cfg.GetProfile("p")
	if p == nil || len(p.ForwardEnv) != 1 {
		t.Errorf("profile p = %+v, want forward_env kept (COI_CONFIG dir is trusted)", p)
	}
}

func TestGetProfileParentDirsCOIConfigAbsoluteAndUnique(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	ws := t.TempDir()
	userDir := filepath.Join(home, ".coi")
	projectDir := filepath.Join(ws, ".coi")

	tests := []struct {
		name      string
		cwd       string
		coiConfig string
		want      []string
	}{
		{"cwd is home", home, "", []string{userDir}},
		{"user config", ws, filepath.Join(home, ".coi", "config.toml"), []string{projectDir, userDir}},
		{"relative project config", ws, "./.coi/config.toml", []string{userDir, projectDir}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Chdir(tt.cwd)
			t.Setenv("COI_CONFIG", tt.coiConfig)
			got := GetProfileParentDirs()
			if !slices.Equal(got, tt.want) {
				t.Errorf("GetProfileParentDirs() = %v, want %v", got, tt.want)
			}
		})
	}
}

// Without $HOME the user config is in the per-user runtime directory, never in
// the shared /tmp/.coi, and is left out when that directory is unusable.
func TestGetConfigPathsWithoutHome(t *testing.T) {
	t.Setenv("HOME", "")
	t.Setenv("COI_CONFIG", "")
	ws := t.TempDir()
	t.Chdir(ws)
	projectConfig := filepath.Join(ws, ".coi", "config.toml")

	t.Run("private runtime dir", func(t *testing.T) {
		xdg := t.TempDir()
		t.Setenv("XDG_RUNTIME_DIR", xdg)
		want := []string{filepath.Join(xdg, "coi", "config.toml"), projectConfig}
		if got := GetConfigPaths(); !slices.Equal(got, want) {
			t.Errorf("GetConfigPaths() = %v, want %v", got, want)
		}
	})
	t.Run("unusable runtime dir", func(t *testing.T) {
		xdg := t.TempDir()
		t.Setenv("XDG_RUNTIME_DIR", xdg)
		mkdirMode(t, filepath.Join(xdg, "coi"), 0o777)
		want := []string{projectConfig}
		if got := GetConfigPaths(); !slices.Equal(got, want) {
			t.Errorf("GetConfigPaths() = %v, want %v", got, want)
		}
	})
}

// Without $HOME the user profiles are in the per-user runtime directory, and
// are left out when that directory is unusable.
func TestGetProfileParentDirsWithoutHome(t *testing.T) {
	t.Setenv("HOME", "")
	t.Setenv("COI_CONFIG", "")
	ws := t.TempDir()
	t.Chdir(ws)
	projectDir := filepath.Join(ws, ".coi")

	t.Run("private runtime dir", func(t *testing.T) {
		xdg := t.TempDir()
		t.Setenv("XDG_RUNTIME_DIR", xdg)
		want := []string{filepath.Join(xdg, "coi"), projectDir}
		if got := GetProfileParentDirs(); !slices.Equal(got, want) {
			t.Errorf("GetProfileParentDirs() = %v, want %v", got, want)
		}
	})
	t.Run("unusable runtime dir", func(t *testing.T) {
		xdg := t.TempDir()
		t.Setenv("XDG_RUNTIME_DIR", xdg)
		mkdirMode(t, filepath.Join(xdg, "coi"), 0o777)
		want := []string{projectDir}
		if got := GetProfileParentDirs(); !slices.Equal(got, want) {
			t.Errorf("GetProfileParentDirs() = %v, want %v", got, want)
		}
	})
}

// Without $HOME, Load reads the user config from the user's own runtime
// directory and never one in a /tmp/coi-<uid> another user created; it says
// why on stderr.
func TestLoadUserConfigWithoutHome(t *testing.T) {
	t.Setenv("HOME", "")
	t.Setenv("XDG_RUNTIME_DIR", "")
	t.Setenv("COI_CONFIG", "")
	t.Chdir(t.TempDir())
	tmp := setTmpBaseDir(t)
	runtimeDir := filepath.Join(tmp, "coi-"+strconv.Itoa(os.Getuid()))
	mkdirMode(t, runtimeDir, 0o700)
	if err := os.WriteFile(filepath.Join(runtimeDir, "config.toml"), []byte(trustTestMountConfig), 0o644); err != nil {
		t.Fatal(err)
	}
	load := func() (*Config, string) {
		t.Helper()
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		stderr := os.Stderr
		os.Stderr = w
		cfg, loadErr := Load()
		os.Stderr = stderr
		_ = w.Close()
		out, _ := io.ReadAll(r)
		if loadErr != nil {
			t.Fatalf("Load() failed: %v", loadErr)
		}
		return cfg, string(out)
	}

	cfg, out := load()
	if len(cfg.Mounts.Default) != 1 {
		t.Errorf("mounts = %+v, want the one mount of the user config", cfg.Mounts.Default)
	}
	if strings.Contains(out, "not loaded") {
		t.Errorf("stderr = %q, want no warning", out)
	}

	uid := os.Getuid()
	old := currentUID
	currentUID = func() int { return uid + 1 }
	t.Cleanup(func() { currentUID = old })
	if err := os.Rename(runtimeDir, filepath.Join(tmp, "coi-"+strconv.Itoa(uid+1))); err != nil {
		t.Fatal(err)
	}
	cfg, out = load()
	if len(cfg.Mounts.Default) != 0 {
		t.Errorf("mounts = %+v, want none from another user's directory", cfg.Mounts.Default)
	}
	if want := "WARNING: user config and profiles not loaded: runtime directory "; !strings.Contains(out, want) ||
		!strings.Contains(out, "not to the current user") || strings.Count(out, want) != 1 {
		t.Errorf("stderr = %q, want one %q line with the reason", out, want)
	}
}
