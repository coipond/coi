package session

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/coipond/coi/internal/tool"
)

// A workspace that contains ~/.coi (the home itself or an ancestor) is
// refused; the project directories under home, and ~/.coi's siblings, are not
// (#1351).
func TestCheckWorkspaceOutsideCoiDir(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "home", "u")
	for _, d := range []string{filepath.Join(home, ".coi"), filepath.Join(home, "proj"), filepath.Join(home, ".coi-other")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	link := filepath.Join(root, "homelink")
	if err := os.Symlink(home, link); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)

	tests := []struct {
		workspace string
		refused   bool
	}{
		{home, true},
		{home + "/", true},
		{filepath.Join(root, "home"), true},
		{"/", true},
		{link, true},
		{filepath.Join(home, ".coi"), true},
		{filepath.Join(home, "proj"), false},
		{filepath.Join(home, ".coi-other"), false},
		{filepath.Join(link, "proj"), false},
		{filepath.Join(root, "elsewhere"), false},
	}
	for _, tt := range tests {
		err := CheckWorkspaceOutsideCoiDir(tt.workspace)
		if (err != nil) != tt.refused {
			t.Errorf("CheckWorkspaceOutsideCoiDir(%q) = %v, want refused = %v", tt.workspace, err, tt.refused)
		}
		if err != nil && !strings.Contains(err.Error(), "--workspace") {
			t.Errorf("error %q does not say how to proceed", err)
		}
	}
}

// ~/.coi need not exist yet: a first run from the home directory is refused
// before coi creates it.
func TestCheckWorkspaceOutsideCoiDir_NoCoiDirYet(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	if err := CheckWorkspaceOutsideCoiDir(home); err == nil {
		t.Error("the home directory was accepted before ~/.coi exists")
	}
}

// A mount source that contains coi's own directory (~/.coi) or lies in it is
// refused in both directions, through symlinks and for sources that do not
// exist yet: also one that reaches it through a link or a "..", and an entry
// inside it that is itself a symlink pointing elsewhere. Siblings and sources
// that are outside it in every spelling are allowed.
func TestCheckMountSource(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "home", "u")
	outside := filepath.Join(root, "outside")
	coi := filepath.Join(home, ".coi")
	for _, d := range []string{
		coi,
		filepath.Join(home, "proj"),
		filepath.Join(home, ".coi-x"),
		filepath.Join(home, ".cargo"),
		outside,
	} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	link := filepath.Join(root, "homelink")
	if err := os.Symlink(home, link); err != nil {
		t.Fatal(err)
	}
	coiLink := filepath.Join(root, "coilink")
	if err := os.Symlink(coi, coiLink); err != nil {
		t.Fatal(err)
	}
	intoLink := filepath.Join(home, "intolink")
	if err := os.Symlink(coi, intoLink); err != nil {
		t.Fatal(err)
	}
	outLink := filepath.Join(coi, "out")
	if err := os.Symlink(outside, outLink); err != nil {
		t.Fatal(err)
	}
	// A link in a project that points into ~/.coi: the kernel applies the ".."
	// of proj/link/.. after following it, so the mount lands on ~/.coi even
	// though the text says proj.
	intoSessions := filepath.Join(home, "proj", "link")
	if err := os.Symlink(filepath.Join(coi, "sessions"), intoSessions); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(coi, "sessions"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)

	tests := []struct {
		source string
		reason string // "" = allowed; otherwise the reason the error must name
	}{
		{"/", "contains"},
		{filepath.Join(root, "home"), "contains"},
		{home, "contains"},
		{home + "/", "contains"},
		{link, "contains"},
		{coi, "contains"},
		{coiLink, "contains"},
		{filepath.Join(coi, "config.toml"), "lies in"},
		{filepath.Join(coi, "new", "deeper"), "lies in"},
		{intoLink, "contains"},
		{filepath.Join(intoLink, "new"), "lies in"},
		// An entry inside ~/.coi that is itself a symlink (the usual dotfiles
		// ~/.coi/profiles) still lies in it, wherever it points.
		{outLink, "lies in"},
		{filepath.Join(outLink, "x"), "lies in"},
		// A source that reaches ~/.coi through a link, ".." applied the way
		// the kernel applies it.
		{intoSessions, "lies in"},
		{intoSessions + "/..", "contains"},
		{intoSessions + "/../sessions", "lies in"},
		{intoSessions + "/new", "lies in"},
		{filepath.Join(home, ".coi-x"), ""},
		{filepath.Join(home, "proj"), ""},
		{filepath.Join(home, ".cargo"), ""},
		{filepath.Join(root, "elsewhere"), ""},
	}
	for _, tt := range tests {
		err := CheckMountSource(tt.source)
		switch {
		case tt.reason == "" && err != nil:
			t.Errorf("CheckMountSource(%q) = %v, want allowed", tt.source, err)
		case tt.reason != "" && err == nil:
			t.Errorf("CheckMountSource(%q) was allowed, want refusal (%s)", tt.source, tt.reason)
		case tt.reason != "":
			if !strings.Contains(err.Error(), tt.reason) {
				t.Errorf("CheckMountSource(%q) error %q does not say %q", tt.source, err, tt.reason)
			}
			if !strings.Contains(err.Error(), "allow_coi_dir_mounts") {
				t.Errorf("CheckMountSource(%q) error %q does not name the setting", tt.source, err)
			}
			if !strings.Contains(err.Error(), filepath.Clean(tt.source)) {
				t.Errorf("CheckMountSource(%q) error %q does not name the source", tt.source, err)
			}
		}
	}
	// The refusal names where the mount lands when that is not the path the
	// caller wrote: the text of proj/link/.. says only proj.
	if err := CheckMountSource(intoSessions + "/.."); err == nil ||
		!strings.Contains(err.Error(), "resolves to "+coi) {
		t.Errorf("CheckMountSource(proj/link/..) = %v, want the error to name %s", err, coi)
	}
}

// ~/.coi itself being a symlink is caught at both ends: the target, a child of
// it, and the target's parent are all refused.
func TestCheckMountSource_CoiDirIsSymlink(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "home", "u")
	target := filepath.Join(root, "real-coi")
	for _, d := range []string{home, target} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(target, filepath.Join(home, ".coi")); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)

	for _, src := range []string{
		filepath.Join(home, ".coi"),
		target,
		filepath.Join(target, "config.toml"),
		root,
	} {
		if err := CheckMountSource(src); err == nil {
			t.Errorf("CheckMountSource(%q) was allowed, want refusal", src)
		}
	}
	if err := CheckMountSource(filepath.Join(home, "proj")); err != nil {
		t.Errorf("CheckMountSource(home/proj) = %v, want allowed", err)
	}
}

// ~/.coi need not exist yet: a mount of the home directory is refused before
// coi creates it.
func TestCheckMountSource_NoCoiDirYet(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	if err := CheckMountSource(home); err == nil {
		t.Error("the home directory was accepted before ~/.coi exists")
	}
	if err := CheckMountSource(filepath.Join(home, "proj")); err != nil {
		t.Errorf("CheckMountSource(home/proj) = %v, want allowed", err)
	}
}

// With no per-user directory to determine there is nothing to protect: the
// check passes.
func TestCheckMountSource_NoUserDir(t *testing.T) {
	t.Setenv("HOME", "")
	blocker := filepath.Join(t.TempDir(), "blocker")
	if err := os.WriteFile(blocker, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("XDG_RUNTIME_DIR", blocker)
	if err := CheckMountSource("/"); err != nil {
		t.Errorf("CheckMountSource(/) = %v, want nil when there is no per-user directory", err)
	}
}

// CheckMountSources checks the mounts the trust gate keeps: trusted mounts
// always, untrusted ones only once approved; coi's own tool-data mounts are
// exempt by their device names.
func TestCheckMountSources_Origins(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "home", "u")
	coi := filepath.Join(home, ".coi")
	ws := filepath.Join(home, "proj")
	for _, d := range []string{coi, ws} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("HOME", home)

	// A trusted mount (user config, $COI_CONFIG, trusted profile).
	trusted := &MountConfig{Mounts: []MountEntry{
		{HostPath: filepath.Join(coi, "config.toml"), ContainerPath: "/mnt/c", DeviceName: "mount-0"},
	}}
	err := CheckMountSources(TrustedForwarding{Mounts: trusted}, ws)
	if err == nil || !strings.Contains(err.Error(), "allow_coi_dir_mounts") {
		t.Fatalf("trusted mount = %v, want refusal naming the setting", err)
	}
	if !strings.Contains(err.Error(), trusted.Mounts[0].HostPath+" -> /mnt/c") {
		t.Errorf("error %q does not name the mount", err)
	}
	// A container already created with such a mount keeps it after the config
	// is fixed, so the error says how to get rid of it.
	if !strings.Contains(err.Error(), "coi kill the container, then relaunch it") {
		t.Errorf("error %q does not tell the user to recreate the container", err)
	}

	// A read-only mount is refused too: it exposes the contents either way.
	ro := &MountConfig{Mounts: []MountEntry{
		{
			HostPath:      filepath.Join(coi, "config.toml"),
			ContainerPath: "/mnt/c",
			DeviceName:    "mount-0",
			Readonly:      true,
		},
	}}
	if err := CheckMountSources(TrustedForwarding{Mounts: ro}, ws); err == nil {
		t.Error("read-only mount of ~/.coi was allowed, want refusal")
	}
	// The check does not stop at the first harmless mount.
	mixed := &MountConfig{Mounts: []MountEntry{
		{HostPath: ws, ContainerPath: "/workspace", DeviceName: "mount-0"},
		{HostPath: filepath.Join(coi, "logs"), ContainerPath: "/mnt/l", DeviceName: "mount-1"},
	}}
	err = CheckMountSources(TrustedForwarding{Mounts: mixed}, ws)
	if err == nil || !strings.Contains(err.Error(), filepath.Join(coi, "logs")) {
		t.Errorf("refused mount after an allowed one = %v, want the refusal", err)
	}

	// coi's own tool-data mounts live under ~/.coi/tool-data by design.
	td := WithToolDataMounts(nil, coi, tool.NewOpencode(), ws)
	if err := CheckMountSources(TrustedForwarding{Mounts: td}, ws); err != nil {
		t.Errorf("tool-data mounts = %v, want allowed", err)
	}
	// A user entry pointing into tool-data gets a mount-N device name and is
	// refused: the exemption cannot be claimed from config.
	userTD := &MountConfig{Mounts: []MountEntry{
		{HostPath: filepath.Join(coi, "tool-data", "mine"), ContainerPath: "/mnt/m", DeviceName: "mount-1"},
	}}
	if err := CheckMountSources(TrustedForwarding{Mounts: userTD}, ws); err == nil {
		t.Error("user mount inside ~/.coi/tool-data was allowed, want refusal")
	}

	// An unapproved project mount is dropped by the trust gate, so it is not
	// checked: the session starts with today's warning.
	src := filepath.Join(ws, ".coi", "config.toml")
	proj := &MountConfig{Mounts: []MountEntry{
		{
			HostPath:      filepath.Join(coi, "config.toml"),
			ContainerPath: "/mnt/c",
			DeviceName:    "mount-0",
			Untrusted:     true,
			SourcePath:    src,
		},
	}}
	if err := CheckMountSources(TrustedForwarding{Mounts: proj}, ws); err != nil {
		t.Errorf("unapproved project mount = %v, want the gate to drop it unchecked", err)
	}

	// The same mount after `coi trust` is checked, and the error names the
	// config file it came from.
	if _, err := TrustSources(proj, nil, nil, nil, ws); err != nil {
		t.Fatal(err)
	}
	err = CheckMountSources(TrustedForwarding{Mounts: proj}, ws)
	if err == nil {
		t.Fatal("approved project mount was allowed, want refusal")
	}
	if !strings.Contains(err.Error(), src) {
		t.Errorf("error %q does not name the source config", err)
	}

	// COI_TRUST_ALL approves every project entry, so the mount is kept and
	// checked.
	t.Setenv("COI_TRUST_ALL", "1")
	if err := CheckMountSources(TrustedForwarding{Mounts: proj}, ws); err == nil {
		t.Error("COI_TRUST_ALL=1: project mount was allowed, want refusal")
	}
}
