package session

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/coipond/coi/internal/config"
)

// CheckWorkspaceOutsideCoiDir refuses a workspace that contains coi's own
// per-user directory (~/.coi): the home directory itself, or any ancestor of
// it such as /home or /. A session mounts the workspace into the container and
// sets the immutable flag on protected paths inside it, ~/.coi included; coi
// then cannot write its launch locks or the record it needs to undo the flags,
// and every later coi command fails with "operation not permitted" until the
// flags are removed by hand (#1351). Mounting it would also hand the agent
// coi's sessions, logs and config. Both paths are compared with symlinks
// resolved, so a symlinked home is caught too.
func CheckWorkspaceOutsideCoiDir(absWorkspace string) error {
	coiDir, err := config.UserDir()
	if err != nil {
		return nil // no per-user directory to protect
	}
	ws := resolvePath(absWorkspace)
	// Resolve the parent: ~/.coi may not exist yet, and a symlinked home
	// must still compare equal to the resolved workspace.
	dir := filepath.Join(resolvePath(filepath.Dir(coiDir)), filepath.Base(coiDir))
	if !isWithinWorkspace(ws, dir) {
		return nil
	}
	return fmt.Errorf("refusing to use %s as the workspace: it contains coi's own directory %s, "+
		"which a session would expose to the container and lock with the immutable flag, "+
		"breaking every later coi command. Run coi from a project directory, or pass --workspace <project dir>",
		absWorkspace, coiDir)
}

// mountCoiDirRemedy is the way out of a refused mount source, shared by both
// mount checks.
const mountCoiDirRemedy = "Mount a narrower directory, or set " +
	"[security] allow_coi_dir_mounts = true in ~/.coi/config.toml (or $COI_CONFIG) to allow it"

// CheckMountSource refuses a mount source that contains coi's own directory
// (~/.coi) or lies in it: such a mount hands the container coi's config,
// sessions and logs, and a writable one lets the agent rewrite trusted config
// that the next session applies. Read-only sources are refused too — they
// expose the contents either way. The caller skips the check when
// [security] allow_coi_dir_mounts is on. The source is checked as the mount
// will use it, which for this command is the string handed to Incus.
func CheckMountSource(source string) error {
	coiDir, err := config.UserDir()
	if err != nil {
		return nil // no per-user directory to protect
	}
	abs, err := filepath.Abs(source)
	if err != nil {
		return nil // the mount itself fails on the unresolvable path
	}
	reason, via := coiDirOverlap(coiDir, source, abs)
	if reason != "" {
		shown := abs
		if via != abs {
			// The text of the source says nothing about where the mount lands.
			shown = fmt.Sprintf("%s (resolves to %s)", abs, via)
		}
		return &config.ConfigError{Err: fmt.Errorf(
			"refusing to mount %s: it %s coi's own directory %s. %s",
			shown, reason, coiDir, mountCoiDirRemedy)}
	}
	return nil
}

// CheckMountSources refuses every mount of a launch plan whose source
// contains coi's own directory or lies in it (see CheckMountSource). Only the
// mounts the trust gate keeps are checked — a dropped untrusted mount never
// reaches the container — and the approval fingerprint FilterTrusted matches
// covers all four forwarding kinds together, so all of them must be passed.
// The caller skips the check when [security] allow_coi_dir_mounts is on.
func CheckMountSources(f TrustedForwarding, workspace string) error {
	kept, _, _, _, _, _, _, _ := FilterTrusted(f.Mounts, f.Sockets, f.Credentials, f.Ports, workspace)
	return CheckKeptMountSources(kept)
}

// CheckKeptMountSources refuses every mount the launch actually gets (see
// CheckMountSource), the tool-data mounts coi generates itself excepted: those
// live under ~/.coi/tool-data by design, and a user entry cannot get their
// device names. The trust gate has already run, so this is what the container
// is given: a launch calls it again after the gate because an image build
// between the two can wait minutes for a `coi trust` in another terminal. The
// caller skips the check when [security] allow_coi_dir_mounts is on.
func CheckKeptMountSources(kept *MountConfig) error {
	if kept == nil {
		return nil
	}
	coiDir, err := config.UserDir()
	if err != nil {
		return nil // no per-user directory to protect
	}
	for _, m := range kept.Mounts {
		if strings.HasPrefix(m.DeviceName, toolDataDevicePrefix) {
			continue
		}
		// The parser already made HostPath absolute and clean, so the raw and
		// the lexical spellings of a config mount are one and the same.
		reason, _ := coiDirOverlap(coiDir, m.HostPath, m.HostPath)
		if reason == "" {
			continue
		}
		from := ""
		if m.SourcePath != "" {
			from = fmt.Sprintf(" (from %s)", m.SourcePath)
		}
		return &config.ConfigError{Err: fmt.Errorf(
			"mount %s -> %s%s: it %s coi's own directory %s. %s. "+
				"A container created with this mount keeps it until it is recreated: coi kill the container, then relaunch it",
			m.HostPath, m.ContainerPath, from, reason, coiDir, mountCoiDirRemedy)}
	}
	return nil
}

// coiDirOverlap reports how a mount source overlaps coi's own directory:
// "contains" when the source is or holds it, "lies in" when it sits inside it,
// and "" when the two are unrelated (a sibling such as ~/.coi-x). It also
// returns the spelling that overlapped, so a caller can name where the mount
// lands when that is not the path it was given.
//
// Every spelling a mount can land on is compared against the two spellings of
// the protected directory (its parent resolved, so a symlinked home does not
// hide it, and fully resolved, so a ~/.coi that is itself a symlink is caught
// at both ends):
//   - the source as written, and as the walk ends it: an entry inside ~/.coi
//     that is itself a symlink — the usual dotfiles ~/.coi/profiles — still
//     lies in it, wherever it points, and a source that reaches ~/.coi through
//     a link or a ".." is caught here (proj/link/.. with
//     link -> ~/.coi/sessions lands on ~/.coi);
//   - every step taken through a link: a source that enters ~/.coi on its way
//     out (proj/prof -> ~/.coi/profiles -> ~/dot/profiles) is refused even
//     though it ends outside it.
func coiDirOverlap(coiDir, rawSource, absSource string) (string, string) {
	steps, resolved := mountPathSteps(absRaw(rawSource))
	dirs := []string{
		filepath.Join(resolvePath(filepath.Dir(coiDir)), filepath.Base(coiDir)),
		realPath(coiDir),
	}
	for _, src := range []string{absSource, resolved} {
		for _, dir := range dirs {
			if isWithinWorkspace(src, dir) {
				return "contains", src
			}
			if isWithinWorkspace(dir, src) {
				return "lies in", src
			}
		}
	}
	for _, step := range steps {
		for _, dir := range dirs {
			if isWithinWorkspace(dir, step) {
				return "lies in", step
			}
		}
	}
	return "", ""
}

// mountPathSteps walks p the way the kernel resolves a mount path: components
// one at a time, a symlink replaced by its target and walked in turn, and ".."
// applied after the links in front of it — which is what filepath.Clean gets
// wrong. It returns the end point and every position the walk reached through
// a link: those are the steps a mount passes through on its way, while the
// plain components of the path the caller wrote are already covered by that
// path itself. p is absolute; bounded against symlink cycles.
func mountPathSteps(p string) (steps []string, end string) {
	sep := string(filepath.Separator)
	if p == "" || !strings.HasPrefix(p, sep) {
		return nil, ""
	}
	type component struct {
		name     string
		fromLink bool
	}
	var comps []component
	for _, c := range strings.Split(strings.TrimPrefix(p, sep), sep) {
		comps = append(comps, component{name: c})
	}
	var resolved []string
	here := func() string { return sep + strings.Join(resolved, sep) }
	for guard := 0; len(comps) > 0 && guard < 256; guard++ {
		c := comps[0]
		comps = comps[1:]
		switch c.name {
		case "", ".":
		case "..":
			if len(resolved) > 0 {
				resolved = resolved[:len(resolved)-1]
			}
		default:
			resolved = append(resolved, c.name)
			if c.fromLink {
				steps = append(steps, here())
			}
			fi, err := os.Lstat(here())
			if err != nil || fi.Mode()&os.ModeSymlink == 0 {
				continue // not a link: the next component is a child of it
			}
			target, err := os.Readlink(here())
			if err != nil {
				continue
			}
			// The target is walked in place of the link: an absolute one starts
			// again from the root, a relative one from the link's directory.
			var names []string
			if filepath.IsAbs(target) {
				resolved = nil
				names = strings.Split(strings.TrimPrefix(target, sep), sep)
			} else {
				resolved = resolved[:len(resolved)-1]
				names = append(append([]string{}, resolved...), strings.Split(target, sep)...)
			}
			tail := make([]component, 0, len(names)+len(comps))
			for _, n := range names {
				tail = append(tail, component{name: n, fromLink: true})
			}
			comps = append(tail, comps...)
		}
	}
	return steps, here()
}

// absRaw makes a path absolute without cleaning it, so a ".." survives for
// mountPathSteps to apply the way the kernel would.
func absRaw(p string) string {
	if filepath.IsAbs(p) {
		return p
	}
	wd, err := os.Getwd()
	if err != nil {
		return filepath.Clean(p)
	}
	return wd + string(filepath.Separator) + p
}

// resolvePath is path cleaned, with symlinks resolved when it exists.
func resolvePath(path string) string {
	if resolved, err := filepath.EvalSymlinks(path); err == nil {
		return resolved
	}
	return filepath.Clean(path)
}
