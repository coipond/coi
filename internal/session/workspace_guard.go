package session

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"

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
// will use it, the string handed to Incus: where the kernel's resolution ends
// and every position it passes through. A source that passes through a
// directory coi cannot read is refused too: Incus resolves the path as root
// and can follow links inside it.
func CheckMountSource(source string) error {
	coiDir, err := config.UserDir()
	if err != nil {
		return nil // no per-user directory to protect
	}
	abs, err := filepath.Abs(source)
	if err != nil {
		return nil // the mount itself fails on the unresolvable path
	}
	reason, via, unreadable := coiDirOverlap(coiDir, source)
	switch {
	case unreadable != "":
		return &config.ConfigError{Err: fmt.Errorf(
			"refusing to mount %s: it passes through %s, which coi cannot read, so it cannot be checked against coi's own directory %s. %s",
			abs, unreadable, coiDir, mountCoiDirRemedy)}
	case reason != "":
		shown := abs
		if via != abs {
			// The text of the source says nothing about where the mount reaches.
			shown = fmt.Sprintf("%s (reaches %s)", abs, via)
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
		// The parser already made HostPath absolute and clean, so the mount
		// uses exactly this path.
		reason, _, unreadable := coiDirOverlap(coiDir, m.HostPath)
		if reason == "" && unreadable == "" {
			continue
		}
		from := ""
		if m.SourcePath != "" {
			from = fmt.Sprintf(" (from %s)", m.SourcePath)
		}
		why := fmt.Sprintf("it %s coi's own directory %s", reason, coiDir)
		if unreadable != "" {
			why = fmt.Sprintf("it passes through %s, which coi cannot read, so it cannot be checked against coi's own directory %s",
				unreadable, coiDir)
		}
		return &config.ConfigError{Err: fmt.Errorf(
			"mount %s -> %s%s: %s. %s. "+
				"A container created with this mount keeps it until it is recreated: coi kill the container, then relaunch it",
			m.HostPath, m.ContainerPath, from, why, mountCoiDirRemedy)}
	}
	return nil
}

// coiDirOverlap reports how a mount source overlaps coi's own directory:
// "contains" when the source is or holds it, "lies in" when it sits inside it,
// and "" when the two are unrelated (a sibling such as ~/.coi-x). It also
// returns the spelling that overlapped, so a caller can name where the mount
// reaches when that is not the path it was given. When the walk cannot examine
// a position, it returns that position's unreadable directory as its third
// value instead: the source cannot be checked, and Incus would resolve it as
// root anyway.
//
// The end point of the walk and every position it passes through are compared
// against the two spellings of the protected directory (its parent resolved,
// so a symlinked home does not hide it, and fully resolved, so a ~/.coi that
// is itself a symlink is caught at both ends). The end point can contain or
// lie in the protected directory; a position on the way can only lie in it: a
// step that holds ~/.coi, such as /home, is a normal place to pass through —
// what gets mounted is where the walk ends, not what it passed.
func coiDirOverlap(coiDir, rawSource string) (reason, via, unreadable string) {
	steps, end, blocked := mountPathSteps(absRaw(rawSource))
	dirs := []string{
		filepath.Join(resolvePath(filepath.Dir(coiDir)), filepath.Base(coiDir)),
		realPath(coiDir),
	}
	for _, dir := range dirs {
		if isWithinWorkspace(end, dir) {
			return "contains", end, ""
		}
		if isWithinWorkspace(dir, end) {
			return "lies in", end, ""
		}
	}
	for _, step := range steps {
		for _, dir := range dirs {
			if isWithinWorkspace(dir, step) {
				return "lies in", step, ""
			}
		}
	}
	if blocked != "" {
		return "", "", filepath.Dir(blocked)
	}
	return "", "", ""
}

// mountPathSteps walks p the way the kernel resolves a mount path: components
// one at a time, a symlink replaced by its target and walked in turn, and ".."
// applied after the links in front of it — which is what filepath.Clean gets
// wrong. It returns the end point and every position the walk reached: those
// are the places a mount passes through on its way. p is absolute. The bound
// counts links followed, not components (255, the limit
// filepath.EvalSymlinks uses): past it the walk stops, as the kernel would
// refuse such a path with ELOOP anyway. blocked is the position whose check
// failed with an error other than "does not exist" or "not a directory" —
// Incus resolves the path as root and can still get in, so the caller must
// refuse. blocked is "" when the walk completed.
func mountPathSteps(p string) (steps []string, end string, blocked string) {
	sep := string(filepath.Separator)
	if p == "" || !strings.HasPrefix(p, sep) {
		return nil, "", ""
	}
	comps := strings.Split(strings.TrimPrefix(p, sep), sep)
	var resolved []string
	here := func() string { return sep + strings.Join(resolved, sep) }
	links := 0
	for len(comps) > 0 {
		c := comps[0]
		comps = comps[1:]
		switch c {
		case "", ".":
		case "..":
			if len(resolved) > 0 {
				resolved = resolved[:len(resolved)-1]
			}
		default:
			resolved = append(resolved, c)
			steps = append(steps, here())
			fi, err := os.Lstat(here())
			if err != nil {
				if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) {
					continue // not there: the next component is a child of it
				}
				return steps, here(), here() // cannot look: Incus resolves as root
			}
			if fi.Mode()&os.ModeSymlink == 0 {
				continue // not a link: the next component is a child of it
			}
			target, err := os.Readlink(here())
			if err != nil {
				if errors.Is(err, os.ErrNotExist) {
					continue // raced away: the mount itself fails on it
				}
				return steps, here(), here()
			}
			links++
			if links > 255 {
				return steps, here(), ""
			}
			// The target is walked in place of the link: an absolute one starts
			// again from the root, a relative one from the link's directory.
			var names []string
			if filepath.IsAbs(target) {
				resolved = nil
				names = strings.Split(strings.TrimPrefix(target, sep), sep)
			} else {
				resolved = resolved[:len(resolved)-1]
				names = strings.Split(target, sep)
			}
			comps = append(names, comps...)
		}
	}
	return steps, here(), ""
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
