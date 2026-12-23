package session

import (
	"fmt"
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
	if ws != "/" && dir != ws && !strings.HasPrefix(dir, ws+string(filepath.Separator)) {
		return nil
	}
	return fmt.Errorf("refusing to use %s as the workspace: it contains coi's own directory %s, "+
		"which a session would expose to the container and lock with the immutable flag, "+
		"breaking every later coi command. Run coi from a project directory, or pass --workspace <project dir>",
		absWorkspace, coiDir)
}

// resolvePath is path cleaned, with symlinks resolved when it exists.
func resolvePath(path string) string {
	if resolved, err := filepath.EvalSymlinks(path); err == nil {
		return resolved
	}
	return filepath.Clean(path)
}
