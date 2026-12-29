package session

import (
	"context"
	"testing"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/container"
)

// createAndStartContainer records on the result the path the workspace is
// mounted at: the host path with PreserveWorkspacePath
// ([paths] preserve_workspace_path, a linked worktree), /workspace
// otherwise. Session discovery looks in the projects directory of the
// recorded path, so recording /workspace for every launch loses the
// conversation of a host-path workspace.
func TestCreateAndStartContainer_RecordsContainerWorkspacePath(t *testing.T) {
	const name = "cwp-init"
	for _, tc := range []struct {
		name     string
		preserve bool
	}{
		{"default mounts at /workspace", false},
		{"preserve mounts at the host path", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fakeLimitsIncusCases(t, name, "", "", "")
			ws := t.TempDir()
			result := &SetupResult{ContainerName: name, Manager: container.NewManager(name)}
			opts := &SetupOptions{
				WorkspacePath:         ws,
				PreserveWorkspacePath: tc.preserve,
				Logger:                func(string) {},
				LimitsConfig:          initLimits(),
			}
			opts.Network.Config = &config.NetworkConfig{Mode: config.NetworkModeOpen}
			if err := createAndStartContainer(context.Background(), result, opts, "img", name); err != nil {
				t.Fatalf("createAndStartContainer: %v", err)
			}
			want := "/workspace"
			if tc.preserve {
				want = ws
			}
			if result.ContainerWorkspacePath != want {
				t.Errorf("ContainerWorkspacePath = %q, want %q", result.ContainerWorkspacePath, want)
			}
		})
	}
}
