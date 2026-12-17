package session

import (
	"path/filepath"
	"strings"

	"github.com/coipond/coi/internal/container"
	"github.com/coipond/coi/internal/tool"
)

// warnSealedCredentials probes a freshly copied tool credential store for
// entries sealed with a host-only key (omp's encrypted agent.db) and logs the
// tool's warning when it finds any. The probe runs as the session user: a
// root sqlite3 would leave a root-owned agent.db-shm that breaks omp. Any
// probe failure is silent — no sqlite3 in a custom image, a store predating
// the salt column, a corrupt file — the session starts regardless.
func warnSealedCredentials(mgr container.ContainerExecution, t tool.Tool, homeDir string, copied []CredentialEntry, logger func(string)) {
	sp, ok := t.(tool.ToolWithSealedCredentials)
	if !ok {
		return
	}
	db, query := sp.SealedCredentialsProbe()
	if db == "" || query == "" {
		return
	}
	containerDB := filepath.Join(homeDir, t.ConfigDirName(), db)
	seeded := false
	for _, c := range copied {
		if c.ContainerPath == containerDB {
			seeded = true
			break
		}
	}
	if !seeded {
		return
	}
	uid := homeFileOwner(homeDir)
	out, err := mgr.ExecArgsCapture(
		[]string{"sqlite3", "-readonly", containerDB, query},
		container.ExecCommandOptions{Capture: true, User: &uid},
	)
	if err == nil && strings.TrimSpace(out) == "1" {
		logger(sp.SealedCredentialsWarning())
	}
}
