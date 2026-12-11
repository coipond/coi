package cli

import (
	"testing"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/session"
)

// With delete_protection the launch is persistent anyway (the implication),
// so allocateSlot must not hand back a stopped container marked persistent:
// slot allocation stays plain and the reuse decision belongs to the persistent
// path (autoAllocateSlot / the reuse reconcile).
func TestAllocateSlot_DeleteProtectionSkipsPersistedPreference(t *testing.T) {
	ws := t.TempDir()
	stopped := session.ContainerName(ws, "", 1)
	fakeDeleteIncus(t, `  *"--columns=ns,user.coi.persistent"*) echo '`+stopped+`,STOPPED,true' ;;
`)
	on := true

	dpCfg := config.GetDefaultConfig()
	dpCfg.Container.DeleteProtection = &on
	a := &App{cfg: dpCfg}
	slot, persisted, err := a.allocateSlot(ws)
	if err != nil {
		t.Fatal(err)
	}
	if persisted || slot != 2 {
		t.Errorf("with delete_protection: slot %d persisted=%v, want 2/false", slot, persisted)
	}

	plain := &App{cfg: config.GetDefaultConfig()}
	slot, persisted, err = plain.allocateSlot(ws)
	if err != nil {
		t.Fatal(err)
	}
	if !persisted || slot != 1 {
		t.Errorf("without delete_protection: slot %d persisted=%v, want 1/true", slot, persisted)
	}
}

// PersistentPreRunE computes a.persistent from the effective config: the
// delete_protection implication must apply there too, not only on the
// workspace-overlay recompute.
func TestPersistentPreRun_DeleteProtectionImpliesPersistent(t *testing.T) {
	fakeDeleteIncus(t, "")
	if err := executeWithProfiles(t, nil, noSudoConfig+"[container]\ndelete_protection = true\n", "list"); err != nil {
		t.Fatal(err)
	}
	if !app.persistent {
		t.Error("delete_protection = true must imply persistent in PersistentPreRunE")
	}
}
