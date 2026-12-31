package cli

import (
	"os"
	"strings"
	"testing"
)

// protectionGet answers the expanded-config read the delete paths use.
const protectionGet = `  *"config get --expanded coi-abc12345-1 security.protection.delete"*) echo true ;;
`

func TestContainerDelete_ProtectedRefused(t *testing.T) {
	logPath := fakeDeleteIncus(t, protectionGet, "coi-abc12345-1")
	err := executeWithProfiles(t, nil, noSudoConfig, "container", "delete", "coi-abc12345-1")
	if err == nil || ExitCodeFor(err) != ExitGeneric {
		t.Fatalf("err = %v, want a failure with exit code %d", err, ExitGeneric)
	}
	if !strings.Contains(err.Error(), "coi-abc12345-1 is delete-protected") ||
		!strings.Contains(err.Error(), "coi container unprotect coi-abc12345-1") {
		t.Errorf("err = %q, want the refusal naming the override command", err)
	}
	if calls := deleteCalls(t, logPath); len(calls) != 0 {
		t.Errorf("delete calls = %q, want none", calls)
	}
}

// existsN answers Exists() (`list ^<name>$ --format=csv --columns=ns`) for
// the one container fakeDeleteIncus serves.
const existsN = `  *"^coi-abc12345-1\$ --format=csv --columns=ns"*) echo coi-abc12345-1,Running ;;
`

func TestContainerProtect_SetsBothKeys(t *testing.T) {
	logPath := fakeDeleteIncus(t, existsN)
	if err := executeWithProfiles(t, nil, noSudoConfig, "container", "protect", "coi-abc12345-1"); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(logPath)
	calls := string(b)
	for _, want := range []string{
		"config set coi-abc12345-1 security.protection.delete=true",
		"config set coi-abc12345-1 user.coi.delete_protection=true",
	} {
		if !strings.Contains(calls, want) {
			t.Errorf("calls lack %q:\n%s", want, calls)
		}
	}
}

func TestContainerUnprotect_ClearsBothKeys(t *testing.T) {
	logPath := fakeDeleteIncus(t, existsN+`  *"config get coi-abc12345-1 security.protection.delete"*) echo true ;;
  *"config get coi-abc12345-1 user.coi.delete_protection"*) echo true ;;
`)
	if err := executeWithProfiles(t, nil, noSudoConfig, "container", "unprotect", "coi-abc12345-1"); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(logPath)
	calls := string(b)
	for _, want := range []string{
		"config unset coi-abc12345-1 security.protection.delete",
		"config unset coi-abc12345-1 user.coi.delete_protection",
	} {
		if !strings.Contains(calls, want) {
			t.Errorf("calls lack %q:\n%s", want, calls)
		}
	}
}

// The first unset failing stops the pair: the error names exactly the key
// that failed and the second key is not attempted.
func TestContainerUnprotect_UnsetFailure(t *testing.T) {
	fakeDeleteIncus(t, existsN+`  *"config get coi-abc12345-1 security.protection.delete"*) echo true ;;
  *"config unset coi-abc12345-1 security.protection.delete"*) exit 1 ;;
`)
	err := executeWithProfiles(t, nil, noSudoConfig, "container", "unprotect", "coi-abc12345-1")
	if err == nil || err.Error() != "failed to clear security.protection.delete: exit status 1" {
		t.Fatalf("err = %v, want exactly the first key's clear failure", err)
	}
}

func TestContainerProtect_MissingContainer(t *testing.T) {
	fakeDeleteIncus(t, "")
	err := executeWithProfiles(t, nil, noSudoConfig, "container", "protect", "coi-missing-9")
	if err == nil || ExitCodeFor(err) != ExitContainerNotFound {
		t.Fatalf("err = %v, want exit code %d", err, ExitContainerNotFound)
	}
}

// Protection is meant for persistent containers: protecting one that is not
// marked persistent deserves a warning, since Incus deletes an ephemeral
// container on stop regardless of the key.
func TestContainerProtect_NotesNotPersistent(t *testing.T) {
	fakeDeleteIncus(t, existsN)
	errMsg := captureOutput(t, &os.Stderr, func() {
		if err := executeWithProfiles(t, nil, noSudoConfig, "container", "protect", "coi-abc12345-1"); err != nil {
			t.Fatal(err)
		}
	})
	if !strings.Contains(errMsg, "not marked persistent") || !strings.Contains(errMsg, "coi persist coi-abc12345-1") {
		t.Errorf("stderr lacks the not-persistent note:\n%s", errMsg)
	}
}

// An unreadable persistent mark is not "not marked persistent": the read
// failure is reported naming the container, and protection is still applied.
func TestContainerProtect_UnreadableMarkStillProtects(t *testing.T) {
	logPath := fakeDeleteIncus(t, existsN+
		`  *"config get coi-abc12345-1 user.coi.persistent"*) echo "Error: The incus daemon doesn't appear to be started (socket path: /x)" >&2; exit 1 ;;
`)
	errMsg := captureOutput(t, &os.Stderr, func() {
		if err := executeWithProfiles(t, nil, noSudoConfig, "container", "protect", "coi-abc12345-1"); err != nil {
			t.Fatal(err)
		}
	})
	if strings.Contains(errMsg, "not marked persistent") {
		t.Errorf("stderr claims not-persistent on an unreadable mark:\n%s", errMsg)
	}
	if !strings.Contains(errMsg, "cannot read the persistent mark of container coi-abc12345-1") {
		t.Errorf("stderr lacks the read failure:\n%s", errMsg)
	}
	b, _ := os.ReadFile(logPath)
	if !strings.Contains(string(b), "config set coi-abc12345-1 security.protection.delete=true") {
		t.Errorf("protection not applied; calls:\n%s", b)
	}
}
