package health

import (
	"fmt"
	"testing"
)

// The session-not-reloaded warning must name newgrp first: it activates the
// group everywhere, while a new login session does not in a hand-made Lima or
// Colima VM (the SSH connection is reused).
func TestPermissionsGroupNotReloadedMsgNamesNewgrpFirst(t *testing.T) {
	want := "User 'u' is in incus-admin group but session not reloaded — run newgrp incus-admin, or log out and back in"
	if got := fmt.Sprintf(permissionsGroupNotReloadedMsgFmt, "u"); got != want {
		t.Errorf("message = %q, want %q", got, want)
	}
}
