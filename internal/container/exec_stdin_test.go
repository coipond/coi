package container

import (
	"strings"
	"testing"
)

// A captured ExecCommand hands opts.Stdin to the incus exec; without it the
// command reads no input.
func TestExecCommandStdin(t *testing.T) {
	fakeIncusScript(t, "cat")

	out, err := NewManager("c1").ExecCommand("x", ExecCommandOptions{Capture: true, Stdin: strings.NewReader("in\n")})
	if err != nil || out != "in" {
		t.Errorf("with Stdin: (%q, %v), want (%q, nil)", out, err, "in")
	}
	out, err = NewManager("c1").ExecCommand("x", ExecCommandOptions{Capture: true})
	if err != nil || out != "" {
		t.Errorf("without Stdin: (%q, %v), want (\"\", nil)", out, err)
	}
}
