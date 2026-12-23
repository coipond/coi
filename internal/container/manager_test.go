package container

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"testing"
)

// TestManagerExists_QuotesTheNameForTheListFilter pins the filter sent to
// `incus list`, which treats its name argument as a regex: a query with
// metacharacters (the name is free input to `coi container exists`) would
// otherwise match other containers. The fake answers only the exact filter it
// is given, so an unquoted query gets no answer and Exists reports false.
func TestManagerExists_QuotesTheNameForTheListFilter(t *testing.T) {
	tests := []struct {
		name       string
		wantFilter string
	}{
		{"c1", "^c1$"},
		{"coi-a.b", `^coi-a\.b$`},
		{"c.*", `^c\.\*$`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			log := fakeIncusScript(t, fmt.Sprintf(
				"for a in \"$@\"; do if [ \"$a\" = '%s' ]; then echo '%s'; fi; done",
				tt.wantFilter, tt.name))
			exists, err := NewManager(tt.name).Exists()
			if err != nil {
				t.Fatalf("Exists() error = %v", err)
			}
			if !exists {
				t.Errorf("Exists() = false, want true")
			}
			want := "list " + tt.wantFilter + " --format=csv --columns=ns"
			if calls := incusCalls(t, log); len(calls) != 1 || calls[0] != want {
				t.Errorf("incus calls = %q, want [%q]", calls, want)
			}
		})
	}
}

// TestManagerExists_ComparesTheListedName: Incus matches the list filter
// case-insensitively, so `^c1$` also lists `C1`; Exists answers yes only when
// a listed name equals the queried one.
func TestManagerExists_ComparesTheListedName(t *testing.T) {
	log := fakeIncusScript(t, "echo C1")
	exists, err := NewManager("c1").Exists()
	if err != nil {
		t.Fatalf("Exists() error = %v", err)
	}
	if exists {
		t.Errorf("Exists() = true while Incus listed only C1, want false")
	}
	want := "list ^c1$ --format=csv --columns=ns"
	if calls := incusCalls(t, log); len(calls) != 1 || calls[0] != want {
		t.Errorf("incus calls = %q, want [%q]", calls, want)
	}
}

// The streaming incus calls behind Stop and Delete classify a recognized
// failure with a sentinel while the error keeps its exit-status text, so the
// CLI can map it to exit 3 or 4 without its message changing.
func TestStopDelete_ClassifyIncusFailures(t *testing.T) {
	tests := []struct {
		name     string
		stderr   string
		sentinel error
	}{
		{"daemon down", "Error: The incus daemon doesn't appear to be started (socket path: /x)", ErrIncusUnavailable},
		{"missing container", "Error: Not found: Instance not found", ErrContainerNotFound},
		{"other refusal", "Error: Project not found", nil},
	}
	ops := []struct {
		name string
		call func(*Manager, bool) error
	}{
		{"Stop", func(m *Manager, force bool) error { return m.Stop(force) }},
		{"Delete", func(m *Manager, force bool) error { return m.Delete(force) }},
	}
	for _, op := range ops {
		for _, force := range []bool{false, true} {
			for _, tt := range tests {
				t.Run(op.name+" force="+strconv.FormatBool(force)+" "+tt.name, func(t *testing.T) {
					fakeIncusScript(t, "echo "+strconv.Quote(tt.stderr)+" >&2; exit 1")
					err := op.call(NewManager("c1"), force)
					if err == nil {
						t.Fatal("want an error")
					}
					if tt.sentinel != nil && !errors.Is(err, tt.sentinel) {
						t.Errorf("errors.Is(%v, %v) = false", err, tt.sentinel)
					}
					if tt.sentinel == nil &&
						(errors.Is(err, ErrIncusUnavailable) || errors.Is(err, ErrContainerNotFound)) {
						t.Errorf("unrecognized failure must carry no sentinel: %v", err)
					}
					if !strings.Contains(err.Error(), "exit status 1") {
						t.Errorf("error text = %q, want it to keep the exit status", err)
					}
				})
			}
		}
	}
}

// ExecArgsStreamed returns a copy of the command's stderr while it streams
// to the terminal, so the CLI can read an exit 1 without asking Incus again;
// the error keeps the bare exit-status text.
func TestExecArgsStreamed_CopiesStreamedStderr(t *testing.T) {
	fakeIncusScript(t, `echo to-stdout; echo "Error: bad thing" >&2; exit 1`)
	stderr, err := NewManager("c1").ExecArgsStreamed([]string{"true"}, ExecCommandOptions{})
	if err == nil || err.Error() != "exit status 1" {
		t.Errorf("err = %v, want the bare exit status", err)
	}
	if !strings.Contains(stderr, "Error: bad thing") {
		t.Errorf("stderr = %q, want the client's message", stderr)
	}

	fakeIncusScript(t, `exit 0`)
	stderr, err = NewManager("c1").ExecArgsStreamed([]string{"true"}, ExecCommandOptions{})
	if err != nil || stderr != "" {
		t.Errorf("success: stderr = %q, err = %v, want empty and nil", stderr, err)
	}
}
