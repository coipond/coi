package container

import (
	"fmt"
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
