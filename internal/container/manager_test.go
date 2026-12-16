package container

import (
	"fmt"
	"testing"
)

// TestManagerExists_QuotesTheNameForTheListFilter pins the filter sent to
// `incus list`, which treats its name argument as a regex: an unquoted name
// with metacharacters (a dot is legal in an Incus name) matches other
// containers. The fake answers only the exact filter it is given, so an
// unquoted name gets no answer and Exists reports false.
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
			want := "list " + tt.wantFilter + " --format=csv --columns=n"
			if calls := incusCalls(t, log); len(calls) != 1 || calls[0] != want {
				t.Errorf("incus calls = %q, want [%q]", calls, want)
			}
		})
	}
}
