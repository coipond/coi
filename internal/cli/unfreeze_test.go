package cli

import (
	"testing"
)

// Incus matches the `incus list` name argument as a case-insensitive regex:
// an unquoted prefix (c10 for c1) or metacharacter query (cX1 for c.1)
// matched another container, and an anchored query still listed a case
// variant (C1 for c1). getContainerStatus answers only for the exact name.
func TestGetContainerStatus_MatchesTheNameExactly(t *testing.T) {
	tests := []struct {
		name  string
		query string
		cases string
	}{
		{"prefix", "c1", `  *"list c1 --format csv -c s"*) echo Running ;;
`},
		{"metacharacter", "c.1", `  *"list c.1 --format csv -c s"*) echo Running ;;
`},
		{"case variant", "c1", `  *"list ^c1\$ --format=csv --columns=ns"*) echo C1,Running ;;
`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fakeIncusCases(t, tt.query, "", "", tt.cases)
			if _, err := getContainerStatus(tt.query); err == nil || err.Error() != "container not found" {
				t.Errorf("getContainerStatus(%q) error = %v, want \"container not found\"", tt.query, err)
			}
		})
	}
}

func TestGetContainerStatus_ExactNameIsFound(t *testing.T) {
	fakeIncusCases(t, "c1", "", "", `  *"list ^c1\$ --format=csv --columns=ns"*) echo c1,Frozen ;;
`)
	status, err := getContainerStatus("c1")
	if err != nil {
		t.Fatal(err)
	}
	if status != "Frozen" {
		t.Errorf("getContainerStatus(c1) = %q, want Frozen", status)
	}
}
