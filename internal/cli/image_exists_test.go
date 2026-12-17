package cli

import (
	"strings"
	"testing"
)

// emptyImageListCase is a fakeIncusCases case answering `incus image list`
// with no images.
const emptyImageListCase = `  *"image list"*) echo '[]' ;;
`

func TestImageExists_ExitCodes(t *testing.T) {
	// Each subtest checks its own alias: ImageExists caches positive answers
	// for the process's life, so a shared alias would leak "yes" into the
	// later cases.
	tests := []struct {
		name    string
		cases   func(alias string) string
		want    int
		wantErr string
	}{
		{"listed answers yes", func(a string) string { return imageListCase(a, "fp") }, 0, ""},
		{"unlisted answers no", func(string) string { return emptyImageListCase }, 1, ""},
		{"refused query exits 3", func(string) string { return incusRefused }, 3, "Project not found"},
		{"daemon down exits 3", func(string) string { return incusDown }, 3, "Failed to connect to Incus"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			alias := "exists-" + strings.ToLower(strings.ReplaceAll(tt.name, " ", "-"))
			setupProfilesHome(t, nil, "")
			fakeIncusCases(t, alias, "", "", tt.cases(alias))
			err := executeArgs(t, "image", "exists", alias)
			if got := ExitCodeFor(err); got != tt.want {
				t.Fatalf("exit code = %d (err %v), want %d", got, err, tt.want)
			}
			if tt.wantErr != "" && (!strings.Contains(err.Error(), "failed to check image") ||
				!strings.Contains(err.Error(), tt.wantErr)) {
				t.Errorf("err = %q, want the check failure and %q", err, tt.wantErr)
			}
		})
	}
}
