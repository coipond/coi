package cli

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// incusFailCase is a fakeIncusCases line making the fake incus fail the call
// matching pattern with message. ClassifyIncusErr maps "Failed to connect to
// Incus" to ErrIncusUnavailable (exit 3) and "Instance not found" to
// ErrContainerNotFound (exit 4); "Project not found" and "Image not found"
// carry no sentinel, so those failures keep exiting 1.
func incusFailCase(pattern, message string) string {
	return `  *"` + pattern + `"*) echo "Error: ` + message + `" >&2; exit 1 ;;
`
}

func TestImagePublish_ExitCodes(t *testing.T) {
	tests := []struct {
		name    string
		cases   string
		want    int
		wantErr string
	}{
		{"published exits 0", `  *"publish "*) echo "fingerprint: abc123" ;;`, 0, ""},
		{"daemon down exits 3", incusFailCase("publish ", "Failed to connect to Incus"), 3, "Failed to connect to Incus"},
		{"missing container exits 4", incusFailCase("publish ", "Instance not found"), 4, "Instance not found"},
		{"refused query exits 1", incusFailCase("publish ", "Project not found"), 1, "Project not found"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			setupProfilesHome(t, nil, "")
			fakeIncusCases(t, "pub-c", "", "", tt.cases)
			var err error
			captureOutput(t, &os.Stdout, func() {
				err = executeArgs(t, "image", "publish", "pub-c", "pub-alias")
			})
			if got := ExitCodeFor(err); got != tt.want {
				t.Fatalf("exit code = %d (err %v), want %d", got, err, tt.want)
			}
			if tt.wantErr != "" && (!strings.Contains(err.Error(), "failed to publish container") ||
				!strings.Contains(err.Error(), tt.wantErr)) {
				t.Errorf("err = %q, want the publish failure and %q", err, tt.wantErr)
			}
		})
	}
}

func TestImageDelete_ExitCodes(t *testing.T) {
	tests := []struct {
		name    string
		cases   string
		want    int
		wantErr string
	}{
		{"deleted exits 0", "", 0, ""},
		{"daemon down exits 3", incusFailCase("image delete", "Failed to connect to Incus"), 3, "Failed to connect to Incus"},
		{"missing image exits 1", incusFailCase("image delete", "Image not found"), 1, "Image not found"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			setupProfilesHome(t, nil, "")
			fakeIncusCases(t, "del-c", "", "", tt.cases)
			var err error
			captureOutput(t, &os.Stderr, func() {
				err = executeArgs(t, "image", "delete", "del-alias")
			})
			if got := ExitCodeFor(err); got != tt.want {
				t.Fatalf("exit code = %d (err %v), want %d", got, err, tt.want)
			}
			if tt.wantErr != "" && (!strings.Contains(err.Error(), "failed to delete image") ||
				!strings.Contains(err.Error(), tt.wantErr)) {
				t.Errorf("err = %q, want the delete failure and %q", err, tt.wantErr)
			}
		})
	}
}

func TestImageCleanup_ExitCodes(t *testing.T) {
	tests := []struct {
		name    string
		cases   string
		want    int
		wantErr string
	}{
		{"nothing to delete exits 0", imageListCase("cln-20250101-000000", "fp1"), 0, ""},
		{"daemon down exits 3", incusFailCase("image list", "Failed to connect to Incus"), 3, "Failed to connect to Incus"},
		{"refused query exits 1", incusFailCase("image list", "Project not found"), 1, "Project not found"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			setupProfilesHome(t, nil, "")
			fakeIncusCases(t, "cln-c", "", "", tt.cases)
			var err error
			captureOutput(t, &os.Stderr, func() {
				err = executeArgs(t, "image", "cleanup", "cln-", "--keep", "3")
			})
			if got := ExitCodeFor(err); got != tt.want {
				t.Fatalf("exit code = %d (err %v), want %d", got, err, tt.want)
			}
			if tt.wantErr != "" && (!strings.Contains(err.Error(), "cleanup failed") ||
				!strings.Contains(err.Error(), tt.wantErr)) {
				t.Errorf("err = %q, want the cleanup failure and %q", err, tt.wantErr)
			}
		})
	}
}

func TestImageInfo_ExitCodes(t *testing.T) {
	tests := []struct {
		name    string
		cases   string
		want    int
		wantErr string
	}{
		{"existing image exits 0", `  *"image info"*) echo "Public: false" ;;`, 0, ""},
		{"daemon down exits 3", incusFailCase("image info", "Failed to connect to Incus"), 3, "Failed to connect to Incus"},
		{"missing image exits 1", incusFailCase("image info", "Image not found"), 1, "Image not found"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			setupProfilesHome(t, nil, "")
			fakeIncusCases(t, "info-c", "", "", tt.cases)
			var err error
			captureOutput(t, &os.Stdout, func() {
				err = executeArgs(t, "image", "info", "info-alias")
			})
			if got := ExitCodeFor(err); got != tt.want {
				t.Fatalf("exit code = %d (err %v), want %d", got, err, tt.want)
			}
			if tt.wantErr != "" && (!strings.Contains(err.Error(), "failed to get image info") ||
				!strings.Contains(err.Error(), tt.wantErr)) {
				t.Errorf("err = %q, want the info failure and %q", err, tt.wantErr)
			}
		})
	}
}

// imageInfoJSONCases answers the JSON query of `coi image info --format json`
// with an image record, and fails `--format=json` on `image info` the way the
// incus client does: that command has no --format flag, so the old path that
// passed one could never work.
const imageInfoJSONCases = `  *"query /1.0/images/"*) echo '{"fingerprint":"abc","size":10}' ;;
  *"image info"*"--format=json"*) echo "Error: unknown flag: --format" >&2; exit 1 ;;
`

func TestImageInfo_JSON(t *testing.T) {
	for _, flags := range [][]string{{"--format", "json"}, {"--json"}} {
		t.Run(strings.Join(flags, " "), func(t *testing.T) {
			setupProfilesHome(t, nil, "")
			logPath := fakeIncusCases(t, "info-c", "", "", imageInfoJSONCases)
			var err error
			out := captureOutput(t, &os.Stdout, func() {
				err = executeArgs(t, append([]string{"image", "info", "info-alias"}, flags...)...)
			})
			if err != nil {
				t.Fatalf("coi image info %v = %v", flags, err)
			}
			var img map[string]any
			if json.Unmarshal([]byte(out), &img) != nil {
				t.Fatalf("stdout is not valid JSON: %q", out)
			}
			if img["fingerprint"] != "abc" {
				t.Errorf("fingerprint = %v, want abc", img["fingerprint"])
			}
			b, _ := os.ReadFile(logPath)
			if !strings.Contains(string(b), "query /1.0/images/info-alias?project=default") {
				t.Errorf("want the image API query scoped to the default project, calls:\n%s", b)
			}
		})
	}
}

func TestImageInfo_JSONUsesConfiguredProject(t *testing.T) {
	setupProfilesHome(t, nil, "[incus]\nproject = \"p1\"\n")
	logPath := fakeIncusCases(t, "info-c", "", "", imageInfoJSONCases)
	var err error
	captureOutput(t, &os.Stdout, func() {
		err = executeArgs(t, "image", "info", "info-alias", "--json")
	})
	if err != nil {
		t.Fatalf("coi image info --json = %v", err)
	}
	b, _ := os.ReadFile(logPath)
	if !strings.Contains(string(b), "query /1.0/images/info-alias?project=p1") {
		t.Errorf("want the query scoped to project p1, calls:\n%s", b)
	}
}

func TestImageInfo_UnknownAliasMatchesTextMode(t *testing.T) {
	cases := `  *"image info info-alias"*) echo "Error: Image not found" >&2; exit 1 ;;
  *"query /1.0/images/"*) echo "Error: Image not found" >&2; exit 1 ;;
`
	setupProfilesHome(t, nil, "")
	fakeIncusCases(t, "info-c", "", "", cases)
	var textErr, jsonErr error
	captureOutput(t, &os.Stdout, func() {
		textErr = executeArgs(t, "image", "info", "info-alias")
	})
	jsonOut := captureOutput(t, &os.Stdout, func() {
		jsonErr = executeArgs(t, "image", "info", "info-alias", "--format", "json")
	})
	if textErr == nil || jsonErr == nil {
		t.Fatalf("both modes must fail on an unknown alias: text %v, json %v", textErr, jsonErr)
	}
	if ExitCodeFor(textErr) != ExitCodeFor(jsonErr) {
		t.Errorf("exit codes differ: text %d, json %d", ExitCodeFor(textErr), ExitCodeFor(jsonErr))
	}
	if textErr.Error() != jsonErr.Error() {
		t.Errorf("errors differ:\ntext: %v\njson: %v", textErr, jsonErr)
	}
	if jsonOut != "" {
		t.Errorf("stdout must hold only JSON; on failure got: %q", jsonOut)
	}
}
