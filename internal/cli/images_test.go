package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/coipond/coi/internal/flock"
	"github.com/coipond/coi/internal/session"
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

// A publish whose container could not be deleted is not reported as a failed
// publish: the image exists.
func TestImagePublish_DeleteFails(t *testing.T) {
	setupProfilesHome(t, nil, "")
	fakeIncusCases(t, "pub-c", "", "", `  *"publish "*) echo "fingerprint: abc123" ;;
`+incusFailCase("delete pub-c", "Instance has delete protection enabled"))
	err := executeArgs(t, "image", "publish", "pub-c", "pub-alias")
	if got := ExitCodeFor(err); got != 1 {
		t.Fatalf("exit code = %d (err %v), want 1", got, err)
	}
	if !strings.HasPrefix(err.Error(), "image pub-alias was published (fingerprint abc123), but container pub-c was not deleted") {
		t.Errorf("err = %q, want it to start with the published image", err)
	}
}

// A publish that finds the container's publish lock held (another coi is
// publishing, deleting or restarting it) refuses before any container work:
// exit 1, the error names the container, and nothing is stopped, published or
// deleted.
func TestImagePublish_BusyLockRefuses(t *testing.T) {
	setupProfilesHome(t, nil, "")
	logPath := fakeIncusCases(t, "pub-c", "", "RUNNING", `  *"publish "*) echo "fingerprint: abc123" ;;`)
	release, err := session.TryLockForPublish("pub-c")
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	err = executeArgs(t, "image", "publish", "pub-c", "pub-alias")
	if got := ExitCodeFor(err); got != 1 {
		t.Fatalf("exit = %d (err %v), want 1", got, err)
	}
	if !strings.Contains(err.Error(), "pub-c") {
		t.Errorf("err = %q, want it to name the container", err)
	}
	b, _ := os.ReadFile(logPath)
	for _, verb := range []string{"stop ", "publish ", "delete "} {
		if strings.Contains(string(b), verb) {
			t.Errorf("a refused publish must not run %q; calls:\n%s", verb, b)
		}
	}
}

// A publish lock that cannot be opened for a reason other than busy (a
// directory at its path) fails the publish too, before any container work.
func TestImagePublish_UnopenableLockRefuses(t *testing.T) {
	setupProfilesHome(t, nil, "")
	logPath := fakeIncusCases(t, "pub-c", "", "RUNNING", `  *"publish "*) echo "fingerprint: abc123" ;;`)
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(home, ".coi", "locks", "pub-c.publish.lock"), 0o700); err != nil {
		t.Fatal(err)
	}
	err = executeArgs(t, "image", "publish", "pub-c", "pub-alias")
	if got := ExitCodeFor(err); got != 1 {
		t.Fatalf("exit = %d (err %v), want 1", got, err)
	}
	b, _ := os.ReadFile(logPath)
	for _, verb := range []string{"stop ", "publish ", "delete "} {
		if strings.Contains(string(b), verb) {
			t.Errorf("a refused publish must not run %q; calls:\n%s", verb, b)
		}
	}
}

// The publish holds the container's publish lock across its own publish and
// delete, so a concurrent Cleanup or clean leaves the container to it; the lock
// is free once the command returns.
func TestImagePublish_HoldsLockDuringPublishAndDelete(t *testing.T) {
	setupProfilesHome(t, nil, "")
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	lockPath := filepath.Join(home, ".coi", "locks", "pub-c.publish.lock")
	cases := `  *"publish "*) flock -n ` + lockPath + ` true && echo FREE > $d/pubstate || echo HELD > $d/pubstate; echo "fingerprint: abc123" ;;
  *"delete pub-c"*) flock -n ` + lockPath + ` true && echo FREE > $d/delstate || echo HELD > $d/delstate ;;
`
	logPath := fakeIncusCases(t, "pub-c", "", "RUNNING", cases)
	fakeDir := filepath.Dir(logPath)
	if err := executeArgs(t, "image", "publish", "pub-c", "pub-alias"); err != nil {
		t.Fatalf("publish: %v", err)
	}
	for _, f := range []string{"pubstate", "delstate"} {
		b, err := os.ReadFile(filepath.Join(fakeDir, f))
		if err != nil {
			t.Fatalf("%s not written (its arm did not run?): %v", f, err)
		}
		if strings.TrimSpace(string(b)) != "HELD" {
			t.Errorf("%s during publish = %q, want HELD", f, strings.TrimSpace(string(b)))
		}
	}
	if lf, err := flock.TryLock(lockPath); err != nil {
		t.Errorf("publish lock still held after the command: %v", err)
	} else {
		lf.Close()
	}
}

// A publish that fails still releases the lock (it is deferred), so a later
// operation is not blocked behind a failed publish.
func TestImagePublish_FailureReleasesLock(t *testing.T) {
	setupProfilesHome(t, nil, "")
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	lockPath := filepath.Join(home, ".coi", "locks", "pub-c.publish.lock")
	fakeIncusCases(t, "pub-c", "", "RUNNING", incusFailCase("publish ", "Project not found"))
	if got := ExitCodeFor(executeArgs(t, "image", "publish", "pub-c", "pub-alias")); got == 0 {
		t.Fatalf("publish should have failed")
	}
	if lf, err := flock.TryLock(lockPath); err != nil {
		t.Errorf("publish lock still held after a failed publish: %v", err)
	} else {
		lf.Close()
	}
}

// `incus publish` also accepts <container>/<snapshot>: the publish must
// reach Incus with such a name (the lock guards the container part, so the
// name never enters the lock path).
func TestImagePublish_SnapshotNameReachesPublish(t *testing.T) {
	setupProfilesHome(t, nil, "")
	logPath := fakeIncusCases(t, "box", "", "STOPPED", `  *"publish "*) echo "fingerprint: abc123" ;;`)
	if err := executeArgs(t, "image", "publish", "box/snap0", "snap-alias"); err != nil {
		t.Fatalf("publish: %v", err)
	}
	b, _ := os.ReadFile(logPath)
	if !strings.Contains(string(b), "publish box/snap0") {
		t.Errorf("the snapshot publish did not run; calls:\n%s", b)
	}
}

// The snapshot's lock is its container's lock: a publish holding the lock for
// box refuses a publish of box/snap0 (and the other way round), because
// deleting the container would delete the snapshot mid-publish.
func TestImagePublish_SnapshotNameUsesContainerLock(t *testing.T) {
	setupProfilesHome(t, nil, "")
	logPath := fakeIncusCases(t, "box", "", "STOPPED", `  *"publish "*) echo "fingerprint: abc123" ;;`)
	release, err := session.TryLockForPublish("box")
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	err = executeArgs(t, "image", "publish", "box/snap0", "snap-alias")
	if got := ExitCodeFor(err); got != 1 {
		t.Fatalf("exit = %d (err %v), want 1: the container lock guards the snapshot", got, err)
	}
	b, _ := os.ReadFile(logPath)
	if strings.Contains(string(b), "publish ") {
		t.Errorf("a refused publish must not run; calls:\n%s", b)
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

// imageInfoJSONCases answers like the Incus API: `image list` maps info-alias
// to abc123 and proj-alias to def456, only those two fingerprints have a
// record, and any other name gets the endpoint's own not-found error —
// `/1.0/images/<x>` takes a fingerprint, never an alias. It also fails
// `--format=json` on `image info` the way the incus client does: that command
// has no --format flag.
const imageInfoJSONCases = `  *"image list --format=json"*) echo '[{"fingerprint":"abc123","aliases":[{"name":"info-alias"}]},{"fingerprint":"def456","aliases":[{"name":"proj-alias"}]}]' ;;
  *"query /1.0/images/abc123"*) echo '{"fingerprint":"abc123","size":10}' ;;
  *"query /1.0/images/def456"*) echo '{"fingerprint":"def456","size":11}' ;;
  *"query /1.0/images/"*) n=$(echo "$*" | sed -n 's|.*query /1.0/images/\([^?]*\)?.*|\1|p'); echo "Error: Image \"$n\" not found" >&2; exit 1 ;;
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
			if img["fingerprint"] != "abc123" {
				t.Errorf("fingerprint = %v, want abc123", img["fingerprint"])
			}
			b, _ := os.ReadFile(logPath)
			if !strings.Contains(string(b), "query /1.0/images/abc123?project=default") {
				t.Errorf("want the alias resolved to its fingerprint, calls:\n%s", b)
			}
		})
	}
}

func TestImageInfo_JSONFingerprint(t *testing.T) {
	setupProfilesHome(t, nil, "")
	fakeIncusCases(t, "info-c", "", "", imageInfoJSONCases)
	var err error
	out := captureOutput(t, &os.Stdout, func() {
		err = executeArgs(t, "image", "info", "abc123", "--json")
	})
	if err != nil {
		t.Fatalf("coi image info by fingerprint = %v", err)
	}
	var img map[string]any
	if json.Unmarshal([]byte(out), &img) != nil {
		t.Fatalf("stdout is not valid JSON: %q", out)
	}
}

func TestImageInfo_JSONUsesConfiguredProject(t *testing.T) {
	setupProfilesHome(t, nil, "[incus]\nproject = \"p1\"\n")
	logPath := fakeIncusCases(t, "info-c", "", "", imageInfoJSONCases)
	var err error
	captureOutput(t, &os.Stdout, func() {
		err = executeArgs(t, "image", "info", "proj-alias", "--json")
	})
	if err != nil {
		t.Fatalf("coi image info --json = %v", err)
	}
	b, _ := os.ReadFile(logPath)
	if !strings.Contains(string(b), "--project p1 image list --format=json") {
		t.Errorf("want the alias lookup scoped to project p1, calls:\n%s", b)
	}
	if !strings.Contains(string(b), "query /1.0/images/def456?project=p1") {
		t.Errorf("want the query scoped to project p1, calls:\n%s", b)
	}
}

func TestImageInfo_JSONEscapesRef(t *testing.T) {
	setupProfilesHome(t, nil, "")
	logPath := fakeIncusCases(t, "info-c", "", "", imageInfoJSONCases)
	var err error
	captureOutput(t, &os.Stdout, func() {
		err = executeArgs(t, "image", "info", "x?y", "--json")
	})
	if err == nil {
		t.Fatal("an unknown name must fail")
	}
	b, _ := os.ReadFile(logPath)
	if !strings.Contains(string(b), "query /1.0/images/x%3Fy?project=default") {
		t.Errorf("want the name escaped in the query path, calls:\n%s", b)
	}
}

func TestImageInfo_UnknownAliasMatchesTextMode(t *testing.T) {
	cases := `  *"image info gone-alias"*) echo "Error: Image \"gone-alias\" not found" >&2; exit 1 ;;
` + imageInfoJSONCases
	setupProfilesHome(t, nil, "")
	fakeIncusCases(t, "info-c", "", "", cases)
	var textErr, jsonErr error
	captureOutput(t, &os.Stdout, func() {
		textErr = executeArgs(t, "image", "info", "gone-alias")
	})
	jsonOut := captureOutput(t, &os.Stdout, func() {
		jsonErr = executeArgs(t, "image", "info", "gone-alias", "--format", "json")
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
