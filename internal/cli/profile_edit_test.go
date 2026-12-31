package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/coipond/coi/internal/config"
	"github.com/spf13/cobra"
)

// fakeEditor is a stand-in $EDITOR: it overwrites the file it is given as
// its argument (the profile's config.toml) with body and exits 0.
func fakeEditor(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "editor.sh")
	script := "#!/bin/sh\ncat > \"$1\" <<'COI_TEST_EOF'\n" + body + "COI_TEST_EOF\n"
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

// profile edit re-parses the saved file and must warn about a misspelled
// mount key. The struct decode cannot see these (the mount decoder collects
// unknown keys without failing), so the schema check the loader runs has to
// run here too — otherwise the typo only breaks the next coi command.
func TestProfileEdit_WarnsOnUnknownMountKeys(t *testing.T) {
	cases := []struct {
		name string
		body string
		want string // the schema report must name the typo this way
	}{
		{
			"nested typo", "[[mounts.defualt]]\nhost = \"/h\"\ncontainer = \"/c\"\n",
			"additional properties 'defualt' not allowed",
		},
		{
			"stray key", "[mounts]\nreadonlye = true\n",
			"additional properties 'readonlye' not allowed",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := diskProfile(t, filepath.Join(t.TempDir(), ".coi"), "mounttypo")
			t.Setenv("VISUAL", "")
			t.Setenv("EDITOR", fakeEditor(t, tc.body))
			a := &App{cfg: &config.Config{
				Profiles: map[string]config.ProfileConfig{"mounttypo": p},
			}}
			stderr := captureOutput(t, &os.Stderr, func() {
				if err := a.profileEditRunE(&cobra.Command{}, []string{"mounttypo"}); err != nil {
					t.Errorf("profileEditRunE: %v", err)
				}
			})
			if !strings.Contains(stderr, "Warning") || !strings.Contains(stderr, tc.want) {
				t.Errorf("want a warning containing %q, got %q", tc.want, stderr)
			}
		})
	}
}

// A clean save must not warn.
func TestProfileEdit_ValidFileNoWarning(t *testing.T) {
	p := diskProfile(t, filepath.Join(t.TempDir(), ".coi"), "clean")
	t.Setenv("VISUAL", "")
	t.Setenv("EDITOR", fakeEditor(t,
		"[[mounts]]\nhost = \"/h\"\ncontainer = \"/c\"\nreadonly = true\n"))
	a := &App{cfg: &config.Config{
		Profiles: map[string]config.ProfileConfig{"clean": p},
	}}
	stderr := captureOutput(t, &os.Stderr, func() {
		if err := a.profileEditRunE(&cobra.Command{}, []string{"clean"}); err != nil {
			t.Errorf("profileEditRunE: %v", err)
		}
	})
	if strings.Contains(stderr, "Warning") {
		t.Errorf("want no warning, got %q", stderr)
	}
}

// A relative [container.build] script is the documented form: only the
// loader resolves it against the profile directory, so Validate fails on
// it here. The schema check must name a mount typo anyway, so it runs
// before Validate; a Validate finding the schema shares (a bad network
// mode) must not hide the typo either.
func TestProfileEdit_SchemaCheckNamesTyposDespiteValidateFail(t *testing.T) {
	cases := []struct {
		name string
		body string
		want string
	}{
		{
			"relative script",
			"[container.build]\nscript = \"build.sh\"\n\n[[mounts.defualt]]\nhost = \"/h\"\ncontainer = \"/c\"\n",
			"additional properties 'defualt' not allowed",
		},
		{
			"bad network mode",
			"[network]\nmode = \"bogus\"\n\n[[mounts]]\nhost = \"/h\"\ncontainer = \"/c\"\nreadonlye = true\n",
			"additional properties 'readonlye' not allowed",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := diskProfile(t, filepath.Join(t.TempDir(), ".coi"), "relscript")
			if err := os.WriteFile(filepath.Join(filepath.Dir(p.Source), "build.sh"),
				[]byte("#!/bin/sh\n"), 0o755); err != nil {
				t.Fatal(err)
			}
			t.Setenv("VISUAL", "")
			t.Setenv("EDITOR", fakeEditor(t, tc.body))
			a := &App{cfg: &config.Config{
				Profiles: map[string]config.ProfileConfig{"relscript": p},
			}}
			stderr := captureOutput(t, &os.Stderr, func() {
				if err := a.profileEditRunE(&cobra.Command{}, []string{"relscript"}); err != nil {
					t.Errorf("profileEditRunE: %v", err)
				}
			})
			if !strings.Contains(stderr, tc.want) {
				t.Errorf("want a warning containing %q, got %q", tc.want, stderr)
			}
		})
	}
}

// A syntactically broken save, and one whose values the struct decode
// rejects (wrong types, an unusable mount shape), must warn: both stop
// before the schema check, so without this warning the bad value would
// edit clean and only break the next coi command.
func TestProfileEdit_WarnsOnInvalidTOML(t *testing.T) {
	bodies := []string{
		"[[mounts\n",       // syntax error
		"mounts = \"x\"\n", // not a mount shape at all
		"[[mounts]]\nhost = 3\ncontainer = \"/c\"\n", // mount host must be a string
		"[tool]\nname = 3\n",                         // tool name must be a string
	}
	for _, body := range bodies {
		p := diskProfile(t, filepath.Join(t.TempDir(), ".coi"), "broken")
		t.Setenv("VISUAL", "")
		t.Setenv("EDITOR", fakeEditor(t, body))
		a := &App{cfg: &config.Config{
			Profiles: map[string]config.ProfileConfig{"broken": p},
		}}
		stderr := captureOutput(t, &os.Stderr, func() {
			if err := a.profileEditRunE(&cobra.Command{}, []string{"broken"}); err != nil {
				t.Errorf("profileEditRunE: %v", err)
			}
		})
		if !strings.Contains(stderr, "contains invalid TOML") {
			t.Errorf("body %q: want an invalid-TOML warning, got %q", body, stderr)
		}
	}
}

// A problem both checks know (Validate and the schema) must warn once:
// two lines read as two problems. The context case is one only Validate
// knows (the file must exist), so the Validate warning stays load-bearing.
func TestProfileEdit_WarnsOncePerProblem(t *testing.T) {
	bodies := []string{
		"[network]\nmode = \"bogus\"\n",
		"[[mounts]]\nhost = \"/h\"\n", // no container path
		"context = \"nope.txt\"\n",
	}
	for _, body := range bodies {
		p := diskProfile(t, filepath.Join(t.TempDir(), ".coi"), "overlap")
		t.Setenv("VISUAL", "")
		t.Setenv("EDITOR", fakeEditor(t, body))
		a := &App{cfg: &config.Config{
			Profiles: map[string]config.ProfileConfig{"overlap": p},
		}}
		stderr := captureOutput(t, &os.Stderr, func() {
			if err := a.profileEditRunE(&cobra.Command{}, []string{"overlap"}); err != nil {
				t.Errorf("profileEditRunE: %v", err)
			}
		})
		if n := strings.Count(stderr, "Warning: profile validation failed"); n != 1 {
			t.Errorf("body %q: want exactly one validation warning, got %d: %q", body, n, stderr)
		}
	}
}
