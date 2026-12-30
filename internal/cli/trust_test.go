package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/session"
)

// A project-config credential bundle is gated until `coi trust`, which prints
// the bundle and its host files; `coi untrust` re-arms the gate.
func TestTrust_PrintsAndApprovesProjectBundle(t *testing.T) {
	a, project := projectApp(t, "[container]\nimage = \"coi-default\"\n", "[[credentials]]\nbundle = \"ollama\"\n")
	home := os.Getenv("HOME")
	absWS, err := filepath.Abs(a.workspace)
	if err != nil {
		t.Fatal(err)
	}
	dropped := func() int {
		cc, err := ParseCredentialConfig(a.cfg)
		if err != nil {
			t.Fatal(err)
		}
		_, _, _, _, _, d, _, _ := session.FilterTrusted(nil, nil, cc, nil, absWS)
		return len(d)
	}
	if dropped() == 0 {
		t.Fatal("project bundle should be gated before trust")
	}

	out := captureOutput(t, &os.Stderr, func() {
		if err := a.runTrust(nil, nil); err != nil {
			t.Fatal(err)
		}
	})
	for _, want := range []string{
		`credential bundle "ollama" from`,
		project,
		filepath.Join(home, ".ollama", "id_ed25519"),
		"Trusted out-of-workspace mounts",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("trust output lacks %q:\n%s", want, out)
		}
	}

	reload(t, a)
	if dropped() != 0 {
		t.Errorf("bundle still gated after trust")
	}

	captureOutput(t, &os.Stderr, func() {
		if err := a.runUntrust(nil, nil); err != nil {
			t.Fatal(err)
		}
	})
	reload(t, a)
	if dropped() == 0 {
		t.Errorf("bundle not gated again after untrust")
	}
}

// A credential bundle declared by a project-scoped profile is gated and
// approved the same way as one in the project config.
func TestTrust_ApprovesProjectProfileBundle(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("COI_CONFIG", "")
	t.Setenv(session.TrustEnvVar, "")
	work := t.TempDir()
	t.Chdir(work)
	profDir := filepath.Join(work, ".coi", "profiles", "dev")
	if err := os.MkdirAll(profDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(profDir, "config.toml"), []byte("[[credentials]]\nbundle = \"ollama\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	if err := cfg.ApplyProfile("dev"); err != nil {
		t.Fatal(err)
	}
	a := &App{workspace: work, cfg: cfg}
	absWS, err := filepath.Abs(work)
	if err != nil {
		t.Fatal(err)
	}
	dropped := func() int {
		cc, err := ParseCredentialConfig(a.cfg)
		if err != nil {
			t.Fatal(err)
		}
		_, _, _, _, _, d, _, _ := session.FilterTrusted(nil, nil, cc, nil, absWS)
		return len(d)
	}
	if dropped() == 0 {
		t.Fatal("project-profile bundle should be gated before trust")
	}
	captureOutput(t, &os.Stderr, func() {
		if err := a.runTrust(nil, nil); err != nil {
			t.Fatal(err)
		}
	})
	if dropped() != 0 {
		t.Errorf("project-profile bundle still gated after trust")
	}
}

// showCredentialBundles prints nothing for a trusted bundle or an ad-hoc entry.
func TestShowCredentialBundles_SkipsTrustedAndAdHoc(t *testing.T) {
	var b strings.Builder
	showCredentialBundles(&b, []session.CredentialEntry{
		{HostPath: "/home/u/.ollama/id_ed25519", ContainerPath: ".ollama/id_ed25519", BundleName: "ollama"},
		{HostPath: "/home/u/.aws/credentials", ContainerPath: "/home/code/.aws/credentials", Untrusted: true, SourcePath: "/ws/.coi/config.toml"},
	})
	if b.String() != "" {
		t.Errorf("showCredentialBundles printed for a trusted bundle or ad-hoc entry: %q", b.String())
	}
}

// Each (source, bundle) group prints all of its files under its own heading,
// in config order: a second bundle in the same source and the same bundle from
// a second source never merge into one heading.
func TestShowCredentialBundles_PrintsEveryFileOfEveryGroup(t *testing.T) {
	srcA := "/ws/.coi/config.toml"
	srcB := "/ws/.coi/profiles/dev/config.toml"
	var b strings.Builder
	showCredentialBundles(&b, []session.CredentialEntry{
		{BundleName: "codex", HostPath: "/home/u/.codex/auth.json", ContainerPath: ".codex/auth.json", Untrusted: true, SourcePath: srcA},
		{BundleName: "codex", HostPath: "/home/u/.codex/config.toml", ContainerPath: ".codex/config.toml", Untrusted: true, SourcePath: srcA},
		{BundleName: "pi", HostPath: "/home/u/.pi/agent/auth.json", ContainerPath: ".pi/agent/auth.json", Untrusted: true, SourcePath: srcA},
		{BundleName: "codex", HostPath: "/home/u/.codex/auth.json", ContainerPath: ".codex/auth.json", Untrusted: true, SourcePath: srcB},
	})
	want := "credential bundle \"codex\" from \"" + srcA + "\", copied into the container once approved:\n" +
		"  \"/home/u/.codex/auth.json\"\n" +
		"  \"/home/u/.codex/config.toml\"\n" +
		"credential bundle \"pi\" from \"" + srcA + "\", copied into the container once approved:\n" +
		"  \"/home/u/.pi/agent/auth.json\"\n" +
		"credential bundle \"codex\" from \"" + srcB + "\", copied into the container once approved:\n" +
		"  \"/home/u/.codex/auth.json\"\n"
	if b.String() != want {
		t.Errorf("showCredentialBundles output:\n%s\nwant:\n%s", b.String(), want)
	}
}

func TestTrust_NothingToTrust(t *testing.T) {
	a, _ := projectApp(t, "[container]\nimage = \"coi-default\"\n", "[container]\nimage = \"coi-default\"\n")
	out := captureOutput(t, &os.Stderr, func() {
		if err := a.runTrust(nil, nil); err != nil {
			t.Fatal(err)
		}
	})
	if !strings.Contains(out, "Nothing to trust") || !strings.Contains(out, "no credential or port entries") {
		t.Errorf("nothing-to-trust output = %q", out)
	}
}
