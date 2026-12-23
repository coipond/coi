package installer_test

import (
	"os"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// glueHarness runs a key-handling shell block (from the setup-incus action or
// lima-guest-setup.sh) with scripts/zabbly-apt-key.sh stubbed to exit with
// $KEY_RC, and sudo, apt-get, dpkg and the apt-update helper recorded in
// $SUDO_LOG. The sudo stub fails the Nth `apt-get install` (APT_INSTALL_FAIL_FIRST=1
// fails only the first one).
const glueHarness = `
	tmpdir=$(mktemp -d); trap 'rm -rf "$tmpdir"' EXIT
	export SUDO_LOG="$tmpdir/sudo.log"; : > "$SUDO_LOG"
	mkdir -p "$tmpdir/stubs" "$tmpdir/ws/scripts" "$tmpdir/ws/.github/scripts"
	printf '#!/bin/bash\nexit %d\n' "$KEY_RC" > "$tmpdir/ws/scripts/zabbly-apt-key.sh"
	printf '#!/bin/bash\necho "apt-update.sh" >> "$SUDO_LOG"\n' > "$tmpdir/ws/.github/scripts/apt-update.sh"
	printf '#!/bin/bash\necho "$*" >> "$SUDO_LOG"\nif [ "$1" = tee ]; then cat > /dev/null; fi\nif [ "$1" = apt-get ] && [ "$2" = install ]; then n=$(grep -c \"^apt-get install\" \"$SUDO_LOG\"); if [ \"${APT_INSTALL_FAIL_FIRST:-0}\" = 1 ] && [ \"$n\" = 1 ]; then exit 1; fi; fi\nexit 0\n' > "$tmpdir/stubs/sudo"
	printf '#!/bin/bash\necho amd64\n' > "$tmpdir/stubs/dpkg"
	printf '#!/bin/bash\nexit 0\n' > "$tmpdir/stubs/incus"
	chmod +x "$tmpdir/stubs/"*
	export PATH="$tmpdir/stubs:$PATH"
	export GITHUB_WORKSPACE="$tmpdir/ws" REPO_DIR="$tmpdir/ws" INCUS_CHANNEL="${CHANNEL:-stable}"
	cat > "$tmpdir/block.sh" <<'BLOCK'
%s
BLOCK
	set +e
	bash -eo pipefail "$tmpdir/block.sh" > "$tmpdir/out" 2>&1
	echo "===RC=$?==="
	echo "===OUT==="; cat "$tmpdir/out"
	echo "===SUDO==="; cat "$SUDO_LOG"
`

// actionRunStep returns the run script of the "Install Incus and nftables" step.
func actionRunStep(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(scriptPath(t, ".github/actions/setup-incus/action.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Runs struct {
			Steps []struct {
				Name string `yaml:"name"`
				Run  string `yaml:"run"`
			} `yaml:"steps"`
		} `yaml:"runs"`
	}
	if err := yaml.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	for _, st := range doc.Runs.Steps {
		if st.Name == "Install Incus and nftables" {
			return st.Run
		}
	}
	t.Fatal("step 'Install Incus and nftables' not found in action.yml")
	return ""
}

// limaIncusBlock returns the Incus part of lima-guest-setup.sh, from its
// "=== Incus" banner to the `incus version` line.
func limaIncusBlock(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(scriptPath(t, "scripts/lima-guest-setup.sh"))
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	i := strings.Index(s, `echo "=== Incus:`)
	j := strings.Index(s, "incus version ||")
	if i < 0 || j < i {
		t.Fatal("Incus block markers not found in lima-guest-setup.sh")
	}
	return s[i:j]
}

func TestZabblyKeyGlue(t *testing.T) {
	blocks := map[string]string{"action": actionRunStep(t), "lima": limaIncusBlock(t)}
	for name, block := range blocks {
		run := func(keyRC, channel string, failFirst bool) (out string, sources bool, installs int) {
			snippet := strings.Replace(glueHarness, "%s", block, 1)
			ff := "0"
			if failFirst {
				ff = "1"
			}
			out, _, _ = runBashSnippet(t, snippet, "KEY_RC="+keyRC, "APT_INSTALL_FAIL_FIRST="+ff, "CHANNEL="+channel)
			return out, strings.Contains(out, "\ntee /etc/apt") || strings.Contains(out, "cat <<SOURCES"),
				strings.Count(out, "apt-get install -y incus")
		}
		// Refused key: stop, nothing written, nothing installed.
		out, sources, installs := run("2", "stable", false)
		if strings.Contains(out, "===RC=0===") || sources || installs != 0 || !strings.Contains(out, "refused") {
			t.Errorf("%s refused key: want non-zero exit naming the refusal, no sources, no install\n%s", name, out)
		}
		// Any other exit (script missing, broken, ...) is not "unreachable": stop.
		for _, rc := range []string{"3", "126", "127"} {
			out, sources, installs = run(rc, "stable", false)
			if strings.Contains(out, "===RC=0===") || sources || installs != 0 || !strings.Contains(out, "exit "+rc) {
				t.Errorf("%s key rc %s: want non-zero exit naming the code, no sources, no install\n%s", name, rc, out)
			}
		}
		// Zabbly unreachable: no Zabbly sources, Ubuntu's package is installed.
		out, sources, installs = run("1", "stable", false)
		if !strings.Contains(out, "===RC=0===") || sources || installs != 1 || !strings.Contains(out, "unreachable") {
			t.Errorf("%s unreachable: want exit 0, no Zabbly sources, one install\n%s", name, out)
		}
		// Key ok: sources written, one install.
		out, sources, installs = run("0", "stable", false)
		if !strings.Contains(out, "===RC=0===") || !sources || installs != 1 || strings.Contains(out, "rm -f") {
			t.Errorf("%s key ok: want sources written and one install\n%s", name, out)
		}
		// Key ok, first install fails: Zabbly sources removed, Ubuntu's installed.
		out, _, installs = run("0", "stable", true)
		if !strings.Contains(out, "===RC=0===") || installs != 2 || !strings.Contains(out, "rm -f /etc/apt/sources.list.d/zabbly-incus-stable.sources") {
			t.Errorf("%s install fails: want sources removed and a second install\n%s", name, out)
		}
	}
	// The action keeps Ubuntu's package for the stable channel only.
	out, _, installs := func() (string, bool, int) {
		snippet := strings.Replace(glueHarness, "%s", blocks["action"], 1)
		o, _, _ := runBashSnippet(t, snippet, "KEY_RC=0", "APT_INSTALL_FAIL_FIRST=1", "CHANNEL=lts-7.0")
		return o, false, strings.Count(o, "apt-get install -y incus")
	}()
	if strings.Contains(out, "===RC=0===") || installs != 1 {
		t.Errorf("action, non-stable channel, install fails: want non-zero exit and no second install\n%s", out)
	}
}
