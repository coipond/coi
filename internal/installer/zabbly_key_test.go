package installer_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

const zabblyFingerprint = "4EFC590696CB15B87C73A3AD82CC8797C838DCFD"

// zabbly key fixtures under testdata/: the real Zabbly key (public), a
// throwaway ed25519 key, and both concatenated.
func fixturePath(t *testing.T, name string) string {
	t.Helper()
	p, err := filepath.Abs(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(p); err != nil {
		t.Fatalf("fixture %s: %v", name, err)
	}
	return p
}

func scriptPath(t *testing.T, rel string) string {
	t.Helper()
	p, err := filepath.Abs(filepath.Join("..", "..", rel))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(p); err != nil {
		t.Fatalf("%s: %v", rel, err)
	}
	return p
}

// stubsSnippet builds, in $tmpdir, a curl stub (copies $CURL_FIXTURE to the -o
// path; "fail" makes it exit 22) and a recording sudo shim that runs `install`
// and `mkdir` against $ROOT (a fake /) and captures `tee` into $SOURCES_OUT.
var stubsSnippet = strings.Replace(stubsSnippetTmpl, "%s", policyZabbly, 1)

const stubsSnippetTmpl = `
	tmpdir=$(mktemp -d); trap 'rm -rf "$tmpdir"' EXIT
	export ROOT="$tmpdir/root"; mkdir -p "$ROOT"
	export SUDO_LOG="$tmpdir/sudo.log"; : > "$SUDO_LOG"
	export SOURCES_OUT="$tmpdir/sources.out"; : > "$SOURCES_OUT"
	export CURL_LOG="$tmpdir/curl.log"; : > "$CURL_LOG"
	mkdir "$tmpdir/stubs"
	cat > "$tmpdir/stubs/curl" <<'STUB'
#!/bin/bash
echo "$*" >> "$CURL_LOG"
out=""
while [ $# -gt 0 ]; do case "$1" in -o) out="$2"; shift ;; esac; shift; done
[ "$CURL_FIXTURE" = fail ] && exit 22
cp "$CURL_FIXTURE" "$out"
STUB
	cat > "$tmpdir/stubs/sudo" <<'STUB'
#!/bin/bash
echo "$*" >> "$SUDO_LOG"
case "$1" in
  tee)     cat > "$SOURCES_OUT" ;;
  mkdir)   mkdir -p "$ROOT$3" 2>/dev/null || true ;;
  install) mkdir -p "$ROOT$(dirname "$5")"; cp "$4" "$ROOT$5" ;;
  *)       : ;;
esac
exit 0
STUB
	printf '#!/bin/bash\necho amd64\n' > "$tmpdir/stubs/dpkg"
	cat > "$tmpdir/policy.default" <<'POLICY'
%s
POLICY
	export APT_POLICY_FILE="$tmpdir/policy.default"
	printf '#!/bin/bash\ncat "$APT_POLICY_FILE"\n' > "$tmpdir/stubs/apt-cache"
	chmod +x "$tmpdir/stubs/"*
	export PATH="$tmpdir/stubs:$PATH"
`

const reportSnippet = `
	echo "===KEY==="; [ -e "$ROOT/etc/apt/keyrings/zabbly.asc" ] && echo present || echo absent
	echo "===SOURCESFILE==="; [ -s "$SOURCES_OUT" ] && echo present || echo absent
	echo "===SUDO==="; cat "$SUDO_LOG"
	echo "===CURL==="; cat "$CURL_LOG"
`

type keyCase struct {
	name    string
	fixture string // testdata file, or "fail", or "@empty", "@garbage"
	wantOK  bool
	wantMsg []string
}

var keyCases = []keyCase{
	{name: "right key", fixture: "zabbly-key.asc", wantOK: true},
	{name: "wrong key", fixture: "other-key.asc", wantMsg: []string{zabblyFingerprint, "6137B6B49C7C46413735C77D764F4626D2323F3E"}},
	{name: "extra key", fixture: "two-keys.asc", wantMsg: []string{zabblyFingerprint, "2 primary keys"}},
	{name: "empty file", fixture: "@empty", wantMsg: []string{zabblyFingerprint, "no key"}},
	{name: "not a key", fixture: "@garbage", wantMsg: []string{zabblyFingerprint, "no key"}},
	{name: "download fails", fixture: "fail"},
}

func (c keyCase) fixtureSnippet(t *testing.T) string {
	switch c.fixture {
	case "fail":
		return `export CURL_FIXTURE=fail`
	case "@empty":
		return `: > "$tmpdir/fx"; export CURL_FIXTURE="$tmpdir/fx"`
	case "@garbage":
		return `echo "this is not a pgp key" > "$tmpdir/fx"; export CURL_FIXTURE="$tmpdir/fx"`
	}
	return `export CURL_FIXTURE="` + fixturePath(t, c.fixture) + `"`
}

func checkKeyOutcome(t *testing.T, c keyCase, out, stderr string, rc bool) {
	t.Helper()
	if !strings.Contains(out, "--proto =https") || !strings.Contains(out, "--tlsv1.2") {
		t.Errorf("%s: curl must be called with --proto =https --tlsv1.2\nout:\n%s", c.name, out)
	}
	if !strings.Contains(out, "--max-filesize 1048576") {
		t.Errorf("%s: curl must cap the key size with --max-filesize 1048576\nout:\n%s", c.name, out)
	}
	keyPresent := strings.Contains(out, "===KEY===\npresent")
	srcPresent := strings.Contains(out, "===SOURCESFILE===\npresent")
	if c.wantOK {
		if !rc || !keyPresent {
			t.Fatalf("%s: want key installed, rc ok=%v\nout:\n%s\nerr:\n%s", c.name, rc, out, stderr)
		}
		return
	}
	if rc {
		t.Errorf("%s: want refusal (non-zero), got success\nout:\n%s", c.name, out)
	}
	if keyPresent {
		t.Errorf("%s: key must not be installed\nout:\n%s", c.name, out)
	}
	if srcPresent {
		t.Errorf("%s: sources file must not be written\nout:\n%s", c.name, out)
	}
	if strings.Contains(out, "apt-get install -y incus") || strings.Contains(out, "apt-get update") {
		t.Errorf("%s: apt must not run\nout:\n%s", c.name, out)
	}
	if strings.Contains(out, "install -m 0644") || strings.Contains(out, "mkdir -p /etc/apt") {
		t.Errorf("%s: nothing may be written under /etc/apt\nout:\n%s", c.name, out)
	}
	for _, m := range c.wantMsg {
		if !strings.Contains(out+stderr, m) {
			t.Errorf("%s: message missing %q\nout:\n%s\nerr:\n%s", c.name, m, out, stderr)
		}
	}
}

func TestInstallSh_FetchZabbly_PinnedFingerprint(t *testing.T) {
	script := installShPath(t)
	for _, c := range keyCases {
		t.Run(c.name, func(t *testing.T) {
			snippet := stubsSnippet + c.fixtureSnippet(t) + `
				export NONINTERACTIVE=1
				source <(sed '/^main "\$@"/d; /^trap error_handler ERR/d' "` + script + `")
				set +e
				install_incus_zabbly
				rc=$?
				echo "===RC=$rc==="
				echo "===SOURCES==="; cat "$SOURCES_OUT"
			` + reportSnippet
			out, stderr, _ := runBashSnippet(t, snippet)
			checkKeyOutcome(t, c, out, stderr, strings.Contains(out, "===RC=0==="))
			if c.wantOK {
				if !strings.Contains(out, "URIs: https://pkgs.zabbly.com/incus/stable") ||
					!strings.Contains(out, "apt-get install -y incus") {
					t.Errorf("right key: sources/apt not done\nout:\n%s", out)
				}
			}
		})
	}
}

func TestZabblyAptKeyScript_PinnedFingerprint(t *testing.T) {
	script := scriptPath(t, "scripts/zabbly-apt-key.sh")
	for _, c := range keyCases {
		t.Run(c.name, func(t *testing.T) {
			snippet := stubsSnippet + c.fixtureSnippet(t) + `
				set +e
				bash "` + script + `" /etc/apt/keyrings/zabbly.asc
				rc=$?
				echo "===RC=$rc==="
			` + reportSnippet
			out, stderr, _ := runBashSnippet(t, snippet)
			ok := strings.Contains(out, "===RC=0===")
			checkKeyOutcome(t, c, out, stderr, ok)
			wantRC := "2" // a refused key
			if c.fixture == "fail" {
				wantRC = "1" // the key could not be downloaded
			}
			if !c.wantOK && !strings.Contains(out, "===RC="+wantRC+"===") {
				t.Errorf("want exit %s (2 = key refused, 1 = download failed)\nout:\n%s", wantRC, out)
			}
		})
	}
}

// Without gpg the script refuses (it cannot read a fingerprint) and writes nothing.
func TestZabblyAptKeyScript_GpgMissingRefuses(t *testing.T) {
	script := scriptPath(t, "scripts/zabbly-apt-key.sh")
	snippet := stubsSnippet + `export CURL_FIXTURE="` + fixturePath(t, "zabbly-key.asc") + `"
		mkdir "$tmpdir/bin"
		for t in bash mktemp mkdir tr grep awk dirname rm cat env; do ln -s "$(command -v $t)" "$tmpdir/bin/$t"; done
		cp "$tmpdir/stubs/"* "$tmpdir/bin/"
		set +e
		PATH="$tmpdir/bin" bash "` + script + `" /etc/apt/keyrings/zabbly.asc
		echo "===RC=$?==="
	` + reportSnippet
	out, stderr, _ := runBashSnippet(t, snippet)
	if !strings.Contains(out, "===RC=1===") || !strings.Contains(stderr, "gpg is missing") {
		t.Errorf("want exit 1 and 'gpg is missing'\nout:\n%s\nerr:\n%s", out, stderr)
	}
	if strings.Contains(out, "===KEY===\npresent") {
		t.Errorf("no key may be installed\n%s", out)
	}
}

// install.sh with gpg missing on apt installs gnupg first, then checks the key.
func TestInstallSh_FetchZabbly_InstallsGnupgWhenGpgMissing(t *testing.T) {
	script := installShPath(t)
	snippet := stubsSnippet + `export CURL_FIXTURE="` + fixturePath(t, "zabbly-key.asc") + `"
		export NONINTERACTIVE=1
		source <(sed '/^main "\$@"/d; /^trap error_handler ERR/d' "` + script + `")
		PKG_MANAGER=apt
		command() { if [ "$1" = -v ] && [ "$2" = gpg ]; then return 1; fi; builtin command "$@"; }
		set +e
		install_incus_zabbly
		echo "===RC=$?==="
	` + reportSnippet
	out, stderr, _ := runBashSnippet(t, snippet)
	if !strings.Contains(out, "===RC=0===") {
		t.Fatalf("want success\nout:\n%s\nerr:\n%s", out, stderr)
	}
	gn := strings.Index(out, "apt-get install -y gnupg")
	ki := strings.Index(out, "install -m 0644")
	if gn < 0 || ki < 0 || gn > ki {
		t.Errorf("gnupg must be installed before the key is installed\n%s", out)
	}
}

// The pinned fingerprint of install.sh and scripts/zabbly-apt-key.sh must be
// the same, so the two copies cannot drift.
func TestZabbly_FingerprintConstantsMatch(t *testing.T) {
	re := regexp.MustCompile(`(?m)^ZABBLY_KEY_FINGERPRINT="([0-9A-F]+)"$`)
	var got []string
	for _, p := range []string{installShPath(t), scriptPath(t, "scripts/zabbly-apt-key.sh")} {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		m := re.FindSubmatch(b)
		if m == nil {
			t.Fatalf("%s: no ZABBLY_KEY_FINGERPRINT constant", p)
		}
		got = append(got, string(m[1]))
	}
	if got[0] != got[1] || got[0] != zabblyFingerprint {
		t.Errorf("fingerprints differ or changed: install.sh=%s script=%s want=%s", got[0], got[1], zabblyFingerprint)
	}
}

// A key that gpg parses as one Zabbly key but with extra bytes around it (junk
// after the armor, an extra armored block that holds no key) is accepted, and
// what is installed is gpg's clean export, not the downloaded bytes.
const junkFixtureSnippet = `
	{ cat "%s"; echo "TRAILING-JUNK-MARKER"; printf -- '-----BEGIN PGP MESSAGE-----\n\nSGVsbG8gd29ybGQ=\n=Wl7D\n-----END PGP MESSAGE-----\nSECOND-JUNK-MARKER\n'; } > "$tmpdir/fx"
	export CURL_FIXTURE="$tmpdir/fx"
`

const installedKeyReport = `
	echo "===JUNK==="; grep -c JUNK-MARKER "$ROOT/etc/apt/keyrings/zabbly.asc" || true
	echo "===PUBS==="; gpg --batch --show-keys --with-colons "$ROOT/etc/apt/keyrings/zabbly.asc" 2>/dev/null | grep -c '^pub:'
	echo "===FPR==="; gpg --batch --show-keys --with-colons "$ROOT/etc/apt/keyrings/zabbly.asc" 2>/dev/null | awk -F: '$1=="pub"{p=1;next} p&&$1=="fpr"{print $10; exit}'
`

func checkJunkOutcome(t *testing.T, out, stderr string) {
	t.Helper()
	if !strings.Contains(out, "===RC=0===") {
		t.Fatalf("junk around a right key must be accepted\nout:\n%s\nerr:\n%s", out, stderr)
	}
	if !strings.Contains(out, "===JUNK===\n0\n") {
		t.Errorf("installed key must not contain the junk\n%s", out)
	}
	if !strings.Contains(out, "===PUBS===\n1\n") || !strings.Contains(out, "===FPR===\n"+zabblyFingerprint+"\n") {
		t.Errorf("installed key must be exactly the pinned key\n%s", out)
	}
}

func TestInstallSh_FetchZabbly_InstallsCleanExport(t *testing.T) {
	script := installShPath(t)
	snippet := stubsSnippet + strings.Replace(junkFixtureSnippet, "%s", fixturePath(t, "zabbly-key.asc"), 1) + `
		export NONINTERACTIVE=1
		source <(sed '/^main "\$@"/d; /^trap error_handler ERR/d' "` + script + `")
		set +e
		install_incus_zabbly
		echo "===RC=$?==="
	` + installedKeyReport
	out, stderr, _ := runBashSnippet(t, snippet)
	checkJunkOutcome(t, out, stderr)
}

func TestZabblyAptKeyScript_InstallsCleanExport(t *testing.T) {
	script := scriptPath(t, "scripts/zabbly-apt-key.sh")
	snippet := stubsSnippet + strings.Replace(junkFixtureSnippet, "%s", fixturePath(t, "zabbly-key.asc"), 1) + `
		set +e
		bash "` + script + `" /etc/apt/keyrings/zabbly.asc
		echo "===RC=$?==="
	` + installedKeyReport
	out, stderr, _ := runBashSnippet(t, snippet)
	checkJunkOutcome(t, out, stderr)
}

// A failed download keeps curl's own error text in the warning.
func TestZabbly_DownloadFailureShowsCurlError(t *testing.T) {
	bad := `cat > "$tmpdir/stubs/curl" <<'STUB'
#!/bin/bash
echo "curl: (6) Could not resolve host: pkgs.zabbly.com" >&2
exit 6
STUB
`
	script := scriptPath(t, "scripts/zabbly-apt-key.sh")
	out, stderr, _ := runBashSnippet(t, stubsSnippet+bad+`
		set +e
		bash "`+script+`" /etc/apt/keyrings/zabbly.asc
		echo "===RC=$?==="
	`)
	if !strings.Contains(out, "===RC=1===") || !strings.Contains(stderr, "ERROR: could not download") || !strings.Contains(stderr, "Could not resolve host") {
		t.Errorf("script: want exit 1 with an ERROR carrying curl's error\nout:\n%s\nerr:\n%s", out, stderr)
	}
	out, stderr, _ = runBashSnippet(t, stubsSnippet+bad+`
		export NONINTERACTIVE=1
		source <(sed '/^main "\$@"/d; /^trap error_handler ERR/d' "`+installShPath(t)+`")
		set +e
		install_incus_zabbly
		echo "===RC=$?==="
	`)
	if !strings.Contains(out, "===RC=1===") || !strings.Contains(out, "Could not resolve host") {
		t.Errorf("install.sh: want return 1 with curl's error\nout:\n%s\nerr:\n%s", out, stderr)
	}
}

// fetch/install return codes: 2 for a refused key, 1 for a failed download.
func TestInstallSh_InstallIncusZabbly_ReturnCodes(t *testing.T) {
	script := installShPath(t)
	for fixture, want := range map[string]string{"other-key.asc": "2", "fail": "1", "zabbly-key.asc": "0"} {
		fx := fixture
		if fx != "fail" {
			fx = fixturePath(t, fx)
		}
		out, _, _ := runBashSnippet(t, stubsSnippet+`export CURL_FIXTURE="`+fx+`"
			export NONINTERACTIVE=1
			source <(sed '/^main "\$@"/d; /^trap error_handler ERR/d' "`+script+`")
			set +e
			install_incus_zabbly
			echo "===RC=$?==="
		`)
		if !strings.Contains(out, "===RC="+want+"===") {
			t.Errorf("%s: want rc %s\n%s", fixture, want, out)
		}
	}
}

// check_incus, both the fresh install and the upgrade path: a refused key stops
// the installer (exit 1, no "continue anyway" prompt); a failed download keeps
// the prompt.
func TestInstallSh_CheckIncus_StopsOnRefusedKey(t *testing.T) {
	script := installShPath(t)
	run := func(zabblyRC, incusVersion string) (string, int) {
		snippet := `
			export NONINTERACTIVE=1 COI_ASSUME_YES=1
			source <(sed '/^main "\$@"/d; /^trap error_handler ERR/d' "` + script + `")
			PKG_MANAGER=apt
			install_incus_zabbly() { return ` + zabblyRC + `; }
			prompt_continue() { echo "PROMPTED: $1"; }
			sudo() { [ "$1" = env ] && shift 2; if [ "$1 ${2:-}" = "incus version" ] && [ -n "` + incusVersion + `" ]; then echo "Server version: ` + incusVersion + `"; fi; return 0; }
			command() { if [ "$1" = -v ] && [ "$2" = incus ]; then [ -n "` + incusVersion + `" ]; return; fi; builtin command "$@"; }
			check_incus
			echo "===CONTINUED==="
		`
		out, _, code := runBashSnippet(t, snippet)
		return out, code
	}
	for _, ver := range []string{"", "6.0.1"} {
		out, code := run("2", ver)
		if code == 0 || strings.Contains(out, "PROMPTED") || strings.Contains(out, "===CONTINUED===") ||
			!strings.Contains(out, "Installer stopped") {
			t.Errorf("version %q, refused key: want exit non-zero, no prompt; code %d\n%s", ver, code, out)
		}
		out, code = run("1", ver)
		if code != 0 || !strings.Contains(out, "PROMPTED") || !strings.Contains(out, "===CONTINUED===") {
			t.Errorf("version %q, failed download: want the prompt and carry on; code %d\n%s", ver, code, out)
		}
	}
}

// gpg that exits non-zero while still printing a matching key: the run is
// refused, a gpg error is never judged by the parsed output alone.
func TestZabbly_GpgErrorRefusesEvenWithMatchingOutput(t *testing.T) {
	realGpg, err := exec.LookPath("gpg")
	if err != nil {
		t.Fatalf("gpg: %v", err)
	}
	stub := `cat > "$tmpdir/stubs/gpg" <<'STUB'
#!/bin/bash
"` + realGpg + `" "$@"
exit 2
STUB
chmod +x "$tmpdir/stubs/gpg"
export CURL_FIXTURE="` + fixturePath(t, "zabbly-key.asc") + `"
`
	run := func(call string) string {
		out, _, _ := runBashSnippet(t, stubsSnippet+stub+`
			set +e
			`+call+`
			echo "===RC=$?==="
		`+reportSnippet)
		return out
	}
	outs := map[string]string{
		"script": run(`bash "` + scriptPath(t, "scripts/zabbly-apt-key.sh") + `" /etc/apt/keyrings/zabbly.asc`),
		"install.sh": run(`export NONINTERACTIVE=1
			source <(sed '/^main "\$@"/d; /^trap error_handler ERR/d' "` + installShPath(t) + `")
			install_incus_zabbly`),
	}
	for name, out := range outs {
		if strings.Contains(out, "===RC=0===") || strings.Contains(out, "===KEY===\npresent") {
			t.Errorf("%s: a gpg error must refuse\n%s", name, out)
		}
	}
	if !strings.Contains(outs["script"], "===RC=2===") {
		t.Errorf("script: a gpg error must exit 2 (refused)\n%s", outs["script"])
	}
}
