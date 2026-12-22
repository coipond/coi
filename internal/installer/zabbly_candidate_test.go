package installer_test

import (
	"strings"
	"testing"
)

// Realistic `LC_ALL=C apt-cache policy incus` outputs on Ubuntu 24.04.
const (
	policyZabbly = `incus:
  Installed: (none)
  Candidate: 1:7.0-ubuntu24.04-202612011234
  Version table:
     1:7.0-ubuntu24.04-202612011234 500
        500 https://pkgs.zabbly.com/incus/stable noble/main amd64 Packages
     1:6.0.0-1ubuntu0.3 500
        500 http://archive.ubuntu.com/ubuntu noble-updates/universe amd64 Packages
     1:6.0.0-1ubuntu0.1 500
        500 http://security.ubuntu.com/ubuntu noble-security/universe amd64 Packages`

	policyUbuntuOnly = `incus:
  Installed: (none)
  Candidate: 1:6.0.0-1ubuntu0.3
  Version table:
     1:6.0.0-1ubuntu0.3 500
        500 http://archive.ubuntu.com/ubuntu noble-updates/universe amd64 Packages
     1:6.0.0-1ubuntu0.1 500
        500 http://security.ubuntu.com/ubuntu noble-security/universe amd64 Packages
     1:6.0.0-1 500
        500 http://archive.ubuntu.com/ubuntu noble/universe amd64 Packages`

	policyUpgrade = `incus:
  Installed: 1:6.0.0-1ubuntu0.3
  Candidate: 1:7.0-ubuntu24.04-202612011234
  Version table:
     1:7.0-ubuntu24.04-202612011234 500
        500 https://pkgs.zabbly.com/incus/stable noble/main amd64 Packages
 *** 1:6.0.0-1ubuntu0.3 500
        500 http://archive.ubuntu.com/ubuntu noble-updates/universe amd64 Packages
        100 /var/lib/dpkg/status`

	policyZabblyInstalled = `incus:
  Installed: 1:7.0-ubuntu24.04-202612011234
  Candidate: 1:7.0-ubuntu24.04-202612011234
  Version table:
 *** 1:7.0-ubuntu24.04-202612011234 500
        500 https://pkgs.zabbly.com/incus/stable noble/main amd64 Packages
        100 /var/lib/dpkg/status
     1:6.0.0-1ubuntu0.3 500
        500 http://archive.ubuntu.com/ubuntu noble-updates/universe amd64 Packages`

	// The candidate is Ubuntu's (higher epoch/version), another listed version is Zabbly's.
	policyUbuntuCandidateZabblyListed = `incus:
  Installed: (none)
  Candidate: 1:6.0.0-1ubuntu0.3
  Version table:
     1:6.0.0-1ubuntu0.3 500
        500 http://archive.ubuntu.com/ubuntu noble-updates/universe amd64 Packages
     1:5.21-ubuntu24.04-202501010000 500
        500 https://pkgs.zabbly.com/incus/stable noble/main amd64 Packages`

	policyNone = `incus:
  Installed: (none)
  Candidate: (none)
  Version table:`

	policyEmpty = ``
)

type candidateCase struct {
	name   string
	policy string
	wantOK bool
	wantIn string // expected in the error: the candidate named
}

var candidateCases = []candidateCase{
	{"zabbly candidate", policyZabbly, true, ""},
	{"ubuntu candidate only", policyUbuntuOnly, false, "1:6.0.0-1ubuntu0.3"},
	{"installed ubuntu, zabbly candidate (upgrade)", policyUpgrade, true, ""},
	{"zabbly candidate already installed", policyZabblyInstalled, true, ""},
	{"ubuntu candidate while another version is zabbly", policyUbuntuCandidateZabblyListed, false, "1:6.0.0-1ubuntu0.3"},
	{"candidate none", policyNone, false, "none"},
	{"empty output", policyEmpty, false, "none"},
}

const policyStubSnippet = `
	tmpdir=$(mktemp -d); trap 'rm -rf "$tmpdir"' EXIT
	mkdir "$tmpdir/stubs"
	cat > "$tmpdir/policy" <<'POLICY'
%s
POLICY
	printf '#!/bin/bash\n[ "$LC_ALL" = C ] || { echo "apt-cache run without LC_ALL=C" >&2; exit 9; }\n[ "$*" = "policy incus" ] || exit 8\ncat "$tmpdir/policy"\n' > "$tmpdir/stubs/apt-cache"
	chmod +x "$tmpdir/stubs/apt-cache"
	export tmpdir PATH="$tmpdir/stubs:$PATH"
`

func TestInstallSh_ZabblyIncusCandidateOk(t *testing.T) {
	script := installShPath(t)
	for _, c := range candidateCases {
		t.Run(c.name, func(t *testing.T) {
			snippet := strings.Replace(policyStubSnippet, "%s", c.policy, 1) + `
				export NONINTERACTIVE=1
				source <(sed '/^main "\$@"/d; /^trap error_handler ERR/d' "` + script + `")
				set +e
				zabbly_incus_candidate_ok
				echo "===RC=$?==="`
			out, stderr, _ := runBashSnippet(t, snippet)
			checkCandidateOutcome(t, c, out, stderr)
		})
	}
}

func checkCandidateOutcome(t *testing.T, c candidateCase, out, stderr string) {
	t.Helper()
	all := out + stderr
	if c.wantOK {
		if !strings.Contains(out, "===RC=0===") {
			t.Errorf("want success\nout:\n%s\nerr:\n%s", out, stderr)
		}
		return
	}
	if !strings.Contains(out, "===RC=1===") {
		t.Errorf("want exit 1\nout:\n%s\nerr:\n%s", out, stderr)
	}
	for _, m := range []string{c.wantIn, "pkgs.zabbly.com", "nothing was installed"} {
		if !strings.Contains(all, m) {
			t.Errorf("message missing %q\nout:\n%s\nerr:\n%s", m, out, stderr)
		}
	}
}

// install_incus_zabbly returns 1 and never installs when apt's candidate is
// Ubuntu's (the Zabbly host was unreachable, apt-get update still exited 0).
func TestInstallSh_InstallIncusZabbly_UbuntuCandidateFails(t *testing.T) {
	script := installShPath(t)
	snippet := stubsSnippet + `export CURL_FIXTURE="` + fixturePath(t, "zabbly-key.asc") + `"
		printf '%s\n' "$UBUNTU_POLICY" > "$tmpdir/ubuntu.policy"
		export APT_POLICY_FILE="$tmpdir/ubuntu.policy"
		export NONINTERACTIVE=1
		source <(sed '/^main "\$@"/d; /^trap error_handler ERR/d' "` + script + `")
		set +e
		install_incus_zabbly
		echo "===RC=$?==="
	` + reportSnippet
	out, stderr, _ := runBashSnippet(t, snippet, "UBUNTU_POLICY="+policyUbuntuOnly)
	if !strings.Contains(out, "===RC=1===") {
		t.Errorf("want return 1\nout:\n%s\nerr:\n%s", out, stderr)
	}
	if strings.Contains(out, "apt-get install -y incus") {
		t.Errorf("must not install incus\nout:\n%s", out)
	}
	if !strings.Contains(out, "1:6.0.0-1ubuntu0.3") {
		t.Errorf("message must name the candidate\nout:\n%s", out)
	}
}
