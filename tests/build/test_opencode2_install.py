"""
Tests for the opencode2 (OpenCode v2) install in build.sh.

coi installs OpenCode v2 with mise from its GitHub releases
(github:anomalyco/opencode, #964): install_opencode2 installs the newest 2.x,
falls back to OPENCODE2_FALLBACK_VERSION, and writes /usr/local/bin/opencode2,
which runs the newest installed 2.x and handles `opencode2 upgrade` itself. These
tests source the real function from build.sh with su, mise and sleep faked via
PATH and /usr/local/bin moved under tmp_path. Hermetic: no network, no Incus.
"""

import os
import re
import subprocess

from support.build_sh import BUILD_SH, build_sh_var

TOOL = "github:anomalyco/opencode"

# Sources the fallback version, log and install_opencode2 from build.sh, and
# runs the installer with /usr/local/bin moved under $TEST_ROOT.
_RUN_INSTALL = r"""
set -euo pipefail
CODE_USER=code
source <(grep -E '^OPENCODE2_FALLBACK_VERSION=' "$BUILD_SH")
source <(sed -n "/^log()/,/^}/p" "$BUILD_SH")
source <(sed -n '/^install_opencode2()/,/^}/p' "$BUILD_SH" |
    sed -e "s|/usr/local/bin|$TEST_ROOT/bin|g")
install_opencode2
"""

# A fake mise: `install` succeeds for the versions in $MISE_OK (space
# separated, "2" is the newest 2.x, 2.9.0) and unpacks a fake OpenCode into
# $TEST_ROOT/installs/<version>; `latest --installed`, `ls --installed --json`
# and `where ...@2` report the installed versions; `uninstall` removes one.
# The fake OpenCode prints its version, process name (comm) and arguments.
_FAKE_MISE = r"""#!/bin/bash
echo "$*" >> "$TEST_ROOT/mise.log"
installs="$TEST_ROOT/installs"
mkdir -p "$installs"
resolve() { [ "$1" = 2 ] && echo 2.9.0 || echo "$1"; }
case "$1" in
    install)
        v=${*: -1}
        v=${v#*@}
        case " $MISE_OK " in *" $v "*) ;; *) exit 1 ;; esac
        v=$(resolve "$v")
        mkdir -p "$installs/$v"
        printf '#!/bin/sh\necho "opencode v%s comm=$(cat /proc/$$/comm) args=$*"\n' "$v" \
            > "$installs/$v/opencode"
        chmod +x "$installs/$v/opencode"
        ;;
    latest) resolve "${3#*@}" ;;
    ls) ls "$installs" | jq -R . | jq -s 'map({version: .})' ;;
    where)
        v=$(ls "$installs" | sort -V | tail -n 1)
        [ -n "$v" ] || exit 1
        echo "$installs/$v"
        ;;
    uninstall) rm -rf "${installs:?}/${3#*@}" ;;
esac
"""


def sh_function_body(name):
    text = BUILD_SH.read_text()
    start = text.index(f"\n{name}() {{")
    return text[start : text.index("\n}\n", start)]


def _setup(tmp_path, installable):
    fake_bin = tmp_path / "fakebin"
    fake_bin.mkdir(parents=True, exist_ok=True)
    (tmp_path / "bin").mkdir(exist_ok=True)
    scripts = {
        "mise": _FAKE_MISE,
        # su - code -c CMD: run CMD as this user.
        "su": '#!/bin/sh\nexec sh -c "$4"\n',
        "sleep": "#!/bin/sh\n:\n",
    }
    for name, body in scripts.items():
        path = fake_bin / name
        path.write_text(body)
        path.chmod(0o755)
    env = {
        **os.environ,
        "PATH": f"{fake_bin}{os.pathsep}{tmp_path / 'bin'}{os.pathsep}{os.environ['PATH']}",
        "BUILD_SH": str(BUILD_SH),
        "TEST_ROOT": str(tmp_path),
        "HOME": str(tmp_path / "home"),
        "MISE_OK": " ".join(installable),
    }
    env.pop("XDG_DATA_HOME", None)
    return env


def _run_install(tmp_path, installable):
    """Run install_opencode2 where only the versions in `installable` install.
    Returns (result, the versions mise was asked to install)."""
    env = _setup(tmp_path, installable)
    result = subprocess.run(
        ["bash", "-c", _RUN_INSTALL], capture_output=True, text=True, env=env, timeout=60
    )
    log = tmp_path / "mise.log"
    # Only `--raw` installs count: it keeps mise's checksum and attestation
    # lines in the build log.
    requested = (
        re.findall(rf"^install --raw --yes {TOOL}@(\S+)$", log.read_text(), re.M)
        if log.exists()
        else []
    )
    return result, requested


def _opencode2(tmp_path, *args):
    """Run the installed opencode2; 2.3.0 and the newest 2.x can be installed."""
    env = _setup(tmp_path, ["2", "2.3.0"])
    return subprocess.run(
        [str(tmp_path / "bin" / "opencode2"), *args],
        capture_output=True,
        text=True,
        env=env,
        timeout=60,
    )


def _installed(tmp_path):
    return sorted(p.name for p in (tmp_path / "installs").iterdir())


def test_opencode2_fallback_version_has_a_release():
    """The fallback is an explicit stable 2.x version with GitHub release
    assets (2.2.0 on), which mise's github backend installs."""
    fallback = build_sh_var("OPENCODE2_FALLBACK_VERSION")
    assert re.fullmatch(r"2\.\d+\.\d+", fallback)
    assert tuple(int(p) for p in fallback.split(".")) >= (2, 2, 0), fallback


def test_install_opencode2_installs_newest_v2_with_mise(tmp_path):
    """The newest 2.x is installed with mise, not activated in the global
    config (v1 owns `opencode`), and opencode2 runs it."""
    result, requested = _run_install(tmp_path, ["2"])
    assert result.returncode == 0, f"install_opencode2 failed: {result.stdout}{result.stderr}"
    assert requested == ["2"], requested
    assert "WARNING" not in result.stdout + result.stderr
    assert "opencode2 opencode v2.9.0" in result.stdout
    log = (tmp_path / "mise.log").read_text()
    assert "use" not in log.split(), f"must not activate opencode globally:\n{log}"
    # Its own mise data dir: a shim named opencode in the default one (on
    # PATH) would shadow OpenCode v1, or be found when v1 is not installed.
    datadir = "MISE_DATA_DIR=$HOME/.local/share/coi/opencode2-mise"
    assert sh_function_body("install_opencode2").count(datadir.replace("$", "\\$")) == 1
    wrapper = (tmp_path / "bin" / "opencode2").read_text()
    assert "export MISE_DATA_DIR=${XDG_DATA_HOME:-$HOME/.local/share}/coi/opencode2-mise" in wrapper


def test_install_opencode2_falls_back_when_install_fails(tmp_path):
    """A failed install of the newest 2.x falls back after 3 attempts."""
    fallback = build_sh_var("OPENCODE2_FALLBACK_VERSION")
    result, requested = _run_install(tmp_path, [fallback])
    assert result.returncode == 0, f"install_opencode2 failed: {result.stdout}{result.stderr}"
    assert requested == ["2"] * 3 + [fallback], requested
    assert f"WARNING: opencode2 2 install failed, falling back to {fallback}" in result.stdout
    assert f"opencode2 opencode v{fallback}" in result.stdout


def test_install_opencode2_fails_when_nothing_installs(tmp_path):
    """When the newest and the fallback versions both fail, the build fails."""
    fallback = build_sh_var("OPENCODE2_FALLBACK_VERSION")
    result, requested = _run_install(tmp_path, [])
    assert result.returncode != 0, f"expected failure, got rc=0: {result.stdout}"
    assert requested == ["2"] * 3 + [fallback] * 3, requested
    assert "ERROR: opencode2 installation failed" in result.stdout


def test_install_opencode2_fails_when_not_v2(tmp_path):
    """The build fails when opencode2 does not report OpenCode v2."""
    env = _setup(tmp_path, ["2"])
    (tmp_path / "fakebin" / "mise").write_text(
        _FAKE_MISE.replace('"opencode v%s ', '"opencode v1 %s ')
    )
    result = subprocess.run(
        ["bash", "-c", _RUN_INSTALL], capture_output=True, text=True, env=env, timeout=60
    )
    assert result.returncode != 0, f"expected failure, got rc=0: {result.stdout}"
    assert "ERROR: opencode2 does not run OpenCode v2" in result.stdout


def test_opencode2_runs_as_a_process_named_opencode2(tmp_path):
    """opencode2 runs OpenCode with the arguments unchanged, through a symlink
    named opencode2 and as argv[0] opencode2: coi checks for a running tool
    with `pgrep -x opencode2`, and the real-TUI tests look for argv[0]."""
    assert _run_install(tmp_path, ["2"])[0].returncode == 0
    result = _opencode2(tmp_path, "run", "--auto", "hi there")
    assert result.returncode == 0, result.stdout + result.stderr
    assert result.stdout.strip() == "opencode v2.9.0 comm=opencode2 args=run --auto hi there"
    # A script cannot see its argv[0] (the kernel passes its path); check the call.
    assert 'exec -a opencode2 "$link" "$@"' in (tmp_path / "bin" / "opencode2").read_text()
    link = tmp_path / "home" / ".local" / "share" / "coi" / "opencode2"
    assert link.resolve() == (tmp_path / "installs" / "2.9.0" / "opencode").resolve()


def test_opencode2_upgrade_installs_newest_and_removes_others(tmp_path):
    """`opencode2 upgrade <version>` installs that version with mise and
    uninstalls the others; `opencode2 upgrade` goes to the newest 2.x."""
    assert _run_install(tmp_path, ["2"])[0].returncode == 0
    result = _opencode2(tmp_path, "upgrade", "v2.3.0")
    assert result.returncode == 0, result.stdout + result.stderr
    assert result.stdout.startswith("opencode v2.3.0 "), result.stdout
    assert _installed(tmp_path) == ["2.3.0"]
    assert f"install --yes {TOOL}@2.3.0" in (tmp_path / "mise.log").read_text()

    result = _opencode2(tmp_path, "upgrade")
    assert result.returncode == 0, result.stdout + result.stderr
    assert result.stdout.startswith("opencode v2.9.0 "), result.stdout
    assert _installed(tmp_path) == ["2.9.0"]
    assert f"uninstall --yes {TOOL}@2.3.0" in (tmp_path / "mise.log").read_text()


def test_opencode2_upgrade_refuses_other_majors(tmp_path):
    """opencode2 is OpenCode v2: an upgrade to another major is refused
    before mise installs anything."""
    assert _run_install(tmp_path, ["2"])[0].returncode == 0
    result = _opencode2(tmp_path, "upgrade", "3.0.0")
    assert result.returncode == 2
    assert "usage: opencode2 upgrade" in result.stderr
    assert "@3.0.0" not in (tmp_path / "mise.log").read_text()


def test_opencode2_upgrade_refuses_versions_before_2_2_0(tmp_path):
    """OpenCode's GitHub releases start at 2.2.0: an upgrade to an older 2.x
    is refused before mise installs anything; 2.10.0 is not older."""
    assert _run_install(tmp_path, ["2"])[0].returncode == 0
    for target in ["2.1.4", "v2.0.0", "2.1", "2.0"]:
        result = _opencode2(tmp_path, "upgrade", target)
        assert result.returncode == 2, (target, result.stdout, result.stderr)
        assert (
            result.stderr.strip()
            == "opencode2 upgrade: versions before 2.2.0 have no GitHub release"
        ), target
    assert "install --yes" not in (tmp_path / "mise.log").read_text()
    result = _opencode2(tmp_path, "upgrade", "2.10.0")
    assert "before 2.2.0" not in result.stderr
    assert f"install --yes {TOOL}@2.10.0" in (tmp_path / "mise.log").read_text()


def test_opencode2_installs_v2_when_none_is_installed(tmp_path):
    """With no 2.x installed (removed by hand), opencode2 installs the newest."""
    assert _run_install(tmp_path, ["2"])[0].returncode == 0
    for p in (tmp_path / "installs").iterdir():
        subprocess.run(["rm", "-rf", str(p)], check=True)
    result = _opencode2(tmp_path, "--version")
    assert result.returncode == 0, result.stdout + result.stderr
    assert result.stdout.startswith("opencode v2.9.0 "), result.stdout
