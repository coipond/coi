"""
Tests for the opencode2 (OpenCode v2) install in build.sh.

coi installs OpenCode v2 with mise from its GitHub releases
(aqua:anomalyco/opencode, #964): install_opencode2 installs the newest 2.x,
falls back to OPENCODE2_FALLBACK_VERSION, and writes /usr/local/bin/opencode2,
which runs it through `mise exec` and handles `opencode2 upgrade` itself. These
tests source the real function from build.sh with su, mise and sleep faked via
PATH and /usr/local/bin moved under tmp_path. Hermetic: no network, no Incus.
"""

import os
import re
import subprocess

from support.build_sh import BUILD_SH, build_sh_var

TOOL = "aqua:anomalyco/opencode"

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
# separated, "2" is the newest 2.x) and records them as installed; `latest
# --installed` and `ls --installed --json` report them; `uninstall` drops one;
# `exec` runs OpenCode, which prints the newest installed version.
_FAKE_MISE = r"""#!/bin/bash
echo "$*" >> "$TEST_ROOT/mise.log"
state="$TEST_ROOT/installed"
touch "$state"
resolve() { [ "$1" = 2 ] && echo 2.9.0 || echo "$1"; }
case "$1" in
    install)
        v=${3#*@}
        case " $MISE_OK " in *" $v "*) ;; *) exit 1 ;; esac
        resolve "$v" >> "$state"
        ;;
    latest) resolve "${3#*@}" ;;
    ls) sort -uV "$state" | jq -R . | jq -s 'map({version: .})' ;;
    uninstall) v=${3#*@}; grep -vx "$v" "$state" > "$state.new" || true; mv "$state.new" "$state" ;;
    exec) shift 3; [ "$1" = opencode ] && echo "opencode v$(sort -V "$state" | tail -n 1)" ;;
esac
"""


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
    return {
        **os.environ,
        "PATH": f"{fake_bin}{os.pathsep}{tmp_path / 'bin'}{os.pathsep}{os.environ['PATH']}",
        "BUILD_SH": str(BUILD_SH),
        "TEST_ROOT": str(tmp_path),
        "MISE_OK": " ".join(installable),
    }


def _run_install(tmp_path, installable):
    """Run install_opencode2 where only the versions in `installable` install.
    Returns (result, the versions mise was asked to install)."""
    env = _setup(tmp_path, installable)
    result = subprocess.run(
        ["bash", "-c", _RUN_INSTALL], capture_output=True, text=True, env=env, timeout=60
    )
    log = tmp_path / "mise.log"
    requested = (
        re.findall(rf"^install --yes {TOOL}@(\S+)$", log.read_text(), re.M) if log.exists() else []
    )
    return result, requested


def _opencode2(tmp_path, *args):
    env = _setup(tmp_path / "run", [])
    env["MISE_OK"] = "2 2.3.0"
    return subprocess.run(
        [str(tmp_path / "bin" / "opencode2"), *args],
        capture_output=True,
        text=True,
        env=env,
        timeout=60,
    )


def test_opencode2_fallback_version_has_a_release():
    """The fallback is an explicit stable 2.x version with GitHub release
    assets (2.2.0 on), which mise's aqua backend installs."""
    fallback = build_sh_var("OPENCODE2_FALLBACK_VERSION")
    assert re.fullmatch(r"2\.\d+\.\d+", fallback)
    assert tuple(int(p) for p in fallback.split(".")) >= (2, 2, 0), fallback


def test_install_opencode2_installs_newest_v2_with_mise(tmp_path):
    """The newest 2.x is installed with mise, not activated in the global
    config, and /usr/local/bin/opencode2 runs it through mise exec."""
    result, requested = _run_install(tmp_path, ["2"])
    assert result.returncode == 0, f"install_opencode2 failed: {result.stdout}{result.stderr}"
    assert requested == ["2"], requested
    assert "WARNING" not in result.stdout + result.stderr
    assert "opencode2 opencode v2.9.0" in result.stdout
    log = (tmp_path / "mise.log").read_text()
    assert "use" not in log.split(), (
        f"must not activate opencode globally (v1 owns `opencode`):\n{log}"
    )
    assert (
        'exec mise exec "$tool@2" -- opencode "$@"' in (tmp_path / "bin" / "opencode2").read_text()
    )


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
        _FAKE_MISE.replace('echo "opencode v$(sort', 'echo "opencode v1.0.0 #$(sort')
    )
    result = subprocess.run(
        ["bash", "-c", _RUN_INSTALL], capture_output=True, text=True, env=env, timeout=60
    )
    assert result.returncode != 0, f"expected failure, got rc=0: {result.stdout}"
    assert "ERROR: opencode2 does not run OpenCode v2" in result.stdout


def test_opencode2_upgrade_installs_newest_and_removes_others(tmp_path):
    """`opencode2 upgrade` installs the newest 2.x with mise and uninstalls
    the other versions, so `mise exec ...@2` runs the new one."""
    assert _run_install(tmp_path, ["2"])[0].returncode == 0
    run_root = tmp_path / "run"
    result = _opencode2(tmp_path, "upgrade", "v2.3.0")
    assert result.returncode == 0, result.stdout + result.stderr
    assert result.stdout.strip() == "opencode v2.3.0"
    assert (run_root / "installed").read_text().split() == ["2.3.0"]
    log = (run_root / "mise.log").read_text()
    assert f"install --yes {TOOL}@2.3.0" in log

    result = _opencode2(tmp_path, "upgrade")
    assert result.returncode == 0, result.stdout + result.stderr
    assert result.stdout.strip() == "opencode v2.9.0"
    assert (run_root / "installed").read_text().split() == ["2.9.0"]
    assert f"uninstall --yes {TOOL}@2.3.0" in (run_root / "mise.log").read_text()


def test_opencode2_upgrade_refuses_other_majors(tmp_path):
    """opencode2 is OpenCode v2: an upgrade to another major is refused
    before mise runs."""
    assert _run_install(tmp_path, ["2"])[0].returncode == 0
    result = _opencode2(tmp_path, "upgrade", "3.0.0")
    assert result.returncode == 2
    assert "usage: opencode2 upgrade" in result.stderr
    assert not (tmp_path / "run" / "mise.log").exists()


def test_opencode2_passes_other_commands_to_opencode(tmp_path):
    """Any other command runs OpenCode v2 with the arguments unchanged."""
    assert _run_install(tmp_path, ["2"])[0].returncode == 0
    _opencode2(tmp_path, "run", "--auto", "hi there")
    log = (tmp_path / "run" / "mise.log").read_text()
    assert f"exec {TOOL}@2 -- opencode run --auto hi there" in log
