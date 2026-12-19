"""
Test for coi shell and coi run - the launch auto-build uses the profile's own
build config.

Tests that:
1. Answering "y" to "Build it now?" for a profile whose custom image has no
   [container.build] of its own fails with "cannot auto-build" naming the
   profile — the top-level [container.build] is not used for the profile's
   custom image
"""

from pathlib import Path

import pytest
from pexpect import EOF, TIMEOUT

from support.helpers import child_output, spawn_coi, write_profile

_FAKE_CUSTOM = "coi-raw-build-missing"
_PROMPT_TEXT = "Build it now?"


@pytest.mark.parametrize("cmd", ["shell", "run"])
def test_auto_build_profile_without_own_build_fails(coi_binary, workspace_dir, cmd):
    """
    Flow:
    1. Workspace config sets a top-level [container.build] commands
    2. A project profile sets [container] image to a missing custom image and
       no [container.build]
    3. `coi shell --profile <profile>` or `coi run --profile <profile> true`,
       answer "y" at the build prompt
    4. Non-zero exit; the error names the profile and says it cannot auto-build
    """
    # === Phase 1: top-level build config that must not leak ===
    coi_dir = Path(workspace_dir) / ".coi"
    coi_dir.mkdir(exist_ok=True)
    (coi_dir / "config.toml").write_text('[container.build]\ncommands = ["true"]\n')

    # === Phase 2: profile with its own image but no build section ===
    write_profile(workspace_dir, "imgonly", f'[container]\nimage = "{_FAKE_CUSTOM}"\n')

    # === Phase 3: answer "y" at the build prompt ===
    argv = [cmd, "--profile", "imgonly", "--workspace", str(workspace_dir)]
    if cmd == "run":
        argv.append("true")
    child = spawn_coi(coi_binary, argv, timeout=60, cwd=workspace_dir)
    try:
        child.expect(_PROMPT_TEXT, timeout=30)
        child.sendline("y")
        child.expect(EOF, timeout=30)
    except TIMEOUT:
        output = child_output(child)
        pytest.fail(f"Process did not exit after 'y'. Output:\n{output}")
    finally:
        child.close(force=True)

    # === Phase 4: the error names the profile, no build leaked from the top level ===
    output = child_output(child)
    assert child.exitstatus != 0 or child.signalstatus is not None, (
        f"Expected non-zero exit (profile has no build config). Output:\n{output}"
    )
    assert "cannot auto-build" in output, f"Expected auto-build error. Got:\n{output}"
    assert "imgonly" in output, f"Expected the profile name in the error. Got:\n{output}"
