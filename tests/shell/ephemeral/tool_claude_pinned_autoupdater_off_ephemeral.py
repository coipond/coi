"""
Test that the coi image's claude is the pinned version and its auto-updater is off.

Tests that:
1. the code user can read /etc/claude-code/managed-settings.d/coi.json after coi
   wrote /etc/claude-code/managed-settings.json, and it sets
   DISABLE_AUTOUPDATER = "1"
2. /usr/local/bin/claude --version prints the CLAUDE_VERSION that build.sh pins
3. A login shell resolves claude to that same version, and ~/.local/bin/claude
   does not exist

Claude Code's auto-updater installs the latest release into ~/.local/bin, which
login shells put ahead of /usr/local/bin, so an enabled updater would shadow the
pinned binary. The managed-settings.d drop-in is what disables it, and Claude
Code reads it as the code user, so the test reads it as that user too. The
session runs the dummy tool, so this checks the image state and the login
shell's PATH, not the updater at run time.
"""

import json

from support.build_sh import build_sh_var
from support.helpers import container_cat, exec_in, start_background_shell, write_trusted_coi_config


def test_claude_pinned_and_autoupdater_off(coi_binary, cleanup_containers, workspace_dir):
    """
    The image pins claude and turns its auto-updater off.

    Flow:
    1. Configure tool=claude and start `coi shell --background` with COI_USE_DUMMY
    2. Assert coi wrote managed-settings.json, then that the image's
       managed-settings.d/coi.json is readable by the code user and holds
       DISABLE_AUTOUPDATER
    3. Assert /usr/local/bin/claude --version prints build.sh's CLAUDE_VERSION
    4. Assert a login shell runs that same version and that ~/.local/bin/claude
       was never installed
    """
    # === Phase 1: start a claude session (dummy tool, real image) ===
    env = write_trusted_coi_config('[tool]\nname = "claude"\n')
    env["COI_USE_DUMMY"] = "1"
    container_name, _ = start_background_shell(
        coi_binary, workspace_dir, env, slot=1, debug=False, timeout=180
    )

    # === Phase 2: the auto-updater drop-in outlives coi's managed-settings write ===
    # Claude Code reads its managed policy as the code user, so a root-only file
    # is as good as absent (PR #606 was that failure for managed-settings.json).
    ok, managed = container_cat(
        coi_binary, container_name, "/etc/claude-code/managed-settings.json", user=1000
    )
    assert ok, (
        f"coi did not write a code-user-readable /etc/claude-code/managed-settings.json: {managed}"
    )
    assert json.loads(managed).get("disableAutoMode") == "disable", managed

    ok, dropin = container_cat(
        coi_binary, container_name, "/etc/claude-code/managed-settings.d/coi.json", user=1000
    )
    assert ok, f"the auto-updater drop-in is missing or unreadable by the code user: {dropin}"
    assert json.loads(dropin).get("env", {}).get("DISABLE_AUTOUPDATER") == "1", dropin

    # === Phase 3: /usr/local/bin/claude is the pinned version ===
    expected = build_sh_var("CLAUDE_VERSION")
    rc, out = exec_in(coi_binary, container_name, "/usr/local/bin/claude --version", user=1000)
    assert rc == 0, f"/usr/local/bin/claude --version failed: {out}"
    assert expected in out.split(), (
        f"/usr/local/bin/claude must report the pinned {expected}: {out}"
    )

    # === Phase 4: a login shell resolves claude to it, not to an updater install ===
    rc, out = exec_in(
        coi_binary, container_name, "bash -lc 'command -v claude; claude --version'", user=1000
    )
    assert rc == 0, f"a login shell could not run claude: {out}"
    assert expected in out.split(), (
        f"a login shell must run the pinned {expected}; its resolved path is in: {out}"
    )

    rc, out = exec_in(
        coi_binary,
        container_name,
        "test -e /home/code/.local/bin/claude && echo LOCAL_CLAUDE=present"
        " || echo LOCAL_CLAUDE=absent",
        user=1000,
    )
    assert rc == 0 and "LOCAL_CLAUDE=absent" in out, (
        f"the auto-updater must not have installed ~/.local/bin/claude: {out}"
    )
