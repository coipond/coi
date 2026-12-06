"""
Test for coi shell - forwarded env values appear in no process command line.

Tests that:
1. coi shell --background with a forwarded secret creates the tmux session
2. No process in the container, the tmux server included, has the secret or
   an `export KEY=` statement in /proc/<pid>/cmdline
3. The secret is set in the tmux pane
"""

import time

from support.helpers import (
    exec_in,
    start_background_shell,
    tmux_as_code_user,
    write_trusted_coi_config,
)

SECRET = "SUPER_SECRET_TOKEN_ps_leak_test_7x9k2m"


def test_forwarded_env_not_in_any_cmdline(coi_binary, cleanup_containers, workspace_dir):
    """
    Flow:
    1. Forward COI_SECRET_TOKEN (trusted config) and start coi shell --background
    2. Read every /proc/<pid>/cmdline in the container as root
    3. Assert the tmux server was read and no command line holds the secret
    4. Echo the variable in the pane and wait for its value on screen
    """
    env = write_trusted_coi_config('[defaults]\nforward_env = ["COI_SECRET_TOKEN"]\n')
    env["COI_SECRET_TOKEN"] = SECRET

    container_name, _ = start_background_shell(coi_binary, workspace_dir, env, slot=1)

    rc, cmdlines = exec_in(coi_binary, container_name, "cat /proc/[0-9]*/cmdline 2>/dev/null; true")
    assert rc == 0, f"reading /proc/*/cmdline failed: {cmdlines}"
    assert "tmux" in cmdlines, f"no tmux process in /proc/*/cmdline:\n{cmdlines!r}"
    assert SECRET not in cmdlines, f"secret in a process command line:\n{cmdlines!r}"
    assert "export COI_SECRET_TOKEN=" not in cmdlines, (
        f"env passed as an export statement:\n{cmdlines!r}"
    )

    session = f"coi-{container_name}"
    tmux_as_code_user(
        coi_binary,
        container_name,
        "send-keys",
        "-t",
        session,
        "echo ENV_CHECK_${COI_SECRET_TOKEN}_END",
        "Enter",
    )
    want = f"ENV_CHECK_{SECRET}_END"
    pane = ""
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        pane = tmux_as_code_user(coi_binary, container_name, "capture-pane", "-p", "-t", session)
        if want in pane:
            break
        time.sleep(0.5)
    assert want in pane, f"forwarded env var not set in the tmux pane:\n{pane}"
