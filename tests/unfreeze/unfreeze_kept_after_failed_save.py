"""
Test for coi unfreeze - the kept-after-failed-save case rebuilds the session's
own policy.

Tests that:
- a session whose save fails keeps its frozen container with the network
  policy torn down (the kept-after-failed-save state)
- `coi unfreeze` rebuilds the policy the session ran with — restricted here,
  with its reject rule and its chains — not the caller's config (open with
  the metadata block off), and not nothing
- the retry after a torn-down policy leaves no boot block behind

Flow:
  start coi shell with a trusted restricted config, exit the dummy to bash,
  replace the session's saved dir with a file (the save then cannot create
  it), freeze the container, SIGTERM coi (cleanup: save fails, container kept
  frozen); the caller config (trusted scope — a project config cannot open
  the network) says open-without-block; delete the forward rules (the
  cleanup's teardown state); `coi unfreeze`; the restricted policy is back,
  chains included
"""

import os
import signal
import subprocess
from pathlib import Path

import pytest

from support.helpers import (
    CLAUDE_SESSIONS_DIR,
    TIMEOUT,
    calculate_container_name,
    child_output,
    container_forward_rules,
    container_ipv4,
    exit_cli_to_bash,
    incus_status,
    run_coi_command,
    session_for_container,
    spawn_coi,
    sudo_run,
    wait_for_container_ready,
    wait_for_incus_status,
    wait_for_prompt,
    write_trusted_coi_config,
)


def chain_exists(family, chain):
    """Return whether the coi table has the chain (nft exits non-zero when not)."""
    r = subprocess.run(
        ["sudo", "-n", "nft", "list", "chain", family, "coi", chain],
        capture_output=True,
        text=True,
        timeout=15,
    )
    return r.returncode == 0


def test_unfreeze_kept_after_failed_save(coi_binary, cleanup_containers, workspace_dir):
    config_dir = Path(workspace_dir) / ".coi"
    config_dir.mkdir(exist_ok=True)
    (config_dir / "config.toml").write_text("[container]\nkeep_on_failed_save = true\n")
    name = calculate_container_name(workspace_dir, 1)

    # Pin the session's restricted mode through the trusted scope: a global
    # config (CI's opens the network) must not decide the session's policy,
    # and the assertions below hold only for a restricted policy.
    session_env = write_trusted_coi_config('[network]\nmode = "restricted"\n')
    session_env["COI_USE_DUMMY"] = "1"
    child = spawn_coi(coi_binary, ["shell"], cwd=workspace_dir, env=session_env, timeout=120)
    moved = None
    try:
        wait_for_container_ready(child, timeout=60)
        wait_for_prompt(child, timeout=90)
        exit_cli_to_bash(child)
        ip = container_ipv4(name)
        assert ip, f"no IPv4 reported for {name}"

        # A file in place of the session's saved dir makes the save at
        # cleanup fail (same trick as the save-failed shell test).
        session_id = session_for_container(CLAUDE_SESSIONS_DIR, name)
        assert session_id, f"no saved session metadata names {name}"
        session_dir = CLAUDE_SESSIONS_DIR / session_id
        moved = session_dir.with_name(session_id + ".moved")
        session_dir.rename(moved)
        session_dir.write_text("")

        # Freeze the container (what the monitor does), then end the session:
        # cleanup saves (fails) and keeps the frozen container. The session
        # ends with SIGTERM — pexpect terminate() sends SIGHUP first, which
        # coi does not handle, and no cleanup would run.
        result = run_coi_command(coi_binary, "freeze", name)
        assert result.returncode == 0, f"coi freeze failed: {result.stderr}"
        assert incus_status(name) == "FROZEN"

        # coi does not exit after the cleanup: the attached exec of the frozen
        # container never ends, so the wait is for the keep report, not EOF.
        os.kill(child.pid, signal.SIGTERM)
        try:
            child.expect(r"Container kept \(frozen\) - session data could NOT be saved", timeout=90)
        except TIMEOUT:
            pytest.fail("coi shell did not report the kept frozen container after SIGTERM")
        output = child_output(child)
        assert "could NOT be saved" in output, f"the save should fail. Output:\n{output}"
        assert incus_status(name) == "FROZEN"
    finally:
        child.close(force=True)
        if moved is not None and moved.exists():
            session_dir.unlink(missing_ok=True)
            moved.rename(session_dir)

    # The caller's config now differs from the session's policy: an unfreeze
    # that fell back to it would resume open (no reject, no chains). A
    # project config cannot open the network (coi ignores the downgrade), so
    # the open config goes through the trusted scope.
    trusted_env = write_trusted_coi_config(
        '[network]\nmode = "open"\nblock_metadata_endpoint = false\n'
    )

    # === The kept-after-failed-save state: frozen, forward rules gone ===

    for handle, _ in container_forward_rules(ip):
        sudo_run("nft", "delete", "rule", "ip", "coi", "forward", "handle", str(handle))
    assert not container_forward_rules(ip), "the forward rules were not removed"

    # === unfreeze rebuilds the session's own policy ===

    result = subprocess.run(
        [coi_binary, "unfreeze", name],
        capture_output=True,
        text=True,
        timeout=120,
        cwd=workspace_dir,
        env=trusted_env,
    )
    output = result.stdout + result.stderr
    assert result.returncode == 0, f"coi unfreeze failed:\n{output}"
    assert f"Unfroze container: {name}" in output, output
    assert wait_for_incus_status(name, "RUNNING", timeout=30) == "RUNNING"

    rules = container_forward_rules(ip)
    assert rules, f"the forward policy of {ip} was not re-applied by unfreeze"
    assert any("reject" in text for _, text in rules), (
        f"the rebuilt policy is not the session's restricted one (no reject rule): {rules}"
    )
    assert chain_exists("bridge", f"coi-iso-{name}"), "the bridge isolation chain is missing"
    assert chain_exists("netdev", f"coi6-{name}"), "the IPv6 drop chain is missing"
    assert not chain_exists("netdev", f"coi-boot-{name}"), "the boot block was not lifted"
