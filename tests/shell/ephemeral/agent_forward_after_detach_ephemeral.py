"""
Test for coi shell - the SSH agent relay outlives the launching coi process.

The agent relay is its own detached process: it starts during `coi shell`, and
must keep serving after that process exits (a background/detached launch), for
as long as the container runs. When the container is deleted, the relay stops
and removes its socket.

Tests that:
1. after `coi shell --background` returns (the launching process is gone), a
   container exec still lists the host agent's key through /tmp/ssh-agent.sock
2. deleting the container removes the relay's socket from ~/.coi/run
"""

import os
import shutil
import subprocess
import time

import pytest

from support.helpers import (
    exec_in,
    host_ssh_agent,
    start_background_shell,
    write_trusted_coi_config,
)

KEY_COMMENT = "coi-agent-detach-test"
AGENT_PROBE = "SSH_AUTH_SOCK=/tmp/ssh-agent.sock ssh-add -l; echo rc=$?"


@pytest.mark.skipif(shutil.which("ssh-agent") is None, reason="ssh-agent not installed on host")
def test_agent_forward_after_detach(coi_binary, cleanup_containers, workspace_dir):
    """
    Flow:
    1. Start a host ssh-agent with a throwaway key
    2. coi shell --background with forward_agent = true: the launch returns,
       the coi process is gone
    3. A container exec still lists the key through the forwarded socket
    4. Delete the container: the relay's socket disappears with it
    """
    with host_ssh_agent(KEY_COMMENT) as agent_sock:
        env = write_trusted_coi_config("[ssh]\nforward_agent = true\n")
        env["SSH_AUTH_SOCK"] = agent_sock
        container_name, _ = start_background_shell(
            coi_binary, workspace_dir, env, slot=1, debug=False, timeout=180
        )

        # The launching coi process has exited; the relay is a separate process.
        _rc, out = exec_in(coi_binary, container_name, AGENT_PROBE, timeout=120)
        assert KEY_COMMENT in out and "rc=0" in out, (
            f"the relay should still serve after the launch. out: {out}"
        )

        # Deleting the container stops the relay, which removes its socket.
        relay_sock = os.path.join(env["HOME"], ".coi", "run", container_name + ".agent.sock")
        assert os.path.exists(relay_sock), "the relay socket should exist while the container runs"
        subprocess.run(
            [coi_binary, "container", "delete", container_name, "--force"],
            capture_output=True,
            text=True,
            timeout=60,
            env=env,
        )
        deadline = time.time() + 60
        while os.path.exists(relay_sock) and time.time() < deadline:
            time.sleep(1)
        assert not os.path.exists(relay_sock), (
            f"the relay should remove its socket once the container is gone: {relay_sock}"
        )
