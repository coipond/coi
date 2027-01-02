"""
Test for coi run - the forwarded SSH agent lists keys and signs, and refuses
the rest.

With [ssh] forward_agent = true the container reaches the host agent through a
host relay that passes identity listing (request 11), signing (request 13) and
the session-bind extension (request 27 under the name
session-bind@openssh.com). Every other agent request is answered with
SSH_AGENT_FAILURE (5) and never reaches the host agent.

Tests that:
1. `ssh-add -l` in the container lists the host agent's key
2. a direct protocol probe from the container: listing answers, signing returns
   a signature, and remove-all is refused
3. the host agent still holds the key afterwards (the refused request never
   touched it)
"""

import shutil
import subprocess
from pathlib import Path

import pytest

from support.helpers import AGENT_KEY_COMMENT as KEY_COMMENT
from support.helpers import AGENT_PROBE as LIST_PROBE
from support.helpers import (
    host_ssh_agent,
    run_coi_in_workspace,
    write_trusted_coi_config,
)

# A node script that speaks the SSH agent protocol straight to the forwarded
# socket: request identities (11), sign with the first key (13), remove all
# identities (19). Prints LIST_OK / SIGN_OK / REFUSED, FAIL <why> otherwise.
AGENT_PROBE_JS = """
const net = require("net");
const sock = net.connect("/tmp/ssh-agent.sock");
let buf = Buffer.alloc(0);
let step = 0;
const fail = (why) => {
  console.log("FAIL " + why);
  process.exit(1);
};
const timer = setTimeout(() => fail("timeout"), 15000);
const r0 = (r) => (r.length ? r[0] : 0);
const u32 = (n) => {
  const b = Buffer.alloc(4);
  b.writeUInt32BE(n);
  return b;
};
const send = (type, body) => {
  const p = Buffer.concat([Buffer.from([type]), body]);
  sock.write(Buffer.concat([u32(p.length), p]));
};
sock.on("error", (e) => fail("connect " + e.message));
sock.on("data", (d) => {
  buf = Buffer.concat([buf, d]);
  while (buf.length >= 4) {
    const n = buf.readUInt32BE(0);
    if (buf.length < 4 + n) break;
    const reply = buf.subarray(4, 4 + n);
    buf = buf.subarray(4 + n);
    if (step === 0) {
      if (r0(reply) !== 12) fail("identities type " + r0(reply));
      if (reply.readUInt32BE(1) < 1) fail("agent lists no keys");
      const blobLen = reply.readUInt32BE(5);
      const blob = reply.subarray(9, 9 + blobLen);
      console.log("LIST_OK");
      step = 1;
      send(13, Buffer.concat([u32(blob.length), blob, u32(4), Buffer.from("data"), u32(0)]));
    } else if (step === 1) {
      if (r0(reply) !== 14) fail("sign type " + r0(reply));
      console.log("SIGN_OK");
      step = 2;
      send(19, Buffer.alloc(0));
    } else {
      if (r0(reply) !== 5) fail("remove-all not refused, type " + r0(reply));
      console.log("REFUSED");
      clearTimeout(timer);
      process.exit(0);
    }
  }
});
send(11, Buffer.alloc(0));
"""

PROBE = LIST_PROBE + "; node /workspace/agent_probe.js; echo probe_rc=$?"


@pytest.mark.skipif(shutil.which("ssh-agent") is None, reason="ssh-agent not installed on host")
def test_run_agent_forward_list_and_sign(coi_binary, cleanup_containers, workspace_dir):
    """
    Flow:
    1. Start a host ssh-agent with a throwaway key
    2. coi run with forward_agent = true: ssh-add -l lists the key, a protocol
       probe lists and signs but remove-all is refused
    3. The host agent still holds the key
    """
    (Path(workspace_dir) / "agent_probe.js").write_text(AGENT_PROBE_JS)
    with host_ssh_agent(KEY_COMMENT) as agent_sock:
        env = write_trusted_coi_config("[ssh]\nforward_agent = true\n")
        env["SSH_AUTH_SOCK"] = agent_sock
        r = run_coi_in_workspace(
            coi_binary, workspace_dir, ["sh", "-c", PROBE], env=env, timeout=180
        )
        assert r.returncode == 0, f"run should succeed. stderr: {r.stderr}"
        assert KEY_COMMENT in r.stdout and "rc=0" in r.stdout, (
            f"the container should list the host agent's key. stdout:\n{r.stdout}"
        )
        assert "LIST_OK" in r.stdout and "SIGN_OK" in r.stdout and "REFUSED" in r.stdout, (
            f"list and sign should pass, remove-all should be refused. stdout:\n{r.stdout}"
        )
        assert "probe_rc=0" in r.stdout, (
            f"the protocol probe should pass. stdout:\n{r.stdout}\nstderr:\n{r.stderr}"
        )

        # The refused remove-all never reached the host agent: it still holds
        # the key.
        listed = subprocess.run(
            ["ssh-add", "-l"],
            capture_output=True,
            text=True,
            timeout=30,
            env={**env, "SSH_AUTH_SOCK": agent_sock},
        )
        assert listed.returncode == 0 and KEY_COMMENT in listed.stdout, (
            f"the host agent must still hold the key. out: {listed.stdout} err: {listed.stderr}"
        )
