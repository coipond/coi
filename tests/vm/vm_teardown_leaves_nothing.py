"""
Test for the VM backend - teardown leaves no instance and no firewall rule.

After a `coi run` in restricted mode the VM is deleted and no nft rule keeps its
address or its name.
"""

import re
import subprocess
import time
from pathlib import Path

from support.vm import launched_instance, vm_env


def _mentions(text, needle):
    """Whole-token match: 10.0.0.6 is not mentioned by a rule for 10.0.0.63."""
    return re.search(r"(^|[^0-9A-Za-z._:-])" + re.escape(needle) + r"($|[^0-9A-Za-z._:-])", text)


def _lines(ruleset):
    """The ruleset's lines without their packet counters, as a set."""
    return {re.sub(r"packets \d+ bytes \d+", "", ln).strip() for ln in ruleset.splitlines()}


def _ruleset():
    return subprocess.run(
        ["sudo", "-n", "nft", "list", "ruleset"], capture_output=True, text=True, check=True
    ).stdout


def test_vm_teardown_leaves_nothing(coi_binary, workspace_dir, cleanup_vms, tmp_path):
    # Rules that were there before (another session's, on an address the DHCP
    # lease recycles) are not this VM's leftovers.
    before = _lines(_ruleset())
    # While the run is alive the VM's rules are in: the guest signals through the
    # shared workspace, and the ruleset is read then (the red control).
    script = (
        "ip -4 -o addr show eth0 | awk '{print \"ADDR=\" $4}'; "
        "echo READY > /workspace/.vm-up; sleep 10"
    )
    proc = subprocess.Popen(
        [coi_binary, "run", "--workspace", workspace_dir, "sh", "-c", script],
        env=vm_env(),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    marker = Path(workspace_dir) / ".vm-up"
    during = None
    deadline = time.time() + 300
    while time.time() < deadline and proc.poll() is None:
        if marker.exists():
            during = _ruleset()
            break
        time.sleep(0.2)
    stdout, stderr = proc.communicate(timeout=300)
    assert proc.returncode == 0, f"coi run failed. stderr: {stderr}"
    result = subprocess.CompletedProcess(proc.args, 0, stdout, stderr)
    name = launched_instance(result)
    m = re.search(r"^ADDR=(\d+\.\d+\.\d+\.\d+)/", result.stdout, re.M)
    assert m, f"no guest address in the output: {result.stdout}"
    address = m.group(1)
    # Red control: the rules exist while the VM runs, so "gone" below means removed.
    assert during is not None, "the run ended before the ruleset could be read mid-session"
    assert _mentions(during, name) or _mentions(during, address), (
        f"no nft rule names {name} or {address} while it runs; the check below would pass vacuously"
    )

    listed = subprocess.run(
        ["incus", "list", "--format", "csv", "--columns", "n"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.split()
    assert name not in listed, f"the VM {name} still exists after the run"

    new_rules = [
        ln
        for ln in _ruleset().splitlines()
        if re.sub(r"packets \d+ bytes \d+", "", ln).strip() not in before
    ]
    for needle in (name, address):
        left = [ln for ln in new_rules if _mentions(ln, needle)]
        assert not left, f"the nft ruleset still mentions {needle}:\n" + "\n".join(left)
