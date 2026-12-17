"""
Test for the VM backend - protected paths are enforced by the host immutable bit.

A VM mounts no protect devices. An absent .claude/settings.json is created on
the host as an empty placeholder and made immutable, so the guest (the code user
and root) can neither write, truncate, rename nor remove it. Needs the coi
binary to hold CAP_LINUX_IMMUTABLE (the lane sets it); without it `coi run`
refuses a VM session with protected paths, and this test fails on that.
"""

from pathlib import Path

from support.helpers import has_immutable_capability
from support.vm import coi_run, vm_env

ATTEMPTS = """
# Control: the code user creates an unprotected file, and each actor (the code
# user, root via `sudo -n`) must be able to append to it. A refusal below is then
# the immutable bit and not a missing sudo or a read-only share. Root cannot
# CREATE a file in the workspace: virtiofsd runs with
# --translate-uid=forbid-guest:0:1000 and refuses guest-root creates with EIO,
# so the control is an append to a code-user file.
echo ok > /workspace/control-file; echo "CREATE=$?"
f=/workspace/.claude/settings.json
try() { # try NAME WHO CMD...: print NAME[WHO]=<exit code> and MSG-NAME[WHO]=<stderr>
  n=$1; w=$2; shift 2
  m=$($w "$@" 2>&1 >/dev/null); echo "$n[$w]=$?"; echo "MSG-$n[$w]=$m"
}
for who in "" "sudo -n"; do
  try CONTROL "$who" sh -c "echo ok >> /workspace/control-file"
  try WRITE "$who" sh -c "echo evil >> $f"
  try TRUNCATE "$who" sh -c ": > $f"
  try RENAME "$who" mv $f $f.old
  try REMOVE "$who" rm -f $f
done
test -e $f && echo PLACEHOLDER=present || echo PLACEHOLDER=absent
"""


def result_of(out, what, who):
    line = next((ln for ln in out.splitlines() if ln.startswith(f"{what}[{who}]=")), None)
    assert line is not None, f"no result for {what}[{who}]:\n{out}"
    return line.split("=", 1)[1]


def test_vm_protected_paths_immutable(coi_binary, workspace_dir, cleanup_vms):
    assert has_immutable_capability(coi_binary), (
        "the coi binary lacks CAP_LINUX_IMMUTABLE (sudo setcap cap_linux_immutable=ep <coi>); "
        "a VM with protected paths cannot start without it"
    )
    assert not (Path(workspace_dir) / ".claude").exists(), "the workspace is not empty"

    result = coi_run(coi_binary, workspace_dir, vm_env(protect=True), ATTEMPTS)

    assert result.returncode == 0, f"coi run failed. stderr: {result.stderr}"
    out = result.stdout
    assert "CREATE=0" in out, f"the code user cannot create a file in the workspace:\n{out}"
    assert "PLACEHOLDER=present" in out, f"the placeholder is missing in the guest:\n{out}"
    for who in ("", "sudo -n"):
        who_name = who or "code user"
        assert result_of(out, "CONTROL", who) == "0", (
            f"the {who_name} cannot append to an unprotected file, so its case tests nothing:\n{out}"
        )
        for what in ("WRITE", "TRUNCATE", "RENAME", "REMOVE"):
            assert result_of(out, what, who) != "0", f"the guest could {what} as the {who_name}"
            # EPERM (the immutable bit), not EROFS, EIO or a missing file
            msg = result_of(out, "MSG-" + what, who)
            assert "Operation not permitted" in msg, (
                f"{what} as the {who_name} was not refused with EPERM ({msg!r}):\n{out}"
            )
    placeholder = Path(workspace_dir) / ".claude" / "settings.json"
    assert placeholder.exists() and placeholder.stat().st_size == 0, (
        "the host placeholder is missing or was written"
    )
