"""
Test for the VM backend - a file written in the guest is owned by the host user.

A VM shares the workspace over virtiofs and maps the host user to the guest's
code user with raw.idmap, so what the code user writes lands on the host as the
host user (not as root, not as an unmapped id).
"""

import os
from pathlib import Path

from support.vm import coi_run, vm_env


def test_vm_workspace_file_owned_by_host_user(coi_binary, workspace_dir, cleanup_vms):
    result = coi_run(
        coi_binary,
        workspace_dir,
        vm_env(),
        "id -u; echo from-guest > /workspace/guest-file.txt",
    )

    assert result.returncode == 0, f"coi run failed. stderr: {result.stderr}"
    assert result.stdout.strip().splitlines()[0] == "1000", (
        f"the command should run as the code user (uid 1000). stdout: {result.stdout}"
    )

    written = Path(workspace_dir) / "guest-file.txt"
    assert written.read_text() == "from-guest\n", "the guest's file is not on the host"
    st = written.stat()
    assert (st.st_uid, st.st_gid) == (os.getuid(), os.getgid()), (
        f"the file is owned by {st.st_uid}:{st.st_gid}, want the host user {os.getuid()}:{os.getgid()}"
    )
