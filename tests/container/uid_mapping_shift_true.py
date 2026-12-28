"""
Test for coi shell --background - workspace mount with shift=true.

When code_uid matches the host UID, decideUIDMapping picks shift=true for the
workspace mount — the mapping a normal Linux user gets. The test pins code_uid
to the host UID, so it runs for any host UID (CI runners are 1001) instead of
skipping.

Tests that:
1. The workspace device keeps shift=true after the start and raw.idmap stays
   unset (a silent shift→raw.idmap fallback can also get ownership right)
2. A host-created file is owned by the code user inside the container
3. The code user can read, create and overwrite files in /workspace
4. A code-created file is owned by the host user on the host
"""

import os
import subprocess

from support.helpers import (
    calculate_container_name,
    container_config_get,
    container_device_get,
    exec_in,
    extract_container_name,
    write_trusted_coi_config,
)


def test_workspace_write_access_shift_true(coi_binary, cleanup_containers, workspace_dir):
    """
    Test that a shift=true workspace mount maps ownership in both directions.

    Flow:
    1. Write a host-owned file into the workspace
    2. Start a session with code_uid set to the host UID (the shift=true path)
    3. Assert the workspace device has shift=true and raw.idmap is unset
    4. As the code user: read the host file, create a file, overwrite the
       host file; assert the host file is owned by the code user in the container
    5. Assert the code-created file is owned by the host user on the host
    """
    host_uid = os.getuid()

    # === Phase 1: Host file in the workspace ===

    hostfile = os.path.join(workspace_dir, "coi-shift-hostfile.txt")
    with open(hostfile, "w") as f:
        f.write("written-by-host")

    # === Phase 2: Start a session with code_uid = host UID ===

    env = write_trusted_coi_config(f"[incus]\ncode_uid = {host_uid}\n")
    result = subprocess.run(
        [coi_binary, "shell", "--workspace", workspace_dir, "--background"],
        capture_output=True,
        text=True,
        timeout=180,
        env=env,
    )
    assert result.returncode == 0, (
        f"coi shell --background should succeed. stderr: {result.stderr}\nstdout: {result.stdout}"
    )
    # Read the actual launched name; fall back to the derived slot-1 name.
    container_name = extract_container_name(result) or calculate_container_name(workspace_dir, 1)

    try:
        # === Phase 3: The mapping is shift=true, not a raw.idmap fallback ===

        shift = container_device_get(container_name, "workspace", "shift")
        assert shift == "true", (
            f"workspace device must carry shift=true when code_uid matches the host UID, "
            f"got {shift!r}; a missing shift means the session did not take the shift=true path"
        )
        idmap = container_config_get(container_name, "raw.idmap")
        assert not idmap, (
            f"raw.idmap must stay unset on the shift=true path, got {idmap!r}; "
            f"a value means the start fell back from shift to raw.idmap"
        )

        # === Phase 4: Code-user access inside the container ===

        rc, out = exec_in(
            coi_binary,
            container_name,
            "echo hostfile_owner=$(stat -c %u /workspace/coi-shift-hostfile.txt) && "
            "grep -q written-by-host /workspace/coi-shift-hostfile.txt && "
            "echo created-by-code > /workspace/coi-shift-codefile.txt && "
            "echo overwritten-by-code > /workspace/coi-shift-hostfile.txt && echo WRITE_OK",
            user=host_uid,
        )
        assert rc == 0 and "WRITE_OK" in out, (
            f"code user (uid {host_uid}) must be able to read, create and overwrite files "
            f"under /workspace with shift=true; rc={rc}, output={out!r}"
        )
        assert f"hostfile_owner={host_uid}" in out, (
            f"host file must be owned by the code user (uid {host_uid}) inside the "
            f"container; output={out!r}"
        )

        # === Phase 5: Host-side ownership round-trip ===

        codefile = os.path.join(workspace_dir, "coi-shift-codefile.txt")
        assert os.path.exists(codefile), "code-created file should appear on the host workspace"
        assert os.stat(codefile).st_uid == host_uid, (
            f"host should see the code-created file owned by host UID {host_uid}, "
            f"got {os.stat(codefile).st_uid}"
        )
        with open(hostfile) as f:
            assert f.read().strip() == "overwritten-by-code", (
                "the code user's overwrite should be visible on the host file"
            )
    finally:
        subprocess.run(
            [coi_binary, "container", "delete", container_name, "--force"],
            capture_output=True,
            timeout=30,
        )
