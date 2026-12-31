"""
Test for coi run - a canary never overwrites a file that already exists.

Tests that:
1. A ~/.aws/credentials.bak made before canary_files was turned on keeps its
   content
2. It is not in user.coi.canaries, while the other two canary files are
"""

import hashlib
import subprocess

from support.helpers import (
    calculate_container_name,
    wait_for_incus_status,
    write_trusted_coi_config,
)
from support.monitoring import (
    CANARY_PATHS,
    CANARY_PROBE,
    canary_config,
    probed_canary_hashes,
    recorded_canaries,
)

PERSISTENT = "[container]\npersistent = true\n\n"
OWN_PATH = "/home/code/.aws/credentials.bak"
OWN_CONTENT = "my own backup"


def test_canary_files_existing_file_kept(coi_binary, cleanup_containers, workspace_dir):
    """
    Flow:
    1. Make the file in a persistent container without canary files
    2. Run again in the same container with canary_files = true
    3. Compare the file's hash and check the record
    """
    container_name = calculate_container_name(workspace_dir, 1)

    def run(config, script):
        return subprocess.run(
            [
                coi_binary,
                "run",
                "--workspace",
                workspace_dir,
                "--slot",
                "1",
                "--",
                "bash",
                "-c",
                script,
            ],
            capture_output=True,
            text=True,
            timeout=240,
            env=write_trusted_coi_config(PERSISTENT + config),
        )

    # === Phase 1: Make the file ===
    first = run(
        canary_config(canary_files="false"),
        f"mkdir -p ~/.aws && printf '{OWN_CONTENT}' > {OWN_PATH}",
    )
    assert first.returncode == 0, first.stderr
    assert wait_for_incus_status(container_name, "STOPPED") == "STOPPED", "container not kept"

    # === Phase 2: Run with canary files on ===
    second = run(canary_config(canary_files="true"), CANARY_PROBE)
    assert second.returncode == 0, second.stderr

    # === Phase 3: Check the file and the record ===
    hashes = probed_canary_hashes(second.stdout)
    assert hashes.get(OWN_PATH) == hashlib.sha256(OWN_CONTENT.encode()).hexdigest(), second
    assert f"Skipped canary file {OWN_PATH}: a file exists there" in second.stderr
    recorded = recorded_canaries(container_name)
    assert sorted(recorded) == sorted(p for p in CANARY_PATHS if p != OWN_PATH)
    assert recorded == {p: h for p, h in hashes.items() if p != OWN_PATH}
