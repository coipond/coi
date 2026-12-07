"""
Test for coi run - open mode refuses to start when it cannot enforce
block_metadata_endpoint (the default): without usable nft (use_sudo = false)
the metadata reject cannot go in.

Tests that:
1. coi run exits non-zero and the command never runs
2. The error says why (nft is not usable) and how to fix it
   (block_metadata_endpoint = false)
3. The ephemeral container is deleted
"""

import subprocess

from support.helpers import calculate_container_name, write_trusted_coi_config
from support.monitoring import container_absent

SENTINEL = "OPEN_NO_NFT_RAN_4410"


def test_run_open_metadata_block_needs_nft(coi_binary, workspace_dir, cleanup_containers):
    """
    Flow:
    1. coi run in open mode with use_sudo = false (trusted config,
       block_metadata_endpoint default)
    2. Verify it fails before the command runs, with the reason and the fix
    3. Verify the container is gone
    """
    env = write_trusted_coi_config('[network]\nmode = "open"\nuse_sudo = false\n')
    result = subprocess.run(
        [coi_binary, "run", "--workspace", workspace_dir, "--", "echo", SENTINEL],
        capture_output=True,
        text=True,
        timeout=180,
        env=env,
    )
    output = result.stdout + result.stderr
    assert result.returncode != 0, f"coi run must fail without usable nft. Output:\n{output}"
    assert SENTINEL not in result.stdout, f"the command must not run. Output:\n{output}"
    assert "cannot block the cloud metadata endpoint" in output, output
    assert "nft is not usable" in output, output
    assert "block_metadata_endpoint = false" in output, output
    assert container_absent(calculate_container_name(workspace_dir, 1)), (
        f"the ephemeral container must be deleted. Output:\n{output}"
    )
