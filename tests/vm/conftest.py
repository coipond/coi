"""Fixtures for tests/vm."""

import subprocess

import pytest

from support.helpers import calculate_container_name, get_container_list


@pytest.fixture
def cleanup_vms(workspace_dir, coi_binary):
    """Delete any instance a test left for its workspace (slots 1-10).

    Unlike the shared cleanup_containers fixture this never runs
    `tmux kill-server`: the VM tests are not interactive and must not touch
    the tmux sessions of whoever runs them.
    """
    yield
    mine = {calculate_container_name(workspace_dir, slot) for slot in range(1, 11)}
    for name in get_container_list():
        if name in mine:
            subprocess.run(
                [coi_binary, "container", "delete", name, "--force"],
                capture_output=True,
                timeout=60,
                check=False,
            )
