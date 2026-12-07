"""
Test for coi df - a stopped container's disk usage and reclaimable space.

Tests that:
1. A stopped coi container is listed with the root disk usage Incus reports
   (state.disk.root.usage), or null when the pool reports none
2. It counts as reclaimable by coi clean
3. --json and the text output give the same counts
"""

import json
import subprocess

from support.helpers import calculate_container_name


def incus_root_usage(name):
    """Return state.disk.root.usage Incus reports for name, or None."""
    result = subprocess.run(
        ["incus", "list", f"^{name}$", "--format=json"],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode == 0, f"incus list failed: {result.stderr}"
    instances = json.loads(result.stdout)
    assert len(instances) == 1, f"want one instance {name}, got: {result.stdout}"
    state = instances[0].get("state") or {}
    disk = state.get("disk") or {}
    return (disk.get("root") or {}).get("usage")


def test_df_stopped_container(coi_binary, cleanup_containers, workspace_dir):
    container_name = calculate_container_name(workspace_dir, 1)

    result = subprocess.run(
        [coi_binary, "container", "launch", "coi-default", container_name],
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert result.returncode == 0, f"Container launch should succeed. stderr: {result.stderr}"

    # A root size sets a btrfs quota, so the pool reports usage.
    result = subprocess.run(
        ["incus", "config", "device", "override", container_name, "root", "size=20GiB"],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.returncode == 0, f"root size override should succeed. stderr: {result.stderr}"

    result = subprocess.run(
        [coi_binary, "container", "stop", container_name],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.returncode == 0, f"Container stop should succeed. stderr: {result.stderr}"

    usage = incus_root_usage(container_name)

    result = subprocess.run(
        [coi_binary, "df", "--json", "--verbose"],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.returncode == 0, f"coi df --json should succeed. stderr: {result.stderr}"
    data = json.loads(result.stdout)

    rows = [r for r in data["resources"] if r["name"] == container_name]
    assert len(rows) == 1, f"want one row for {container_name}, got: {result.stdout}"
    row = rows[0]
    assert row["type"] == "container"
    assert row["status"] == "Stopped"
    assert row["reclaimable"] is True, f"stopped container must be reclaimable: {row}"
    assert row["size_bytes"] == usage, f"size {row['size_bytes']} != Incus usage {usage}"
    if usage is not None:
        assert usage > 0, f"Incus reports usage {usage} for a launched container"
    print(f"Incus root usage of the stopped container: {usage}")

    containers = next(s for s in data["summary"] if s["type"] == "containers")
    assert containers["reclaimable_count"] >= 1, f"summary: {containers}"
    assert containers["reclaim_command"] == "coi clean"

    result = subprocess.run(
        [coi_binary, "df", "--verbose"],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.returncode == 0, f"coi df should succeed. stderr: {result.stderr}"
    lines = result.stdout.splitlines()

    for summary in data["summary"]:
        heading = summary["type"].capitalize()
        text_rows = [line.split() for line in lines if line.startswith(heading + " ")]
        assert len(text_rows) == 1, f"want one {heading} row, got:\n{result.stdout}"
        assert text_rows[0][1] == str(summary["count"]), (
            f"{heading} count differs from JSON {summary['count']}:\n{result.stdout}"
        )

    row_lines = [
        line.split() for line in lines if line.startswith("container ") and container_name in line
    ]
    assert len(row_lines) == 1, f"want one row for {container_name}:\n{result.stdout}"
    assert row_lines[0][-1] == "yes", f"want reclaimable yes:\n{result.stdout}"
