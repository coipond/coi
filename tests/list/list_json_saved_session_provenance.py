"""
Test for coi list --all --format json - saved-session provenance.

A saved session records what produced it (the coi build, the tool and the image
it was created from) in metadata.json, and `coi list --all --format json` shows
those fields on its saved_sessions entry with snake_case keys.

Tests that:
1. A session saved by the running coi records coi_version, tool, image_alias
   and image_fingerprint in metadata.json.
2. `coi list --all --format json` carries those four fields on that session's
   entry and uses snake_case keys (id, saved_at, workspace) on every entry.
"""

import json
import time

from support.helpers import (
    CLAUDE_SESSIONS_DIR,
    calculate_container_name,
    exit_tool_and_poweroff,
    image_fingerprint,
    metadata_for_container,
    run_coi_command,
    session_for_container,
    spawn_coi,
    wait_for_container_ready,
    wait_for_prompt,
)

PROVENANCE_KEYS = ("coi_version", "tool", "image_alias", "image_fingerprint")


def _wait_for_saved_session(container_name, timeout=60):
    """Return the id of the saved session whose metadata names container_name,
    polling until the deadline (coi writes it during cleanup)."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        session_id = session_for_container(CLAUDE_SESSIONS_DIR, container_name)
        if session_id is not None:
            return session_id
        time.sleep(0.5)
    raise AssertionError(f"session for {container_name} not saved within {timeout}s")


def test_list_json_saved_session_provenance(coi_binary, cleanup_containers, workspace_dir):
    """
    Flow:
    1. Run one ephemeral session (dummy tool) to the end (poweroff saves it)
    2. metadata.json records the four provenance fields
    3. coi list --all --format json: snake_case keys on every entry, the four
       provenance fields on this session's entry
    """
    container_name = calculate_container_name(workspace_dir, 1)

    # === Phase 1: run one ephemeral session to the end ===

    child = spawn_coi(
        coi_binary, ["shell"], cwd=workspace_dir, env={"COI_USE_DUMMY": "1"}, timeout=120
    )
    wait_for_container_ready(child, timeout=60)
    wait_for_prompt(child, timeout=90)
    exit_tool_and_poweroff(child)

    # === Phase 2: metadata.json records the provenance ===

    session_id = _wait_for_saved_session(container_name)
    meta = metadata_for_container(CLAUDE_SESSIONS_DIR, container_name)
    assert meta is not None, f"saved session {session_id} has no metadata.json"

    reported = json.loads(run_coi_command(coi_binary, "version", "--format=json").stdout)
    # coi stores the raw build version; `coi version` prefixes a single "v".
    assert meta["coi_version"].lstrip("v") == reported["version"].lstrip("v"), (
        f"coi_version {meta.get('coi_version')!r} != coi version {reported['version']!r}"
    )
    assert meta["tool"] == "claude", f"tool = {meta.get('tool')!r}"
    assert meta["image_alias"] == "coi-default", f"image_alias = {meta.get('image_alias')!r}"
    expected_fp = image_fingerprint("coi-default")
    assert expected_fp, "coi-default image not found"
    assert meta["image_fingerprint"] == expected_fp, (
        f"image_fingerprint {meta.get('image_fingerprint')!r} != coi-default {expected_fp!r}"
    )

    # === Phase 3: coi list --all --format json ===

    result = run_coi_command(coi_binary, "list", "--all", "--format=json")
    assert result.returncode == 0, f"coi list --all failed: {result.stderr}"
    entries = json.loads(result.stdout).get("saved_sessions", [])

    mine = [e for e in entries if e.get("id") == session_id]
    assert mine, f"session {session_id} not in saved_sessions: {entries}"
    mine = mine[0]

    # Key casing is the serialization contract: snake_case on every entry.
    for entry in entries:
        for key in ("id", "saved_at", "workspace"):
            assert key in entry, f"entry missing {key}: {entry}"
        for go_key in ("ID", "SavedAt", "Workspace"):
            assert go_key not in entry, f"entry has Go key {go_key!r}: {entry}"

    # The four-field check is scoped to this session: other saved sessions in
    # the lane are not this test's to assert on and may omit provenance.
    for key in PROVENANCE_KEYS:
        assert key in mine, f"my entry missing {key}: {mine}"
        assert mine[key] == meta[key], f"list {key} {mine[key]!r} != metadata {meta[key]!r}"
