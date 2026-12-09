"""
Test for coi shell - a --resume=<id> session id wins over --continue.

Tests that:
1. `coi shell --resume=<older> --continue` resumes <older>, not the latest
   session, and warns "Warning: resuming session <older> from --resume;
   ignoring bare --continue"
2. `coi shell --continue --resume=<older>` (the other flag order) does the same
3. `coi shell --resume=<older> --continue=<newer>` resumes <older> and warns
   "...; ignoring --continue=<newer>"

A fake HOME keeps the saved sessions (~/.coi/sessions-claude) to this test.
"""

import os

from support.helpers import kill_workspace_containers, saved_sessions, start_background_shell


def _older_and_latest(sessions_dir, workspace_dir):
    """(older, latest) session ids of the two saved sessions, by saved_at."""
    sessions = saved_sessions(sessions_dir, workspace_dir)
    assert len(sessions) == 2, f"expected two saved sessions, got: {list(sessions)}"
    older, latest = sorted(sessions, key=lambda sid: sessions[sid]["saved_at"])
    assert sessions[older]["saved_at"] != sessions[latest]["saved_at"], (
        f"the two sessions share saved_at, so neither is the latest: {sessions}"
    )
    return older, latest


def _assert_resumes(coi_binary, workspace_dir, env, older, args, ignored):
    """Run coi shell --background with args; assert it resumes older with the
    warning naming ignored and no auto-detect, then kill the container."""
    _, result = start_background_shell(coi_binary, workspace_dir, env, extra_args=args)
    shown = " ".join(args)
    warning = f"Warning: resuming session {older} from --resume; ignoring {ignored}"
    assert warning in result.stderr, f"{shown} should warn {warning!r}:\n{result.stderr}"
    assert f"Resuming session: {older}" in result.stderr, (
        f"{shown} should resume {older}, not the latest session:\n{result.stderr}"
    )
    assert "Auto-detected session" not in result.stderr, (
        f"{shown} should not auto-detect the latest session:\n{result.stderr}"
    )
    kill_workspace_containers(coi_binary, workspace_dir, env)


def test_resume_id_wins_over_continue(coi_binary, cleanup_containers, workspace_dir, tmp_path):
    """
    A --resume=<id> session id wins over a bare --continue in either order and
    over --continue=<other>, with a warning naming the ignored flag.

    Flow:
    1. Two coi shell --background runs, each ended by coi kill: two saved
       sessions with different saved_at
    2. --resume=<older> --continue: "Resuming session: <older>", the warning,
       no auto-detect of the latest
    3. --continue --resume=<older>: the same
    4. --resume=<older> --continue=<latest>: "Resuming session: <older>",
       "ignoring --continue=<latest>"
    Each resume saves its session again, so the older one is re-read per phase.
    """
    fake_home = tmp_path / "fake_home"
    fake_home.mkdir()
    env = {**os.environ, "HOME": str(fake_home), "COI_USE_DUMMY": "1"}
    sessions_dir = fake_home / ".coi" / "sessions-claude"

    # === Phase 1: two saved sessions ===

    for _ in range(2):
        start_background_shell(coi_binary, workspace_dir, env, slot=1)
        kill_workspace_containers(coi_binary, workspace_dir, env)

    # === Phase 2: --resume=<older> --continue ===

    older, _ = _older_and_latest(sessions_dir, workspace_dir)
    _assert_resumes(
        coi_binary,
        workspace_dir,
        env,
        older,
        (f"--resume={older}", "--continue"),
        "bare --continue",
    )

    # === Phase 3: --continue --resume=<older> ===

    older, _ = _older_and_latest(sessions_dir, workspace_dir)
    _assert_resumes(
        coi_binary,
        workspace_dir,
        env,
        older,
        ("--continue", f"--resume={older}"),
        "bare --continue",
    )

    # === Phase 4: --resume=<older> --continue=<latest> ===

    older, latest = _older_and_latest(sessions_dir, workspace_dir)
    _assert_resumes(
        coi_binary,
        workspace_dir,
        env,
        older,
        (f"--resume={older}", f"--continue={latest}"),
        f"--continue={latest}",
    )
