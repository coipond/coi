"""coi shell --resume into a new container with a read-only mount in ~/.claude.

When the session ends with the container still running, the save tars
~/.claude out of it (PullDirectoryTar), and tar crosses mount points: the
contents of a read-only mount at ~/.claude/skills are saved with the session.
On --resume into a new container, restoreSessionData pushes the whole saved
dir back with `incus file push -r`. The push reaches skills/, which is the
read-only mount again in the new container, fails, and stops: whatever the
walk had not reached yet is not restored. Then its `chown -R ~/.claude` fails
with EROFS too. Both only log "Could not restore session data", so the
session resumes with part of its history missing.

The test writes one file that sorts before skills/ and one after it, ends the
session with the container running, resumes into a new container, and asserts
both files are back and the mount still holds the host's content, read-only.
"""

import shutil
import subprocess
import time
from pathlib import Path

from pexpect import EOF, TIMEOUT

from support.helpers import (
    calculate_container_name,
    child_output,
    exec_in,
    session_for_container,
    spawn_coi,
    start_background_shell,
    wait_for_container_ready,
    wait_for_prompt,
    write_trusted_coi_config,
)
from support.tool_config import assert_read_only

SESSIONS_DIR = Path.home() / ".coi" / "sessions-claude"
SKILLS = "/home/code/.claude/skills"
# "projects" sorts before "skills", "todos" after it.
BEFORE = "/home/code/.claude/projects/coi-test/before.txt"
AFTER = "/home/code/.claude/todos/coi-test-after.txt"


def test_resume_with_readonly_mount_under_tool_config(
    coi_binary, cleanup_containers, workspace_dir, tmp_path
):
    skills = tmp_path / "skills"
    (skills / "demo").mkdir(parents=True)
    (skills / "demo" / "SKILL.md").write_text("demo skill\n")
    env = write_trusted_coi_config(
        f"""
[[mounts.default]]
host = "{skills}"
container = "{SKILLS}"
readonly = true
"""
    )
    env["COI_USE_DUMMY"] = "1"
    container_name = calculate_container_name(workspace_dir, 1)

    # Session 1: write history around skills/, exit bash with the container
    # running so the save takes the tar path.
    child = spawn_coi(coi_binary, ["shell"], cwd=workspace_dir, env=env, timeout=120)
    try:
        wait_for_container_ready(child, timeout=60)
        wait_for_prompt(child, timeout=90)
        child.send("exit")
        time.sleep(0.3)
        child.send("\x0d")
        time.sleep(3)

        rc, out = exec_in(
            coi_binary,
            container_name,
            f"mkdir -p $(dirname {BEFORE}) $(dirname {AFTER}) && "
            f"echo before > {BEFORE} && echo after > {AFTER}",
            user=1000,
        )
        assert rc == 0, f"writing history in ~/.claude should succeed:\n{out}"

        child.send("exit")
        time.sleep(0.3)
        child.send("\x0d")
        try:
            child.expect(EOF, timeout=60)
        except TIMEOUT:
            pass
        out1 = child_output(child)
    finally:
        try:
            child.close(force=False)
        except Exception:
            child.close(force=True)
        subprocess.run(
            [coi_binary, "container", "delete", container_name, "--force"],
            capture_output=True,
            timeout=30,
        )

    session_id = session_for_container(SESSIONS_DIR, container_name)
    assert session_id, f"session 1 should be saved. Output:\n{out1}"
    try:
        # Session 2: resume into a new container.
        name2, result = start_background_shell(
            coi_binary,
            str(workspace_dir),
            env,
            slot=1,
            timeout=180,
            extra_args=(f"--resume={session_id}",),
        )
        output = result.stdout + result.stderr

        code, out = exec_in(coi_binary, name2, f"cat {SKILLS}/demo/SKILL.md")
        assert code == 0 and "demo skill" in out, f"read-only mount missing: {out}"
        assert_read_only(coi_binary, name2, SKILLS)

        for path, content in ((BEFORE, "before"), (AFTER, "after")):
            code, out = exec_in(coi_binary, name2, f"cat {path}")
            assert code == 0 and content in out, (
                f"{path} should be restored on resume: {out}\nresume output:\n{output}"
            )
        assert "Could not restore session data" not in output, output
    finally:
        shutil.rmtree(SESSIONS_DIR / session_id, ignore_errors=True)
