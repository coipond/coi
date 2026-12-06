"""
A persistent container does not start when a [[mounts]] source now resolves to
a different directory than when the mount was added.

Flow: the mount source is a symlink to dir a. Run 1 creates the persistent
container; run 2 reuses it unchanged; then the symlink is pointed at dir b and
run 3 must refuse to start the container.
"""

import subprocess
import uuid

from support.helpers import (
    calculate_container_name,
    write_trusted_coi_config,
)

REFUSAL = "mount source now resolves to a different directory"


def test_mount_source_retarget_refused(coi_binary, tmp_path):
    session_name = f"mountsrc-{uuid.uuid4().hex[:8]}"
    container = calculate_container_name("", 1, session_name=session_name)

    ws = tmp_path / "ws"
    ws.mkdir()
    dir_a = tmp_path / "a"
    dir_a.mkdir()
    (dir_a / "MARK").write_text("A\n")
    dir_b = tmp_path / "b"
    dir_b.mkdir()
    (dir_b / "MARK").write_text("B\n")
    link = tmp_path / "data"
    link.symlink_to(dir_a)
    mount_container = "/mnt/mountsrc"

    env = write_trusted_coi_config(f"""
[container]
image = "coi-default"
persistent = true
session_name = "{session_name}"

[[mounts]]
host = "{link}"
container = "{mount_container}"
""")

    def run():
        return subprocess.run(
            [
                coi_binary,
                "run",
                "--workspace",
                str(ws),
                "--slot",
                "1",
                "--",
                "cat",
                f"{mount_container}/MARK",
            ],
            capture_output=True,
            text=True,
            timeout=240,
            env=env,
        )

    try:
        r1 = run()
        assert r1.returncode == 0, f"run 1 failed. stderr: {r1.stderr}"
        assert "A" in r1.stdout, f"run 1 stdout: {r1.stdout}\nstderr: {r1.stderr}"

        r2 = run()
        assert r2.returncode == 0, f"unchanged reuse failed. stderr: {r2.stderr}"
        assert "A" in r2.stdout, f"run 2 stdout: {r2.stdout}\nstderr: {r2.stderr}"
        assert REFUSAL not in r2.stderr, f"run 2 stderr: {r2.stderr}"

        link.unlink()
        link.symlink_to(dir_b)

        r3 = run()
        assert r3.returncode != 0, (
            f"retargeted mount source must be refused. stdout: {r3.stdout}\nstderr: {r3.stderr}"
        )
        assert REFUSAL in r3.stderr, f"run 3 stderr: {r3.stderr}"
        assert str(dir_b) in r3.stderr, f"run 3 stderr: {r3.stderr}"
        assert "B" not in r3.stdout, f"run 3 stdout: {r3.stdout}"
    finally:
        subprocess.run(
            ["incus", "--project", "default", "delete", container, "--force"],
            capture_output=True,
            timeout=60,
        )
