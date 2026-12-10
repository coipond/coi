"""
Test for coi run - a headless prompt run installs [tool] skills.

Tests that:
1. `coi run --prompt` with a trusted [tool] skills entry copies the folder
   into the tool's skills dir (claude: ~/.claude/skills/<folder name>) before
   the agent starts, and the run exits 0.

Flow:
1. Write a skill folder with a SKILL.md outside the workspace
2. Run `coi run --prompt` with the dummy image (installed as `claude`) and a
   trusted config listing the skill
3. Check the install line on stderr; the ephemeral container is gone after
   the run, so the copy is checked in tests/shell/ephemeral/tool_skills_ephemeral.py
"""

import subprocess

from support.helpers import write_trusted_coi_config, write_workspace_container_config


def test_run_prompt_installs_skills(
    coi_binary, cleanup_containers, workspace_dir, dummy_image, tmp_path
):
    """The prompt run's tool seed installs the configured skill."""
    # === Phase 1: a skill folder on the host ===
    skill = tmp_path / "triage"
    skill.mkdir()
    (skill / "SKILL.md").write_text("---\nname: triage\ndescription: coi e2e skill\n---\n")
    write_workspace_container_config(workspace_dir, image=dummy_image)
    env = write_trusted_coi_config(f'[tool]\nskills = ["{skill}"]\n')

    # === Phase 2: headless prompt run ===
    result = subprocess.run(
        [coi_binary, "run", "--workspace", workspace_dir, "--prompt", "say hello and exit"],
        capture_output=True,
        text=True,
        timeout=180,
        stdin=subprocess.DEVNULL,
        env=env,
    )

    # === Phase 3: the skill was installed ===
    assert result.returncode == 0, (
        f"prompt run should exit 0. Got {result.returncode}. stderr:\n{result.stderr}"
    )
    assert f"Installing skill {skill} -> /home/code/.claude/skills/triage" in result.stderr, (
        f"expected the skill install line:\n{result.stderr}"
    )
