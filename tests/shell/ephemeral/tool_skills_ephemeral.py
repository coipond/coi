"""
Test for coi shell - [tool] skills copies host skill folders into the tool.

Tests that:
1. Each folder listed in trusted [tool] skills lands in the selected tool's
   skills dir (claude: ~/.claude/skills/<folder name>) with its files;
2. The copy and the skills dir coi creates belong to the code user, and the
   copied files are read-only;
3. A listed path that is not a directory is skipped with a warning naming it.

Flow:
1. Write a skill folder with a SKILL.md outside the workspace
2. Start coi shell --background with a trusted config listing it and a
   missing path
3. Read the skill back from the container as the code user
"""

from support.helpers import exec_as_code_user, start_background_shell, write_trusted_coi_config


def test_tool_skills_installed(coi_binary, cleanup_containers, workspace_dir, tmp_path):
    """Trusted [tool] skills are copied into ~/.claude/skills."""
    # === Phase 1: a skill folder on the host ===
    skill = tmp_path / "release-notes"
    skill.mkdir()
    (skill / "SKILL.md").write_text(
        "---\nname: release-notes\ndescription: coi e2e skill\n---\nskill body\n"
    )
    missing = tmp_path / "missing-skill"
    env = write_trusted_coi_config(f'[tool]\nskills = ["{skill}", "{missing}"]\n')

    # === Phase 2: start the session ===
    container_name, result = start_background_shell(coi_binary, workspace_dir, env, slot=1)
    assert f"Skipping skill {missing}: not a directory" in result.stderr, (
        f"expected a warning for the missing skill:\n{result.stderr}"
    )

    # === Phase 3: the skill is in the tool's skills dir ===
    body = exec_as_code_user(
        container_name, "cat", "/home/code/.claude/skills/release-notes/SKILL.md"
    )
    assert body.returncode == 0, f"skill not installed: {body.stderr}"
    assert "skill body" in body.stdout

    owners = exec_as_code_user(
        container_name,
        "stat",
        "-c",
        "%U",
        "/home/code/.claude/skills",
        "/home/code/.claude/skills/release-notes",
        "/home/code/.claude/skills/release-notes/SKILL.md",
    )
    assert owners.returncode == 0, owners.stderr
    assert owners.stdout.split() == ["code", "code", "code"], (
        f"skill files must belong to the code user, got {owners.stdout!r}"
    )

    writable = exec_as_code_user(
        container_name, "test", "-w", "/home/code/.claude/skills/release-notes/SKILL.md"
    )
    assert writable.returncode == 1, "the copied SKILL.md must be read-only"
