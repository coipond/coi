"""
Test for coi shell - [tool] skills with a mount at the tool's skills dir.

Tests that:
1. A read-write [[mounts]] entry at the tool's skills dir
   (~/.claude/skills) skips the [tool] skills install with a warning: coi
   must not delete or rewrite the host's own files through the mount;
2. The host folder behind the mount is unchanged after the launch.

Flow:
1. Write a host folder holding a skill and a loose file
2. Start coi shell --background with a trusted config that mounts the folder
   at ~/.claude/skills and lists a skill inside it
3. Read the warning on stderr and check the host folder from the host
"""

from support.helpers import start_background_shell, write_trusted_coi_config


def test_tool_skills_skipped_under_mount(coi_binary, cleanup_containers, workspace_dir, tmp_path):
    """A mount at the skills dir skips the install and keeps the host files."""
    # === Phase 1: the host folder behind the mount ===
    mounted = tmp_path / "claude-skills"
    skill = mounted / "keep"
    skill.mkdir(parents=True)
    skill_md = skill / "SKILL.md"
    skill_md.write_text("---\nname: keep\ndescription: coi e2e skill\n---\nhost data\n")
    loose = mounted / "loose.txt"
    loose.write_text("host data\n")
    env = write_trusted_coi_config(
        f'[[mounts]]\nhost = "{mounted}"\ncontainer = "/home/code/.claude/skills"\n'
        f'[tool]\nskills = ["{skill}"]\n'
    )

    # === Phase 2: the launch skips the install ===
    _, result = start_background_shell(coi_binary, workspace_dir, env, slot=1)
    assert "skills skipped: a mount overlaps /home/code/.claude/skills" in result.stderr, (
        f"expected the mount warning:\n{result.stderr}"
    )

    # === Phase 3: the host folder is untouched ===
    assert skill_md.read_text().endswith("host data\n")
    assert loose.read_text() == "host data\n"
    assert sorted(p.name for p in mounted.iterdir()) == ["keep", "loose.txt"]
