"""
Test for coi run --prompt - a tool declared in ~/.coi/tools/<name>/tool.toml.

Tests that:
1. The tool runs with [prompt] headless_args, then [prompt] args with
   {prompt_file} expanded to the staged prompt file.
2. With [prompt] stdin = true the prompt reaches the tool's stdin verbatim,
   and the file named in argv holds the same prompt.
3. The tool's exit code becomes coi's exit code.
"""

import subprocess
from pathlib import Path

from support.helpers import write_trusted_coi_config, write_workspace_container_config

DEFINITION = """
binary = "/workspace/fake-agent.sh"

[prompt]
args = ["--prompt-file={prompt_file}"]
stdin = true
headless_args = ["--headless"]
"""

FAKE_AGENT = """#!/bin/sh
printf '%s\\n' "$@" > /workspace/.agent-args
cat "${2#--prompt-file=}" > /workspace/.agent-file
cat > /workspace/.agent-stdin
exit 7
"""

PROMPT = "--help me; $(touch /workspace/.pwned) 'quoted'\n"


def test_run_prompt_declared_tool(
    coi_binary, cleanup_containers, workspace_dir, dummy_image, tmp_path
):
    """
    coi run --prompt runs a declared tool as its [prompt] says.

    Flow:
    1. Write the definition into a fake HOME and the stub agent into the
       workspace
    2. coi run --prompt: check exit code, argv, stdin and the prompt file
    """

    # === Phase 1: definition and stub agent ===

    write_workspace_container_config(workspace_dir, image=dummy_image)
    fake_home = tmp_path / "fake_home"
    tool_dir = fake_home / ".coi" / "tools" / "recorder"
    tool_dir.mkdir(parents=True)
    (tool_dir / "tool.toml").write_text(DEFINITION)
    script = Path(workspace_dir) / "fake-agent.sh"
    script.write_text(FAKE_AGENT)
    script.chmod(0o755)

    env = write_trusted_coi_config('[tool]\nname = "recorder"\n')
    env.pop("COI_USE_DUMMY", None)
    env["HOME"] = str(fake_home)

    # === Phase 2: headless run ===

    result = subprocess.run(
        [coi_binary, "run", "--workspace", workspace_dir, f"--prompt={PROMPT}"],
        capture_output=True,
        text=True,
        timeout=180,
        stdin=subprocess.DEVNULL,
        env=env,
    )
    output = result.stdout + result.stderr

    assert result.returncode == 7, (
        f"the agent's exit code should propagate (7). Got {result.returncode}. output:\n{output}"
    )
    args = (Path(workspace_dir) / ".agent-args").read_text().splitlines()
    assert len(args) == 2 and args[0] == "--headless", (
        f"expected headless_args, then [prompt] args, got {args}"
    )
    assert args[1].startswith("--prompt-file=/") and args[1].endswith(".prompt"), (
        f"{{prompt_file}} should expand to the staged prompt file, got {args[1]!r}"
    )
    received = (Path(workspace_dir) / ".agent-stdin").read_text()
    assert received == PROMPT, f"the prompt should reach stdin verbatim, got {received!r}"
    from_file = (Path(workspace_dir) / ".agent-file").read_text()
    assert from_file == PROMPT, f"the prompt file should hold the prompt, got {from_file!r}"
    assert not (Path(workspace_dir) / ".pwned").exists(), "the prompt text ran as shell code"
