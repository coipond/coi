"""
Test for coi run - env values are on no host incus argv.

Tests that:
1. No recorded argv word holds any of the four probe values
2. The two calls that carry env values were recorded: the `config edit`
   that writes the container `environment.*` keys and the `file push`
   that stages the exec env (source `-`, a `/tmp/coi-env-*` destination)
3. The agent inside the container sees all four values

A `ps` sampler cannot prove absence here: `incus file push` and
`incus config edit` are short calls a sampler can miss, and missing one
proves nothing. coi starts incus by name from $PATH, so a PATH shim
records the argv of every call instead.
"""

import os
import shutil
import subprocess
import uuid
from pathlib import Path

import pytest

from support.helpers import write_trusted_coi_config, write_workspace_container_config


def _incus_recorder(tmp_path):
    """Write an `incus` PATH shim that records each call's argv; return
    (bin dir, calls dir). One file per call: coi runs incus calls in
    parallel and a shared log can interleave. The shim never reads stdin:
    stdin carries the env values."""
    real_incus = shutil.which("incus")
    if real_incus is None:
        pytest.skip("incus not on PATH")
    bin_dir = Path(tmp_path) / "shim-bin"
    bin_dir.mkdir()
    calls_dir = Path(tmp_path) / "incus-calls"
    calls_dir.mkdir()
    shim = bin_dir / "incus"
    shim.write_text(
        f"""#!/bin/sh
f=$(mktemp "{calls_dir}/call.XXXXXX") && printf '%s\\n' "$@" > "$f"
exec "{real_incus}" "$@"
"""
    )
    shim.chmod(0o755)
    return bin_dir, calls_dir


def _has_words(argv, *words):
    """Whether `words` appear as consecutive entries of argv."""
    n = len(words)
    return any(argv[i : i + n] == list(words) for i in range(len(argv) - n + 1))


def _is_env_push(argv):
    """Whether argv is StageExecEnv's env staging push: source `-` (the
    script goes in on stdin) and a `/tmp/coi-env-*` destination. Matching
    only `file push` would not prove the env was staged: `coi run --prompt`
    always pushes the prompt file too."""
    return (
        _has_words(argv, "file", "push")
        and "-" in argv
        and any("/tmp/coi-env-" in word for word in argv)
    )


def test_env_values_not_on_host_incus_argv(
    coi_binary, cleanup_containers, workspace_dir, dummy_image, tmp_path
):
    """
    No env value reaches the argv of a host incus process.

    Flow:
    1. Put the incus recorder first on PATH; declare a tool whose [env]
       holds a probe value; write a trusted config that forwards, sets
       and mints three more probe values
    2. coi run --prompt: the stub agent records its env in the workspace
    3. Read every recorded argv: no probe value is on any of them, and
       both env-carrying calls were recorded
    4. Check the agent saw all four values inside the container
    """
    fwd = f"fwdprobe{uuid.uuid4().hex}"
    cfg = f"cfgprobe{uuid.uuid4().hex}"
    mint = f"mintprobe{uuid.uuid4().hex}"
    tool_env = f"toolprobe{uuid.uuid4().hex}"

    # === Phase 1: recorder, tool and config ===

    bin_dir, calls_dir = _incus_recorder(tmp_path)

    write_workspace_container_config(workspace_dir, image=dummy_image)
    fake_home = tmp_path / "fake_home"
    tool_dir = fake_home / ".coi" / "tools" / "argvprobe"
    tool_dir.mkdir(parents=True)
    (tool_dir / "tool.toml").write_text(
        'binary = "/workspace/fake-agent.sh"\n'
        "\n"
        "[prompt]\n"
        'args = ["--prompt-file={prompt_file}"]\n'
        "stdin = true\n"
        'headless_args = ["--headless"]\n'
        "\n"
        "[env]\n"
        f'COI_ARGV_TOOL = "{tool_env}"\n'
    )
    agent = Path(workspace_dir) / "fake-agent.sh"
    agent.write_text(
        "#!/bin/sh\n"
        'printf \'%s\\n\' "$COI_ARGV_FWD" "$COI_ARGV_CFG" '
        '"$COI_ARGV_MINT" "$COI_ARGV_TOOL" > /workspace/.agent-env\n'
        "exit 0\n"
    )
    agent.chmod(0o755)

    env = write_trusted_coi_config(
        '[tool]\nname = "argvprobe"\n'
        "[defaults]\n"
        'forward_env = ["COI_ARGV_FWD"]\n'
        "[defaults.environment]\n"
        f'COI_ARGV_CFG = "{cfg}"\n'
        "[defaults.env_commands]\n"
        f"COI_ARGV_MINT = \"printf '{mint}'\"\n"
    )
    env.pop("COI_USE_DUMMY", None)
    env["HOME"] = str(fake_home)
    env["COI_ARGV_FWD"] = fwd
    env["PATH"] = f"{bin_dir}{os.pathsep}{env['PATH']}"

    # === Phase 2: headless prompt run ===

    result = subprocess.run(
        [coi_binary, "run", "--workspace", workspace_dir, "--prompt=hi"],
        capture_output=True,
        text=True,
        timeout=180,
        stdin=subprocess.DEVNULL,
        env=env,
    )
    output = result.stdout + result.stderr
    assert result.returncode == 0, (
        f"coi run should succeed. Got {result.returncode}. output:\n{output}"
    )

    # === Phase 3: recorded argv ===

    calls = [p.read_text().splitlines() for p in calls_dir.glob("call.*")]
    for name, value in (
        ("COI_ARGV_FWD", fwd),
        ("COI_ARGV_CFG", cfg),
        ("COI_ARGV_MINT", mint),
        ("COI_ARGV_TOOL", tool_env),
    ):
        offenders = [c for c in calls if any(value in word for word in c)]
        assert not offenders, f"the {name} value reached a host incus argv: {offenders}"
    # The absence check above proves nothing unless both env-carrying calls
    # ran: without them no recorded argv could have held a value.
    assert any(_has_words(c, "config", "edit") for c in calls), (
        "the recorder saw no `incus config edit`: PATH shim not used, or the "
        f"tool [env] never reached the container config? recorded:\n{calls}"
    )
    assert any(_is_env_push(c) for c in calls), (
        "the recorder saw no env-staging `incus file push - ... /tmp/coi-env-*`: "
        f"PATH shim not used, or the exec env was never staged? recorded:\n{calls}"
    )

    # === Phase 4: in-container values ===

    lines = (Path(workspace_dir) / ".agent-env").read_text().splitlines()
    assert lines == [fwd, cfg, mint, tool_env], f"the agent should see all four values, got {lines}"
