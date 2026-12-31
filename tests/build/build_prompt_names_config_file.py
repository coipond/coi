"""
Test for coi shell - the auto-build prompt names the file its steps come from.

Tests that:
1. When a custom image is missing, the prompt on a terminal names the config
   file that set the image's `[container.build]` steps
2. Answering "n" declines the build and exits with the image-not-found error
"""

from pexpect import EOF, TIMEOUT

from support.helpers import child_output, spawn_coi

PROMPT_IMAGE = "coi-test-prompt-source"


def _flat(text):
    """Output with every run of whitespace collapsed: the terminal wraps the
    prompt at its own width, so only the joined text can be compared."""
    return " ".join(text.split())


def test_prompt_names_the_config_file(coi_binary, workspace_dir, tmp_path):
    """
    Flow:
    1. A trusted config names a missing custom image and a build script
    2. `coi shell` on a PTY prompts, and the prompt names that config file
    3. Answering "n" exits non-zero with the not-found error
    """
    script = tmp_path / "build-steps.sh"
    script.write_text("#!/bin/bash\necho built\n")
    config = tmp_path / "coi.toml"
    config.write_text(
        f'[container]\nimage = "{PROMPT_IMAGE}"\n\n[container.build]\nscript = "{script}"\n'
    )

    child = spawn_coi(
        coi_binary,
        ["shell", "--workspace", workspace_dir],
        timeout=60,
        cwd=workspace_dir,
        env={"COI_CONFIG": str(config)},
    )
    try:
        child.expect("Build it now?", timeout=30)
        child.sendline("n")
        child.expect(EOF, timeout=15)
    except TIMEOUT:
        raise AssertionError(f"no build prompt. Output:\n{child_output(child)}")
    finally:
        try:
            child.close(force=False)
        except Exception:
            child.close(force=True)

    output = child_output(child)
    flat = _flat(output)
    assert f'Its build steps come from "{config}"' in flat, (
        f"the prompt did not name {config}. Output:\n{output}"
    )
    assert child.exitstatus != 0, f"declining the build should fail. Output:\n{output}"
    # Text only the decline error carries: the prompt itself also says
    # "not found", so that would match even with no error at all.
    assert "run 'coi build" in flat, (
        f"expected the error that names the build command. Output:\n{output}"
    )
