"""
Test for coi run - a [[credentials]] bundle from a project config needs coi trust.

Tests that:
1. A `bundle = "ollama"` entry in the workspace's .coi/config.toml is not
   copied into the container until the project is approved with `coi trust`:
   the launch warns and the file is absent.
2. `coi trust` names the bundle and its host files; after it the bundle file
   is copied, owned by 1000:1000 with the bundle's mode 0600.
3. `coi untrust` re-arms the gate: the file is absent again.

Flow:
  project config declares bundle "ollama" (COI_TRUST_ALL unset)
  -> coi run: file absent, warning on stderr
  -> coi trust: stderr names the bundle
  -> coi run: file present, 1000:1000 600
  -> coi untrust
  -> coi run: file absent again
"""

import pathlib
import subprocess

from support.helpers import write_trusted_coi_config

CONTAINER_KEY = "/home/code/.ollama/id_ed25519"
KEY_TEXT = "COI_PROJECT_BUNDLE_TRUST_7f3a"


def _probe(coi_binary, workspace_dir, env):
    """coi run: print the bundle file's owner and mode if present, else ABSENT."""
    result = subprocess.run(
        [
            coi_binary,
            "run",
            "--",
            "sh",
            "-c",
            f"if [ -e {CONTAINER_KEY} ]; then stat -c '%u:%g %a' {CONTAINER_KEY}; else echo ABSENT; fi",
        ],
        capture_output=True,
        text=True,
        timeout=180,
        cwd=workspace_dir,
        env=env,
    )
    assert result.returncode == 0, f"coi run should succeed. stderr: {result.stderr}"
    return result


def _coi(coi_binary, command, workspace_dir, env):
    return subprocess.run(
        [coi_binary, command],
        capture_output=True,
        text=True,
        timeout=60,
        cwd=workspace_dir,
        env=env,
    )


def test_run_project_credential_bundle_needs_trust(
    coi_binary, cleanup_containers, workspace_dir, tmp_path
):
    """A project-config credential bundle is gated until `coi trust`."""
    fake_home = tmp_path / "fake_home"
    ollama_dir = fake_home / ".ollama"
    ollama_dir.mkdir(parents=True)
    key = ollama_dir / "id_ed25519"
    key.write_text(KEY_TEXT)
    key.chmod(0o600)

    # The trusted user config is empty: the only credential source is the project's.
    env = write_trusted_coi_config("")
    env["HOME"] = str(fake_home)
    env.pop("COI_TRUST_ALL", None)

    project_dir = pathlib.Path(workspace_dir) / ".coi"
    project_dir.mkdir(exist_ok=True)
    (project_dir / "config.toml").write_text('[[credentials]]\nbundle = "ollama"\n')

    # === Phase 1: gated before trust ===
    r = _probe(coi_binary, workspace_dir, env)
    assert "ABSENT" in r.stdout, f"bundle file must not be copied before trust. out={r.stdout}"
    assert "ignoring untrusted credential bundle" in r.stderr, (
        f"expected the bundle gate warning. err={r.stderr}"
    )

    # === Phase 2: coi trust names the bundle ===
    t = _coi(coi_binary, "trust", workspace_dir, env)
    assert t.returncode == 0, f"coi trust failed: {t.stderr}"
    out = t.stdout + t.stderr
    assert "credential bundle" in out and "ollama" in out, (
        f"trust output should name the bundle. out={out}"
    )

    # === Phase 3: copied after trust ===
    r = _probe(coi_binary, workspace_dir, env)
    assert "1000:1000 600" in r.stdout, f"bundle file should be 1000:1000 mode 600. out={r.stdout}"

    # === Phase 4: untrust re-arms the gate ===
    u = _coi(coi_binary, "untrust", workspace_dir, env)
    assert u.returncode == 0, f"coi untrust failed: {u.stderr}"

    # === Phase 5: absent again ===
    r = _probe(coi_binary, workspace_dir, env)
    assert "ABSENT" in r.stdout, f"bundle file must be gone after untrust. out={r.stdout}"
