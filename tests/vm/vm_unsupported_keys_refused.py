"""
Test for the VM backend - every configuration a VM cannot honour is refused.

Each unsupported key stops `coi run` before anything is created, with a message
that names the key and the backend. Phase 1 refuses them rather than ignoring
them. Covered: [ports], [monitoring], [ssh] forward_agent, [git] readonly,
[[sockets]], secret_paths, passwordless_sudo = false, docker = false, both reduce_kernel_surface keys, a container-only
[limits] key, protected_paths without host_immutable, a git worktree workspace,
a file mount and an explicit shift mount.
"""

import subprocess

import pytest

from support.vm import coi_run, vm_env


def _worktree(tmp_path, workspace):
    """Make the (empty) workspace directory a linked worktree of a repo."""
    main = tmp_path / "main"
    main.mkdir()
    git = ["git", "-c", "user.name=t", "-c", "user.email=t@example.com"]
    for args in (
        ["init", "-q", "-b", "main"],
        ["commit", "-q", "--allow-empty", "-m", "init"],
        ["worktree", "add", "-q", "--detach", workspace],
    ):
        subprocess.run([*git, *args], cwd=main, check=True, capture_output=True)


def _file_mount(tmp_path, workspace):
    (tmp_path / "afile").write_text("x")


def _dir_mount(tmp_path, workspace):
    (tmp_path / "adir").mkdir()


# (id, env kwargs, TOML table to put the TOML in, message, prepare)
CASES = [
    ("ports", {"extra": "[ports]\npool = 3\n"}, "[ports] is not supported", None),
    (
        "monitoring",
        {"extra": "[monitoring]\nenabled = true\n"},
        "[monitoring] enabled is not supported",
        None,
    ),
    (
        "ssh",
        {"extra": "[ssh]\nforward_agent = true\n"},
        "[ssh] forward_agent is not supported",
        None,
    ),
    (
        "git-readonly",
        {"extra": "[git]\nreadonly = true\n"},
        "[git] readonly is not supported",
        None,
    ),
    (
        "sockets",
        {"extra": '[[sockets]]\nhost = "/tmp/vm-test.sock"\ncontainer = "/run/vm-test.sock"\n'},
        "[[sockets]] is not supported",
        None,
    ),
    (
        "secret_paths",
        {"security": 'secret_paths = [".env"]\n'},
        "[security] secret_paths is not supported",
        None,
    ),
    (
        "reduce_kernel_surface",
        {"security": "reduce_kernel_surface = true\n"},
        "[security] reduce_kernel_surface is not supported",
        None,
    ),
    (
        "reduce_kernel_surface_strict",
        {"security": "reduce_kernel_surface_strict = true\n"},
        "[security] reduce_kernel_surface_strict is not supported",
        None,
    ),
    (
        "passwordless_sudo false",
        {"security": "passwordless_sudo = false\n"},
        "[security] passwordless_sudo = false is not supported",
        None,
    ),
    (
        "docker false",
        {"container": "docker = false\n"},
        "[container] docker = false is not supported",
        None,
    ),
    (
        "container-only limit",
        {"extra": '[limits.cpu]\nallowance = "50%"\n'},
        "limits.cpu.allowance is not supported",
        None,
    ),
    (
        "protected_paths without host_immutable",
        {"protect": True, "security": "host_immutable = false\n"},
        "[security] protected_paths is not supported",
        None,
    ),
    ("git worktree", {}, "a git worktree workspace", _worktree),
    (
        "file mount",
        {"extra": '[[mounts.default]]\nhost = "{TMP}/afile"\ncontainer = "/mnt/afile"\n'},
        "is a file: a file mount is not supported",
        _file_mount,
    ),
    (
        "shift mount",
        {
            "extra": '[[mounts.default]]\nhost = "{TMP}/adir"\ncontainer = "/mnt/adir"\nshift = true\n'
        },
        "shift is not supported",
        _dir_mount,
    ),
]


@pytest.mark.parametrize(
    "kwargs,message,prepare", [c[1:] for c in CASES], ids=[c[0] for c in CASES]
)
def test_vm_unsupported_key_refused(
    coi_binary, workspace_dir, cleanup_vms, tmp_path, kwargs, message, prepare
):
    if prepare:
        prepare(tmp_path, workspace_dir)
    kwargs = {
        k: v.replace("{TMP}", str(tmp_path)) if isinstance(v, str) else v for k, v in kwargs.items()
    }

    result = coi_run(coi_binary, workspace_dir, vm_env(**kwargs), "true", timeout=60)

    assert result.returncode != 0, f"coi run accepted an unsupported key.\n{result.stderr}"
    assert message in result.stderr, f"want {message!r} in:\n{result.stderr}"
    assert 'backend = "vm"' in result.stderr, (
        f"the message does not name the backend:\n{result.stderr}"
    )
    assert "Launching container" not in result.stderr, "an instance was created before the refusal"
