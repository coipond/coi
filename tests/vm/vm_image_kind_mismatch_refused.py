"""
Test for the VM backend - a container image is refused for a VM.

The test builds its own container image (a metadata file and an empty rootfs,
no download, no dependence on what the image store holds), stores it under the
VM alias of "coi-vmtest-kind", and `coi run` refuses it with a message naming
both types, before anything is launched. The alias and the image are removed
afterwards.
"""

import io
import json
import platform
import subprocess
import tarfile
import time

from support.vm import coi_run, vm_env

ALIAS = "coi-vmtest-kind-vm"

# platform.machine() -> Incus architecture name.
INCUS_ARCH = {
    "x86_64": "x86_64",
    "amd64": "x86_64",
    "aarch64": "aarch64",
    "arm64": "aarch64",
    "ppc64le": "ppc64le",
    "s390x": "s390x",
    "riscv64": "riscv64",
}


def _architecture():
    machine = platform.machine().lower()
    assert machine in INCUS_ARCH, f"no Incus architecture name known for {machine!r}"
    return INCUS_ARCH[machine]


def _incus(*args):
    return subprocess.run(["incus", *args], capture_output=True, text=True)


def _tar_gz(path, members):
    """Write a .tar.gz at path holding members: {name: bytes}."""
    with tarfile.open(path, "w:gz") as tar:
        for name, data in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mtime = int(time.time())
            tar.addfile(info, io.BytesIO(data))


def _import_container_image(tmp_path):
    """Import a minimal container image as ALIAS; returns its fingerprint."""
    metadata = tmp_path / "metadata.tar.gz"
    rootfs = tmp_path / "rootfs.tar.gz"
    _tar_gz(
        metadata,
        {
            "metadata.yaml": f"architecture: {_architecture()}\ncreation_date: {int(time.time())}\n".encode()
        },
    )
    _tar_gz(rootfs, {"placeholder": b""})
    done = _incus("image", "import", str(metadata), str(rootfs), "--alias", ALIAS)
    assert done.returncode == 0, f"cannot import the fixture image: {done.stderr}"
    info = _incus("image", "list", ALIAS, "--format", "json")
    images = json.loads(info.stdout)
    assert images and images[0]["type"] == "container", (
        f"fixture is not a container image: {info.stdout}"
    )
    return images[0]["fingerprint"]


def test_vm_image_kind_mismatch_refused(coi_binary, workspace_dir, cleanup_vms, tmp_path):
    fingerprint = _import_container_image(tmp_path)
    try:
        env = vm_env(container='image = "coi-vmtest-kind"\n')
        result = coi_run(coi_binary, workspace_dir, env, "true", timeout=60)
    finally:
        _incus("image", "alias", "delete", ALIAS)
        _incus("image", "delete", fingerprint)

    assert result.returncode != 0, f"coi run accepted a container image.\n{result.stderr}"
    assert f'image "{ALIAS}" is of type "container"' in result.stderr, result.stderr
    assert 'needs a "virtual-machine" image' in result.stderr, result.stderr
    assert "Launching container" not in result.stderr
