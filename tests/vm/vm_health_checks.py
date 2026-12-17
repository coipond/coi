"""
Test for the VM backend - `coi health` reports the VM host requirements.

With [container] backend = "vm" the health report has one check each for
/dev/kvm, /dev/vhost-vsock and virtiofsd, and the text report labels them
"VM KVM", "VM vhost-vsock" and "VM virtiofsd".
"""

import json
import subprocess

from support.vm import vm_env

CHECKS = ("vm_kvm", "vm_vhost_vsock", "vm_virtiofsd")


def _health(coi_binary, *args):
    return subprocess.run(
        [coi_binary, "health", *args],
        env=vm_env(),
        capture_output=True,
        text=True,
        timeout=120,
    )


def test_vm_health_checks(coi_binary):
    as_json = _health(coi_binary, "--format", "json")
    data = json.loads(as_json.stdout)
    for name in CHECKS:
        assert name in data["checks"], f"no {name} check in the report: {sorted(data['checks'])}"
        assert data["checks"][name]["status"] == "ok", (
            f"{name} is not ok on a host that runs the VM lane: {data['checks'][name]}"
        )

    text = _health(coi_binary).stdout
    for label in ("VM KVM", "VM vhost-vsock", "VM virtiofsd"):
        assert label in text, f"{label!r} missing from the text report:\n{text}"
    assert "Vm Kvm" not in text and "Vm Vhost" not in text
