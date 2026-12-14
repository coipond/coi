"""
Test for coi audit - policy decisions are recorded in the audit log.

Tests that:
1. `coi shell` writes one `category: "policy"` record per decision to
   ~/.coi/audit/<container>.jsonl: the network policy applied, a protected
   path mounted read-only, a setting refused from the untrusted project
   config, and an untrusted mount the trust gate dropped
2. `coi audit <container>` prints those records
"""

import json
import subprocess
import time
from pathlib import Path

from support.helpers import calculate_container_name, run_audit, write_trusted_coi_config
from support.monitoring import (
    audit_log_path,
    cleanup_container,
    find_policy_record,
    get_policy_records,
)

TRUSTED_CONFIG = """
[network]
mode = "open"
"""

PROJECT_CONFIG = """
[network]
allow_host_access = true

[[mounts.default]]
host = "/tmp"
container = "/mnt/host-tmp"
"""


def test_audit_policy_decisions(coi_binary, cleanup_containers, workspace_dir):
    """
    Flow:
    1. Workspace with .vscode and an untrusted .coi/config.toml that sets
       network.allow_host_access and an out-of-workspace mount
    2. coi shell --background without COI_TRUST_ALL, trusted config open mode
    3. Poll ~/.coi/audit/<container>.jsonl for the four policy records
    4. coi audit <container> prints them
    """
    ws = Path(workspace_dir)
    (ws / ".vscode").mkdir()
    (ws / ".coi").mkdir()
    (ws / ".coi" / "config.toml").write_text(PROJECT_CONFIG)

    container_name = calculate_container_name(workspace_dir, 1)
    log = audit_log_path(container_name)
    log.unlink(missing_ok=True)

    env = write_trusted_coi_config(TRUSTED_CONFIG)
    env["COI_USE_DUMMY"] = "1"
    env.pop("COI_TRUST_ALL", None)
    try:
        result = subprocess.run(
            [coi_binary, "shell", "--background", "--workspace", workspace_dir, "--slot", "1"],
            capture_output=True,
            text=True,
            timeout=180,
            env=env,
        )
        assert result.returncode == 0, f"coi shell --background failed:\n{result.stderr}"

        source = (ws / ".coi" / "config.toml").resolve()
        expected = [
            ("network_policy", "applied", "open"),
            ("protected_path", "applied", ".vscode"),
            ("untrusted_config", "refused", "network.allow_host_access=true"),
            ("trust_gate", "refused", "/tmp -> /mnt/host-tmp"),
        ]
        deadline = time.monotonic() + 30
        while True:
            records = get_policy_records(container_name)
            missing = [e for e in expected if find_policy_record(records, *e) is None]
            if not missing or time.monotonic() > deadline:
                break
            time.sleep(1)
        assert not missing, f"missing policy records {missing} in {log}:\n{records}"

        for point, action, resource in expected:
            r = find_policy_record(records, point, action, resource)
            assert r["level"] == "info" and r["id"] and r["timestamp"] and r["description"], r
        for point, resource in [
            ("untrusted_config", "network.allow_host_access=true"),
            ("trust_gate", "/tmp -> /mnt/host-tmp"),
        ]:
            got = find_policy_record(records, point, "refused", resource)["evidence"]["policy"][
                "source"
            ]
            assert Path(got).resolve() == source, f"{point} source {got}, want {source}"

        r = run_audit(coi_binary, container_name)
        assert r.returncode == 0, f"coi audit failed:\n{r.stderr}"
        printed = [json.loads(ln) for ln in r.stdout.splitlines() if ln.strip()]
        for e in expected:
            assert find_policy_record([p for p in printed if p.get("category") == "policy"], *e), (
                f"coi audit did not print {e}:\n{r.stdout[-2000:]}"
            )
    finally:
        cleanup_container(container_name, coi_binary)
        log.unlink(missing_ok=True)
