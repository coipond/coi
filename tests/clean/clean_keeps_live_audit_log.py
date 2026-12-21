"""
Test for coi clean - leaves a running monitored container's audit log untouched.

Tests that:
1. A legacy audit log of a running monitored container, aged past the retention
   with its mtime past the fresh window, survives `coi clean --force`: neither
   its entries nor its inode change
"""

import subprocess
from pathlib import Path

from support.helpers import write_trusted_coi_config
from support.monitoring import (
    AUDIT_AGED_DAYS,
    AUDIT_FRESH_WINDOW_PAST_SEC,
    audit_entry_line,
    monitored_shell,
    remove_audit_logs,
    write_legacy_audit_log,
)

# Monitoring on (the monitor daemon runs and holds the log's sidecar lock for the
# session's life), automated responses off so the session stays up while clean
# runs. Retention 0 here stops the daemon's own start-up prune from racing the aged
# log this test writes; coi clean runs below with its own 30-day retention.
CONFIG = """
[network]
mode = "open"

[monitoring]
enabled = true
auto_pause_on_high = false
auto_kill_on_critical = false
audit_log_retention_days = 0
"""

SLOT = 1


def test_clean_keeps_live_audit_log(coi_binary, workspace_dir):
    """
    coi clean skips the audit log of a live monitored container.

    Flow:
    1. Start a monitored session and wait until it is running
    2. Write an aged legacy log for that container, mtime past the fresh window
    3. coi clean --force: the log's entries and inode are unchanged
    """
    with monitored_shell(workspace_dir, coi_binary, SLOT, CONFIG) as (container_name, _):
        audit_dir = Path.home() / ".coi" / "audit"
        legacy = audit_dir / f"{container_name}.jsonl"
        lock = audit_dir / f".{container_name}.jsonl.lock"
        try:
            # === Phase 1: an aged legacy log for the live container ===
            aged = [
                audit_entry_line(AUDIT_AGED_DAYS, "aged-1"),
                audit_entry_line(AUDIT_AGED_DAYS, "aged-2"),
            ]
            write_legacy_audit_log(legacy, aged, AUDIT_FRESH_WINDOW_PAST_SEC)
            before = legacy.read_bytes()
            before_ino = legacy.stat().st_ino

            # === Phase 2: clean leaves the live log alone ===
            result = subprocess.run(
                [coi_binary, "clean", "--force"],
                capture_output=True,
                text=True,
                timeout=120,
                env=write_trusted_coi_config("[monitoring]\naudit_log_retention_days = 30\n"),
            )
            assert result.returncode == 0, (
                f"coi clean --force should succeed. stderr: {result.stderr}"
            )
            assert legacy.read_bytes() == before, (
                f"clean must not prune a live container's audit log.\n"
                f"was:\n{before.decode()}\nnow:\n{legacy.read_text()}"
            )
            assert legacy.stat().st_ino == before_ino, (
                "clean must not rewrite a live container's audit log"
            )
        finally:
            remove_audit_logs(container_name)
            lock.unlink(missing_ok=True)
