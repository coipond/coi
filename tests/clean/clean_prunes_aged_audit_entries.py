"""
Test for coi clean - prunes aged entries out of a legacy audit log no monitor holds.

Tests that:
1. `coi clean --force` prunes the aged head of a legacy audit log whose mtime is
   past the fresh window, printing "Pruned N audit log entries", and keeps the
   newer entries and a line without a parseable timestamp
2. `coi clean --dry-run` prints "Would prune N" and leaves the log byte-for-byte
   unchanged
3. `audit_log_retention_days = 0` prunes nothing and prints no prune line
"""

import secrets
import subprocess
from pathlib import Path

from support.helpers import write_trusted_coi_config
from support.monitoring import (
    AUDIT_AGED_DAYS,
    AUDIT_FRESH_WINDOW_PAST_SEC,
    audit_entry_line,
    write_legacy_audit_log,
)


def test_clean_prunes_aged_audit_entries(coi_binary):
    """
    coi clean bounds the legacy single-file audit logs in ~/.coi/audit.

    Flow:
    1. Aged head + fresh tail + a timestamp-less line, mtime past the fresh
       window: --force prunes the aged head and keeps the rest
    2. Same log, --dry-run: counts the aged head, changes nothing
    3. Same log, audit_log_retention_days = 0: nothing pruned, no prune line
    """
    audit_dir = Path.home() / ".coi" / "audit"
    name = f"coi-clean-audit-{secrets.token_hex(4)}.jsonl"
    log = audit_dir / name
    lock = audit_dir / f".{name}.lock"
    retention_30 = write_trusted_coi_config("[monitoring]\naudit_log_retention_days = 30\n")
    retention_0 = write_trusted_coi_config("[monitoring]\naudit_log_retention_days = 0\n")
    aged = [
        audit_entry_line(AUDIT_AGED_DAYS, "aged-1"),
        audit_entry_line(AUDIT_AGED_DAYS, "aged-2"),
    ]
    kept = [audit_entry_line(0, "fresh-1"), '{"title":"no-timestamp"}']
    log_lines = aged + kept

    try:
        # === Phase 1: --force prunes the aged head ===
        write_legacy_audit_log(log, log_lines, AUDIT_FRESH_WINDOW_PAST_SEC)
        result = subprocess.run(
            [coi_binary, "clean", "--force"],
            capture_output=True,
            text=True,
            timeout=120,
            env=retention_30,
        )
        assert result.returncode == 0, f"coi clean --force should succeed. stderr: {result.stderr}"
        assert "Pruned 2 audit log entries older than 30 day(s)" in result.stdout, (
            f"clean should prune the two aged entries. stdout:\n{result.stdout}"
        )
        assert log.read_text().splitlines() == kept, (
            f"only the fresh entry and the timestamp-less line should remain.\n"
            f"got:\n{log.read_text()}"
        )

        # === Phase 2: --dry-run counts but changes nothing ===
        write_legacy_audit_log(log, log_lines, AUDIT_FRESH_WINDOW_PAST_SEC)
        before = log.read_bytes()
        result = subprocess.run(
            [coi_binary, "clean", "--dry-run"],
            capture_output=True,
            text=True,
            timeout=120,
            env=retention_30,
        )
        assert result.returncode == 0, (
            f"coi clean --dry-run should succeed. stderr: {result.stderr}"
        )
        assert "Would prune 2 audit log entries older than 30 day(s)" in result.stdout, (
            f"dry run should count the aged entries. stdout:\n{result.stdout}"
        )
        assert log.read_bytes() == before, "a dry run must not change the audit log"

        # === Phase 3: retention 0 keeps everything ===
        write_legacy_audit_log(log, log_lines, AUDIT_FRESH_WINDOW_PAST_SEC)
        before = log.read_bytes()
        result = subprocess.run(
            [coi_binary, "clean", "--force"],
            capture_output=True,
            text=True,
            timeout=120,
            env=retention_0,
        )
        assert result.returncode == 0, f"coi clean --force should succeed. stderr: {result.stderr}"
        assert "audit log entries" not in result.stdout, (
            f"retention 0 must not prune. stdout:\n{result.stdout}"
        )
        assert log.read_bytes() == before, "retention 0 must not change the audit log"
    finally:
        log.unlink(missing_ok=True)
        lock.unlink(missing_ok=True)
