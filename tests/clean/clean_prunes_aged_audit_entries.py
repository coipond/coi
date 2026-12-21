"""
Test for coi clean - prunes aged audit entries and skips live or fresh logs.

Tests that, for a legacy audit log in ~/.coi/audit:
1. --force prunes the aged head ("Pruned N audit log entries"), keeping a line
   without a parseable timestamp and the newer entries after it
2. --dry-run prints "Would prune N" and changes nothing
3. audit_log_retention_days = 0 prunes nothing
4. a log written inside the fresh window is left byte-for-byte unchanged
5. a log whose sidecar lock is held is left unchanged
6. a log whose supervisor lock is held is left unchanged
"""

import fcntl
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
    coi clean bounds the legacy single-file audit logs in ~/.coi/audit and skips
    the ones a live monitor still owns.

    Flow:
    1. aged head + a timestamp-less line + a fresh entry, mtime past the fresh
       window: --force prunes the aged head, keeps the rest
    2. same log, --dry-run: counts the aged head, changes nothing
    3. same log, audit_log_retention_days = 0: nothing pruned
    4. same log, mtime now (inside the fresh window): left unchanged
    5. same log with its sidecar lock held: left unchanged
    6. same log with its supervisor lock held: left unchanged
    """
    audit_dir = Path.home() / ".coi" / "audit"
    name = f"coi-clean-audit-{secrets.token_hex(4)}.jsonl"
    container = name.removesuffix(".jsonl")
    log = audit_dir / name
    sidecar = audit_dir / f".{name}.lock"
    supervisor = Path.home() / ".coi" / "run" / f"{container}.supervisor.lock"
    retention_30 = write_trusted_coi_config("[monitoring]\naudit_log_retention_days = 30\n")
    retention_0 = write_trusted_coi_config("[monitoring]\naudit_log_retention_days = 0\n")
    aged = [
        audit_entry_line(AUDIT_AGED_DAYS, "aged-1"),
        audit_entry_line(AUDIT_AGED_DAYS, "aged-2"),
    ]
    # The timestamp-less line sits before the fresh entry: the prune scan stops at
    # it, so keeping it proves the scan never deletes what it cannot date.
    kept = ['{"title":"no-timestamp"}', audit_entry_line(0, "fresh-1")]
    log_lines = aged + kept

    def clean(*args, env=retention_30):
        return subprocess.run(
            [coi_binary, "clean", *args],
            capture_output=True,
            text=True,
            timeout=120,
            env=env,
        )

    try:
        # === Phase 1: --force prunes the aged head ===
        write_legacy_audit_log(log, log_lines, AUDIT_FRESH_WINDOW_PAST_SEC)
        result = clean("--force")
        assert result.returncode == 0, f"coi clean --force should succeed. stderr: {result.stderr}"
        assert "Pruned 2 audit log entries older than 30 day(s)" in result.stdout, (
            f"clean should prune the two aged entries. stdout:\n{result.stdout}"
        )
        assert log.read_text().splitlines() == kept, (
            f"only the timestamp-less line and the fresh entry should remain.\n"
            f"got:\n{log.read_text()}"
        )

        # === Phase 2: --dry-run counts but changes nothing ===
        write_legacy_audit_log(log, log_lines, AUDIT_FRESH_WINDOW_PAST_SEC)
        before = log.read_bytes()
        result = clean("--dry-run")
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
        result = clean("--force", env=retention_0)
        assert result.returncode == 0, f"coi clean --force should succeed. stderr: {result.stderr}"
        assert "audit log entries" not in result.stdout, (
            f"retention 0 must not prune. stdout:\n{result.stdout}"
        )
        assert log.read_bytes() == before, "retention 0 must not change the audit log"

        # === Phase 4: a log written inside the fresh window is left alone ===
        write_legacy_audit_log(log, log_lines, 0)
        before = log.read_bytes()
        result = clean("--force")
        assert result.returncode == 0, f"coi clean --force should succeed. stderr: {result.stderr}"
        assert log.read_bytes() == before, "a freshly written log must not be pruned"

        # === Phase 5: a log whose sidecar lock is held is left alone ===
        write_legacy_audit_log(log, log_lines, AUDIT_FRESH_WINDOW_PAST_SEC)
        before = log.read_bytes()
        with open(sidecar, "w") as held:
            fcntl.flock(held, fcntl.LOCK_EX)
            result = clean("--force")
        assert result.returncode == 0, f"coi clean --force should succeed. stderr: {result.stderr}"
        assert log.read_bytes() == before, "a log with its sidecar lock held must not be pruned"

        # === Phase 6: a log whose supervisor lock is held is left alone ===
        write_legacy_audit_log(log, log_lines, AUDIT_FRESH_WINDOW_PAST_SEC)
        before = log.read_bytes()
        supervisor.parent.mkdir(parents=True, exist_ok=True)
        with open(supervisor, "w") as held:
            fcntl.flock(held, fcntl.LOCK_EX)
            result = clean("--force")
        assert result.returncode == 0, f"coi clean --force should succeed. stderr: {result.stderr}"
        assert log.read_bytes() == before, "a log with its supervisor lock held must not be pruned"
    finally:
        log.unlink(missing_ok=True)
        sidecar.unlink(missing_ok=True)
        supervisor.unlink(missing_ok=True)
