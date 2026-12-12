#!/usr/bin/env python3
"""
Check that the coi command lines in changed e2e tests parse as the tests mean.

Collect every coi argv literal from the test files: a list or tuple whose
first element is `coi_binary` or `self.coi_binary`, and the args literal of a
`spawn_coi(...)` call. Runtime values (names, calls, f-string fields) become
the placeholder "1", so `f"--resume={sid}"` checks as `--resume=1`. Run each
argv against a built coi binary with failing `incus` and `sudo` stubs on PATH
and an empty HOME and cwd, so only the parse path runs. A usage exit (2), an
unknown flag or command, a flag value that bound to the wrong slot (a flag
with a default value, like `--resume`, needs `--flag=value`), or a positional
that resolved to a workspace alias fails the check. A command that runs past
parsing (stub failure or hang) parses fine.

A test that means a usage error, passes a real workspace alias, or points at
files or config the test only creates at run time opts out with a
`# argv-check: skip (<reason>)` comment on any line of the argv literal.

Run: python3 scripts/check-e2e-argv.py --coi ./coi [--base REF] [files...]
Exit 0 = every collected command line parses. Exit 1 = a parse mismatch.
Without files, the checked tests are the git diff against --base.
"""

import argparse
import ast
import os
import re
import signal
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

# Stands in for any value the test computes at run time. "1" parses as an int
# flag value (--slot) and as a string, so it never fakes a parse failure.
PLACEHOLDER = "1"

# Seconds a command line may run before it is taken as "ran past parsing".
RUN_TIMEOUT_SEC = 10

# Exit code coi returns for bad flags or arguments (internal/cli/errors.go).
EXIT_USAGE = 2

# Messages that mean the argv did not parse as written. Some exit 1, not 2
# (pflag value errors, alias misses), so the text is checked as well as the
# code. Sources: pflag, cobra Args validators, internal/cli/errors.go
# (unknown command), and internal/alias/resolve.go (positional alias miss).
PARSE_ERRORS = (
    re.compile(r'unknown command "'),
    re.compile(r"unknown flag: "),
    re.compile(r"unknown shorthand flag: "),
    re.compile(r"flag needs an argument"),
    re.compile(r'invalid argument ".*" for'),
    re.compile(r"accepts .* arg\(s\), received"),
    re.compile(r"requires at least"),
    re.compile(r'alias ".*" not found — register it'),
)

# `# argv-check: skip (<reason>)` on a line of an argv literal opts it out.
MARKER = re.compile(r"#\s*argv-check:\s*skip\s*\((.*)\)")

STUB_TEMPLATE = """#!/bin/sh
echo "check-e2e-argv: stub {name} has no answer for: $*" >&2
exit 1
"""


@dataclass
class CommandLine:
    """One coi invocation an e2e test file runs, as written in the source."""

    file: str
    line: int
    argv: list[str] | None
    skip: str | None


def is_coi_binary_node(node):
    """Tell whether an expression is the `coi_binary` fixture or `self.coi_binary`."""
    if isinstance(node, ast.Name):
        return node.id == "coi_binary"
    if isinstance(node, ast.Attribute):
        return node.attr == "coi_binary"
    return False


def element_value(node):
    """Reduce one argv element to the string the check runs with."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.JoinedStr):
        parts = []
        for value in node.values:
            if isinstance(value, ast.Constant) and isinstance(value.value, str):
                parts.append(value.value)
            else:
                parts.append(PLACEHOLDER)
        return "".join(parts)
    return PLACEHOLDER


def element_values(elts):
    """Return (argv, skip) for the elements after the binary.

    A starred element spreads a list the source builds elsewhere, so the whole
    command line is skipped instead of checked with a wrong shape.
    """
    argv = []
    for elt in elts:
        if isinstance(elt, ast.Starred):
            return None, "starred argument"
        argv.append(element_value(elt))
    return argv, None


def spawn_coi_args(node):
    """Return the args literal of a spawn_coi(...) call, or None."""
    if not (isinstance(node.func, ast.Name) and node.func.id == "spawn_coi"):
        return None
    args = node.args[1] if len(node.args) >= 2 else None
    if args is None:
        args = next((kw.value for kw in node.keywords if kw.arg == "args"), None)
    return args if isinstance(args, (ast.List, ast.Tuple)) else None


def skip_reason(lines, node):
    """Return the opt-out reason if any line of the node carries the marker."""
    for line in lines[node.lineno - 1 : node.end_lineno]:
        match = MARKER.search(line)
        if match:
            return match.group(1).strip()
    return None


def collect_command_lines(path):
    """Collect the coi command lines an e2e test file runs, in source order."""
    source = Path(path).read_text()
    lines = source.splitlines()
    tree = ast.parse(source, filename=str(path))
    nodes = []
    for node in ast.walk(tree):
        if (
            isinstance(node, (ast.List, ast.Tuple))
            and node.elts
            and is_coi_binary_node(node.elts[0])
        ):
            nodes.append((node, node))
        elif isinstance(node, ast.Call):
            args_node = spawn_coi_args(node)
            if args_node is not None:
                nodes.append((node, args_node))
    commands = []
    for node, args_node in sorted(nodes, key=lambda pair: pair[0].lineno):
        # A coi_binary-led literal repeats the binary as its first element; spawn_coi args do not.
        elts = args_node.elts[1:] if args_node is node else args_node.elts
        argv, starred = element_values(elts)
        skip = skip_reason(lines, node) or starred
        if skip == "starred argument":
            argv = None
        commands.append(CommandLine(file=str(path), line=node.lineno, argv=argv, skip=skip))
    return commands


def select_test_files(paths):
    """Keep the collectable e2e test files among repo-relative paths.

    Drops non-Python paths, anything outside tests/, the tests/support/
    helpers, conftest.py, and files missing from the working tree (deleted in
    the PR).
    """
    kept = []
    for path in sorted(set(paths)):
        parts = PurePosixPath(path).parts
        if not path.endswith(".py") or not parts or parts[0] != "tests":
            continue
        if parts[1:2] == ("support",) or parts[-1] == "conftest.py":
            continue
        if not Path(path).is_file():
            continue
        kept.append(path)
    return kept


def changed_test_files(base):
    """Return the e2e test files the branch changes against base."""
    diff = subprocess.run(
        ["git", "diff", "--name-only", "--diff-filter=ACMR", f"{base}...HEAD", "--", "tests/"],
        capture_output=True,
        text=True,
        check=True,
    )
    return select_test_files(diff.stdout.split())


def write_stubs(directory):
    """Write failing `incus` and `sudo` stubs into directory."""
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    for name in ("incus", "sudo"):
        stub = directory / name
        stub.write_text(STUB_TEMPLATE.format(name=name))
        stub.chmod(0o755)


def stub_env(stubs_dir, home_dir):
    """Return the environment for a parse run: stubs first on PATH, empty HOME.

    COI_INCUS_GROUP_REEXEC marks the incus-admin sudo re-exec as already done
    (internal/container/group_reexec.go), so no real sudo is needed.
    """
    env = dict(os.environ)
    env["HOME"] = str(home_dir)
    env["PATH"] = f"{stubs_dir}{os.pathsep}{env.get('PATH', '')}"
    env["COI_INCUS_GROUP_REEXEC"] = "1"
    return env


def parse_mismatch(coi, argv, env, cwd):
    """Run one coi command line; return a mismatch message, or None if it parses.

    A parse error happens before any Incus call, so a stub failure or a run
    that times out means the parse passed.
    """
    proc = subprocess.Popen(
        [coi, *argv],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        env=env,
        cwd=cwd,
        start_new_session=True,
    )
    try:
        out, _ = proc.communicate(timeout=RUN_TIMEOUT_SEC)
    except subprocess.TimeoutExpired:
        os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        proc.communicate()
        print(f"  ran past parsing (killed after {RUN_TIMEOUT_SEC}s)")
        return None
    for line in out.splitlines():
        for pattern in PARSE_ERRORS:
            if pattern.search(line):
                return f"{line} (exit {proc.returncode})"
    if proc.returncode == EXIT_USAGE and not (argv and argv[0] == "health"):
        # coi health exits 2 for an unhealthy system (documented in its help),
        # so its status code is not a usage signal. cobra prints usage first
        # and the error last; coi's own validation errors are one bare line.
        lines = [line for line in out.splitlines() if line.strip()]
        detail = next(
            (line for line in lines if line.startswith("Error:")),
            lines[-1] if lines else "",
        )
        return f"exit {EXIT_USAGE} (usage error): {detail}"
    return None


def main(argv=None):
    """Check every coi command line of the changed (or given) e2e tests."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[1])
    parser.add_argument("--coi", required=True, help="path to the built coi binary")
    parser.add_argument(
        "--base", default="origin/master", help="ref to diff against when no files are given"
    )
    parser.add_argument("files", nargs="*", help="test files to check instead of the changed ones")
    args = parser.parse_args(argv)

    files = select_test_files(args.files) if args.files else changed_test_files(args.base)
    if not files:
        print("no changed e2e tests")
        return 0

    commands = []
    for path in files:
        commands.extend(collect_command_lines(path))

    failed = 0
    with tempfile.TemporaryDirectory(prefix="check-e2e-argv-") as tmp:
        stubs = Path(tmp) / "stubs"
        write_stubs(stubs)
        for cmd in commands:
            shown = " ".join(cmd.argv) if cmd.argv is not None else "<dynamic>"
            label = f"{cmd.file}:{cmd.line}: coi {shown}"
            if cmd.skip:
                print(f"{label}: SKIP ({cmd.skip})")
                continue
            # Fresh HOME and cwd per command: one run must not seed an alias
            # registry or a file the next run then finds.
            with tempfile.TemporaryDirectory() as run_dir:
                home = Path(run_dir) / "home"
                ws = Path(run_dir) / "ws"
                home.mkdir()
                ws.mkdir()
                env = stub_env(stubs, home)
                mismatch = parse_mismatch(args.coi, cmd.argv, env, str(ws))
            if mismatch:
                failed += 1
                print(f"{label}: FAIL {mismatch}")
            else:
                print(f"{label}: OK")
    if failed:
        print(f"\n{failed} of {len(commands)} command lines do not parse as written")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
