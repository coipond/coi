"""
Shared CLI fixtures for the exit-code tests under tests/errors/.
"""

# Exit code for a usage error (bad flag, bad command, bad argument count).
EXIT_USAGE = 2

# Parent commands that only dispatch to subcommands (no Run/RunE of their own).
# Listed as argument lists so a test can splat them: `coi <parent> [sub]`.
DISPATCH_ONLY_PARENTS = [
    ["completion"],
    ["container"],
    ["file"],
    ["hosts"],
    ["image"],
    ["profile"],
    ["schema"],
    ["snapshot"],
    ["tmux"],
    ["tool"],
    ["validate"],
]
