"""Helpers for tests of how coi seeds a tool's config into a container.

seed_fake_claude_home builds a fake host HOME holding Claude's login, settings,
CLAUDE.md and state files; pass HOME=<it> to coi so setupCLIConfig copies them
in. assert_claude_config_seeded checks what landed in the container.

write_omp_agent_db builds omp's credential store on the host; launch_omp_no_tool
starts a session with tool=omp that copies the host's ~/.omp/agent into the
container without launching omp.
"""

import sqlite3

from support.helpers import exec_in, start_background_shell, write_trusted_coi_config

CREDENTIALS_MARKER = "fake-token-coi-test"
CLAUDE_MD_MARKER = "host-claude-md-marker-coi-test"
SETTINGS_MARKER = "host-settings-marker"
STATE_MARKER = "host-state-marker"

CREDENTIALS = "/home/code/.claude/.credentials.json"
SETTINGS = "/home/code/.claude/settings.json"
CLAUDE_MD = "/home/code/.claude/CLAUDE.md"
STATE = "/home/code/.claude.json"


def seed_fake_claude_home(tmp_path):
    """Create tmp_path/fake_home with ~/.claude/{.credentials.json,
    settings.json,CLAUDE.md} and ~/.claude.json; return the fake home."""
    home = tmp_path / "fake_home"
    claude = home / ".claude"
    claude.mkdir(parents=True)
    (claude / ".credentials.json").write_text(f'{{"token": "{CREDENTIALS_MARKER}"}}')
    (claude / "settings.json").write_text(f'{{"theme": "{SETTINGS_MARKER}"}}')
    (claude / "CLAUDE.md").write_text(f"# {CLAUDE_MD_MARKER}\n")
    (home / ".claude.json").write_text(f'{{"coiTest": "{STATE_MARKER}"}}')
    return home


def read_in(coi_binary, container_name, path):
    """Return (returncode, combined output) of cat path in the container."""
    return exec_in(coi_binary, container_name, f"cat {path}")


def assert_claude_config_seeded(coi_binary, container_name, output, skip=()):
    """Assert each host file from seed_fake_claude_home landed in the container
    with the host's content, owned by the session user (UID 1000). Paths in
    skip (one of CREDENTIALS, SETTINGS, CLAUDE_MD, STATE) are not checked, for
    a file the test mounts itself. output is coi's launch output, shown on
    failure."""
    expected = {
        CREDENTIALS: CREDENTIALS_MARKER,
        SETTINGS: SETTINGS_MARKER,
        CLAUDE_MD: CLAUDE_MD_MARKER,
        STATE: STATE_MARKER,
    }
    for path, marker in expected.items():
        if path in skip:
            continue
        code, out = read_in(coi_binary, container_name, path)
        assert code == 0 and marker in out, (
            f"{path} should be seeded from the host: {out}\nlaunch output:\n{output}"
        )
        code, out = exec_in(coi_binary, container_name, f"stat -c %u {path}")
        assert out.strip().splitlines()[-1:] == ["1000"], f"{path} should be owned by 1000: {out}"


def assert_read_only(coi_binary, container_name, path):
    """Assert path is in the container and the session user cannot write it, so
    a test whose point is a read-only mount cannot pass with the mount gone."""
    code, out = exec_in(coi_binary, container_name, f"test -e {path} && echo PRESENT")
    assert code == 0 and "PRESENT" in out, f"{path} should be mounted: {out}"
    probe = (
        f"if [ -d {path} ]; then touch {path}/.coi-write-probe; else touch {path}; fi && echo WROTE"
    )
    code, out = exec_in(coi_binary, container_name, probe, user=1000)
    assert code != 0 and "WROTE" not in out, f"{path} should be read-only: {out}"


def write_omp_agent_db(home, salts):
    """Create <home>/.omp/agent/agent.db with an auth_credentials table holding
    one row per entry of salts (a None salt is stored as SQL NULL). omp marks a
    credential sealed at rest by setting its salt, so a non-NULL salt is what
    coi's sealed-store probe looks for."""
    agent = home / ".omp" / "agent"
    agent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(agent / "agent.db")
    try:
        con.execute("CREATE TABLE auth_credentials (id INTEGER PRIMARY KEY, data TEXT, salt TEXT)")
        con.executemany(
            "INSERT INTO auth_credentials (data, salt) VALUES (?, ?)",
            [("host-credential", salt) for salt in salts],
        )
        con.commit()
    finally:
        con.close()


def launch_omp_no_tool(coi_binary, workspace_dir, fake_home):
    """Start `coi shell --background --no-tool` with tool=omp and HOME=fake_home,
    so setup copies the host's ~/.omp/agent into the container without launching
    omp. Returns (container_name, combined coi output)."""
    env = write_trusted_coi_config('[tool]\nname = "omp"\n')
    env["HOME"] = str(fake_home)
    name, result = start_background_shell(
        coi_binary,
        workspace_dir,
        env,
        slot=1,
        timeout=180,
        debug=False,
        extra_args=("--no-tool",),
    )
    return name, result.stdout + result.stderr
