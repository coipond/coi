# CHANGELOG

## Unreleased

### Features

- [Feature] **`[limits.runtime] restart_on_max_duration` restarts an attached `coi shell` session stopped at `max_duration`** — coi then starts the same session again with `--resume`: a persistent container is started again, an ephemeral one is replaced by a new container on the same slot, and the limit counts again from the new start. A session that holds no conversation (nothing was sent before the limit) starts a new session on the slot instead, so the tool comes back at its prompt rather than failing the resume; this applies to Claude and Codex, which can tell from the saved session, while other tools and a session whose save failed are resumed as before. The stop ends every process and connection left in the container (for example an SSH session that outlived its purpose). Default `false`; it needs `auto_stop` and applies to an attached `coi shell` only, not to `coi shell --background` or `coi run`.
- [Feature] **`[limits.runtime] stop_idle_wait` holds the `max_duration` stop of a `coi shell` session while you type** — set e.g. `stop_idle_wait = "30s"` and, when `max_duration` is reached, the session supervisor waits until the tool's tmux session had no key or mouse input for that long before it stops the container (and, with `restart_on_max_duration`, restarts the session). A session nobody is attached to counts as idle and is stopped at once; attached clients see a status-line message when the wait starts. `stop_idle_max_wait` (default `"15m"`) caps the wait, so a session that is never idle is still stopped. Only input counts: a tool working on a turn while nobody types is stopped once `stop_idle_wait` passes. Default `"0"` (stop at once, as before); not applied to `coi run`, or when the session supervisor could not start.
- [Feature] **`[tool] skills` installs skill folders into the selected tool** — list host folders (each with a `SKILL.md`) in your config or a profile; at every `coi shell` and `coi run --prompt` launch coi copies them, files read-only, into the tool's skills directory (`~/.claude/skills`, `~/.config/opencode/skills`, `~/.pi/agent/skills`, `~/.codex/skills`, or `~/.agents/skills` for omp and goose), so a profile that switches tool needs no per-tool skills mount. Ignored, with a warning, in a project's `.coi/config.toml` or project profiles. If a mount overlaps the tool's skills directory (at it, between home and it, or below it), the install is skipped with a warning: a leftover skills mount is never written through.
- [Feature] **A tool can be declared in `~/.coi/tools/<name>/tool.toml`, without Go code** — `[tool] name = "<name>"` selects it. The file sets `binary`, `launch_args`, `resume_args` (with a session ID) and `continue_args` (without one), where `{session_id}` expands to coi's session ID on launch and to the resumed ID on resume; `config_dir` and `config_files` copied from the host; `sandbox_settings_file` (JSON) and the `[sandbox_settings]` merged into it; `auto_context_file` in `config_dir` that gets the sandbox context; `[env]` for the container, where `{workspace}` expands to the workspace path; and `[session] files`, a glob in `config_dir` whose newest match names the session to resume. A declared tool gets the same git identity, credentials and session save as a built-in, and `coi list`, `coi clean --sessions` and `coi df` find its saved sessions also when another tool is configured. `coi build` does not install a declared tool: install its binary with `[container.build]` `script` or `commands`, or `[tool] pre_launch`; `coi build` and a launch without the binary say so. A built-in name (e.g. `claude`) always selects the built-in. An invalid file fails with exit code 5 and names the file; `coi health` reports its error.
- [Feature] **`coi container exec --env NAME` passes coi's own value of `NAME`** — a bare name, without `=VALUE`, takes the value from coi's environment (it is skipped when unset; it was always skipped), so a caller can keep a secret off coi's command line too. `--env KEY=VALUE` works as before.
- [Feature] **`coi freeze [container-name]` freezes a running container** — its processes stop at once and keep their memory state; `coi unfreeze` resumes it. A name or alias picks the container; without one, coi freezes the running container of the current workspace (`--slot` picks one of several). It refuses containers that are not coi containers or not running, and `coi list` shows `Reason: user` for the frozen container.
- [Feature] **`coi df` shows the disk space of coi containers, images and saved sessions** — with how much `coi clean` can reclaim (stopped containers that are not persistent, only those older than `[clean] stopped_older_than` when it is set, and saved sessions with `--sessions`). `--verbose` lists each container, image and session, `--json` prints it as JSON. A container whose storage pool reports no usage (a `dir` pool without quotas) shows `unknown`.
- [Feature] **`coi clean` can keep recently used stopped containers: `[clean] stopped_older_than`** — set in the config or a profile (e.g. `"7d"`, `"36h"`), `coi clean` deletes only stopped containers whose Incus `last_used_at` (the last start, or creation if never started) is older than that. Unset (the default), it deletes every stopped container that is not persistent. A profile's value applies with `--profile`, else from the `[defaults] profile`; a project's `.coi/config.toml` or `.coi/profiles` value is ignored.
- [Feature] **`[network] mode = "learn"` suggests an `allowed_domains` list** — it runs like `open` mode (same metadata block) and records each address, protocol and port the container opens a connection to, on the host. When `coi shell` or `coi run` ends, it prints an `allowed_domains = [...]` block to paste into an `allowlist` profile, without private, link-local or loopback addresses; `coi shell` also saves it to `~/.coi/logs/<container>.allowed-domains.toml`. The agent chooses what it reaches: review the list before you use it. Like `open`, a project `.coi/config.toml` cannot set it.
- [Feature] **`install.sh` verifies the downloaded binary against the release `checksums.txt`** — it stops without installing on a mismatch, or when `checksums.txt` is missing or has no line for the binary.
- [Feature] **`coi shell` and `coi run` note when security monitoring is off in `restricted` or `allowlist` mode** — one line says how to turn it on with `[monitoring] enabled = true`.
- [Feature] **The `coi shell` grants report names the exfiltration risk** — when the agent holds private data (the tool's config files, `[[credentials]]`, mounts besides the workspace, or `forward_env`/`env_commands` variables) and the network mode lets public egress out (`restricted`, `open`, `learn`), a `Risk` row lists them, e.g. `exfiltration: tool config (.credentials.json) + public egress (restricted)`, with how to remove a leg (`allowlist` mode, or fewer grants). Content the agent reads is the third leg and is taken as present. `coi shell --json` lists the same legs in `exfiltration_risk` (`[]` without the risk).
- [Feature] **The audit log records coi's policy decisions, with the reason** — when coi sets up a container (`coi shell`, `coi run`, `coi container launch`), it writes one record per decision to `~/.coi/audit/<container>.jsonl`: each untrusted mount, socket, credential or port coi drops (or a reused container keeps), each setting refused from an untrusted project config or profile, each protected path mounted read-only or refused, and the network policy applied. A record has the threat-event fields with `level` `info`, `category` `policy`, the reason in `description`, `action` `applied` or `refused`, and `evidence.policy`. `coi audit` prints them. Firewall verdicts per connection and write denials inside the container are not recorded.
- [Feature] **A saved session records what produced it** — `coi shell` writes `coi_version`, `tool`, `image_alias` (the alias the container was created from) and `image_fingerprint` (the image it was created from) to the session's `metadata.json`, and `coi list --all --format json` shows them for each saved session. Metadata written by an older coi has none of these fields.

### Breaking

- [Breaking] **Unknown flags and unknown commands exit 2** — an unknown flag (`coi build --bogus`) and an unknown command at the root (`coi foo`) exited 1; an unknown subcommand of a parent that only dispatches (`coi container bogus`, `coi image bogus`, …) printed help and exited 0. All now exit 2, the code for a usage error, as a wrong argument count already did. A parent command run with no subcommand still prints its help and exits 0. A flag whose value is of the wrong type or missing (`coi --slot abc`, `coi list --format`) is unchanged and still exits 1. Scripts that checked for exit 1 on a bad flag or command, or exit 0 on a mistyped subcommand, see the change.
- [Breaking] **Commands reject extra positional arguments instead of ignoring them** — `coi audit [container]`, `coi logs [container]` and `coi monitor [container]` ignored a second argument, and `coi version`, `coi clean`, `coi health`, `coi trust`, `coi untrust`, `coi profile list`, `coi snapshot list`, `coi tmux list`, `coi image list`, `coi container list`, `coi schema profile`, `coi tool spec`, `coi update`, `coi update core` and `coi update patterns` ignored every positional argument; each now prints an error and exits 2, as a wrong argument count already does on commands that check it (e.g. `coi list foo`). `coi kill`, `coi persist` and `coi shutdown` still take any number of container names.
- [Breaking] **Environment values are not on the host `incus` command line** — `coi shell`, `coi run` and `coi container exec` passed each variable (config `environment`, `forward_env` values, `env_commands` tokens) as `incus exec --env KEY=VALUE`, so any host user could read the values with `ps` while the exec ran, for an interactive session the whole session. coi now sends the values to the container on the exec's stdin; an interactive or streamed exec (the session, a `coi run` command) gets them from a file only the exec user can read, in the container's temp dir, which is deleted before the command starts. `coi attach` sets only `TERM`, which stays on the command line. The command sees the same variables. A variable name that is not a shell name (letters, digits and `_`, not starting with a digit), e.g. `MY-VAR`, now stops the command with `invalid environment variable name`; Incus set it before. An exec with variables needs `sh` in the image.
- [Breaking] **`coi container launch` and `coi container start` set eth0 anti-spoofing on coi containers** — they started the container without `security.ipv4_filtering`, `security.mac_filtering` and `security.port_isolation` on eth0, so in `restricted` and `allowlist` mode in-container root could bypass the egress rules from a second source IP and reach sibling containers on the bridge. `coi container launch` now sets the keys before the first boot in every mode, as `coi shell` does: in `restricted` and `allowlist` mode it fails without starting the container when they cannot be set, in `open` mode it warns. An `open`-mode container it launches can no longer reach sibling containers on the bridge. In `restricted` and `allowlist` mode, `coi container start` sets the keys on a stopped coi container that lacks them, and fails without starting it when they cannot be set; it refuses a frozen or running coi container that lacks them (stop it and start it again). Containers outside coi's naming scheme are not changed.
- [Breaking] **A config load error prints only the error, without the command's usage** — when coi cannot load its config (e.g. `~/.coi/config.toml` is invalid TOML or a directory) or `--profile` names no known profile, the command printed the full usage text before the `Error:` line; it now prints only the error. Exit codes do not change. Bad flags and arguments still print the usage.
- [Breaking] **`coi monitor` checks connections like the session monitor** — with the `[network]` and `[monitoring]` settings of the container's current `coi shell` session, not of the current directory (the current directory's when the container has no such session). In `restricted` and `allowlist` mode it flags a connection to a private address the firewall does not permit, and in `allowlist` mode one outside `allowed_domains`; it flagged neither. A connection on a common C2 port (e.g. 8080) to a host and port named in `[[network.hosts]]` `ports`, `coi hosts add --ports` or an `allowed_domains` `:port` entry is not flagged; it was HIGH (CRITICAL on 4444 and 5555).
- [Breaking] **`coi run` exits 124 and says on stderr when it stops the container at `[limits.runtime] max_duration`** — it printed nothing and exited with the command's or agent's code (e.g. 143, with `Command exited with code 143`), so a stopped run looked like a failure. It now exits 124 (as `timeout(1)` does), also when the command exits 0 on SIGTERM or the limit hits before the agent starts, prints `Command stopped: max_duration reached` (prompt mode: `Agent stopped: max_duration reached`) instead of the `exited with code` or `completed successfully` line, and prints `[limits] Container will auto-stop after <duration>` at the start (with `auto_stop = false`: `[limits] Runtime limit is <duration>; auto_stop is disabled, the container will not be stopped`) and, when the limit is reached, `[limits] Runtime limit reached (<duration>), stopping container gracefully...` (or `forcefully`) and `[limits] Container stopped due to runtime limit`, on stderr; stdout is unchanged. With `auto_stop = false`, or when the stop fails, the exit code stays the command's. Scripts that check `coi run`'s exit code or compare its stderr see the change.
- [Breaking] **`open` mode does not start when it cannot block the cloud metadata endpoint** — with `block_metadata_endpoint = true` (the default) and no usable nft (`use_sudo = false`, nft not installed or no passwordless sudo for it, e.g. on Colima), or when the nft rules fail, `coi shell` and `coi run` warned, and `coi container start` and `coi container launch` gave no warning; all four ran the container with 169.254.0.0/16 reachable. They now fail with the reason and the fix, and stop the container. Make nft usable (`coi health --fix`), or set `block_metadata_endpoint = false` in `~/.coi/config.toml`. With `block_metadata_endpoint = true`, `coi health` checks nft in open mode as in restricted mode instead of reporting it as not required.
- [Breaking] **`auto_kill_on_critical` pauses a persistent container instead of deleting it** — a CRITICAL threat used to delete every container, also a persistent one with its data. A persistent container (`[container] persistent = true`, or marked with `coi persist`) is now frozen and kept: the security notice names the threat, and `coi list` shows `Reason: monitor:<threat>`. Inspect it, then `coi unfreeze` it or `coi kill` it. Non-persistent containers are still deleted.
- [Breaking] **A wrong number of arguments exits 2 for the commands that check it** — `coi build x` or `coi kill` without a name exited 1; it now exits 2, so scripts that checked for exit 1 on bad arguments get 2. The error has no `Error:` prefix.
- [Breaking] **Sessions get default CPU, memory and process limits** — the default profile sets `[limits.cpu] allowance = "50%"` (half the default CPU weight: the container may use every CPU while the host is idle, and gets the smaller share when host processes need CPU), `[limits.memory] limit = "80%"` of host memory with `enforce = "soft"` (above it the container is throttled, not killed) and `[limits.runtime] max_processes = 10000` (processes and threads). Before, coi set none of them. A persistent container gets them on its next start by `coi shell` or `coi run`; `coi container start` and `coi shell --container` do not change its limits. Set other values in `~/.coi/config.toml` or a profile; `allowance = "100%"`, `limit = "100%"` and `max_processes = 0` lift them.
- [Breaking] **A project profile cannot use a built-in profile's name** — a `.coi/profiles/default/config.toml` or `.coi/profiles/hardened/config.toml` in the project replaced the built-in profile; coi now fails to load and names the file. Rename the directory. A profile of that name under `~/.coi/profiles` still replaces the built-in.
- [Breaking] **A persistent container does not start when a `[[mounts]]` source now resolves to a different directory** — `coi shell`, `coi run` and `coi container start` stop with an error that names the device and the paths; `coi shell` also refuses to attach to such a container that is already running. Before, the container started with the mount as it now resolves. Point the path back, or re-create the container (`coi kill`, then launch again). Containers created by an older coi are not checked.
- [Breaking] **`context` in a project profile is ignored, like `tool.context_file`** — coi warns and loads no context file from a profile under the workspace `.coi/profiles`; it loaded the file the profile named. Put `context` in a profile under `~/.coi/profiles` to keep it.
- [Breaking] **`coi container exec --capture` reports the command's real stderr, and the error in a new `error` field** — `stderr` held `""` on success and the error text (`exit status 3: <stderr, trimmed>`) on failure; it now holds the command's stderr stream, not trimmed, on success and on failure. The error text moved to `error` (`""` on success). `exit_code` and `--format raw` are unchanged.
- [Breaking] **The monitor also flags writes to tool credential files in root's home, in every session** — a write from inside the container to `/root/.claude/.credentials.json`, `/root/.codex/auth.json` or another tool credential file coi copies in is HIGH and pauses the session, as one in the code user's home does; run `coi unfreeze` to continue. This covers sessions in an image without the code user, which run as root and get the copied files in `/root`, and code-user sessions too: a `sudo <tool> login` now pauses the session.
- [Breaking] **Host tool configs that run without a prompt are read-only in the container when present** — pre-commit, lefthook, MCP (`.mcp.json`), Gemini, Cursor hooks, JetBrains (`.idea/`), dev container, npm, yarn, pnpm, irb, pry and mise files that exist at session start can no longer be edited from inside the container, and in-container `git checkout` or `pull` cannot update a tracked one: change it on the host, or opt out with `writable_paths` in `~/.coi/config.toml`. An absent one can still be created.
- [Breaking] **The audit log holds policy records, also without monitoring** — `jq 'select(.id != null)'` on `~/.coi/audit/<container>.jsonl` selected only threat events; it now also selects policy records: add `and .category != "policy"`. `coi audit <container>` for a container coi set up without monitoring failed with `no audit log found`; it now prints the container's policy records.
- [Breaking] **`coi clean` keeps stopped persistent containers** — it deleted every stopped container, persistent ones too, although stopped is a persistent container's normal state after `close` or a poweroff; `--force` deleted them without a prompt. `--pools` deleted every coi container in an unreferenced storage pool, persistent ones too. Both now keep persistent containers and print how many they kept, also with `--all`. Add `--include-persistent` to delete them too; the lists mark them `(persistent)`. A persistent container created by coi 0.16 or older, marked only by its saved session, gets the `user.coi.persistent` key from `coi clean`, so it stays persistent after `--sessions` deletes that session.
- [Breaking] **`coi tool spec` gives claude the system prompt as a file: `--append-system-prompt-file <file>`** — the command had `--append-system-prompt "$(cat <file>)"`, which failed with `Argument list too long` for a system prompt of 128 KiB or more. An orchestrator that checks or edits the printed command must expect the new flag.

### Changed

- [Change] **Faster start of a new `coi shell` or `coi run` container** — the workspace, the mounts and the protected paths are added in one Incus update, not one call each.
- [Change] **`coi shell` and `coi run` count the protected paths at startup instead of listing them** — the setup lines print `Protected paths (mounted read-only): 12`, `Protected git common-dir paths (read-only): 4` and `Host-side immutable protection applied: 12`, and the `coi shell` grants report prints `Protected    12 path(s) (read-only)`. `coi shell --json` still lists each path in `protected`.
- [Change] **The sandbox context keeps per-session values in one last section, `# This Session`** — the workspace path, container name, timezone, SSH agent, GitHub CLI, forwarded environment variables, protected paths, published ports, git configuration and reused-container memory note moved there, so the text before it is the same for every slot and run of one config and the tool's prompt cache keeps it.
- [Change] **User-added protected paths with a `.` or `-` in their name get a hashed Incus device name** — `protect-` plus a hash of the path, so `ab` and `a.b`, or `a-b` and `a/b`, no longer map to one device name. A path whose plain name equals a default path's (`husky`, `git/hooks`) or is 16 lowercase hex characters is hashed too. The default protected paths of 0.18.0 keep their names. A persistent container renames these devices on its next `coi shell` or `coi run`.
- [Change] **Without `$HOME`, the network cache is kept under a per-user directory** — `$XDG_RUNTIME_DIR/coi`, or else `/tmp/coi-<uid>`, created with mode `0700`; it was `/tmp/.coi/network-cache`. coi refuses to use the directory, with an error that names it, when it belongs to another user, is group or world writable or is not a directory.
- [Change] **Incus 7.6 is the recommended version, and `coi shell`, `coi run` and `coi build` warn on older Incus** — 7.6 includes security fixes. The warning gives the upgrade hint; the installer and `coi health` recommend 7.6 too. The minimum stays 6.1.

### Bug Fixes

- [Bug Fix] **`ruby -E<enc> script.rb` is no longer flagged as a Ruby one-liner reverse shell** — the monitor lower-cased the first argument before matching, so the `-E` encoding flag read as `-e`: `ruby -E UTF-8 script.rb` or `ruby -EUTF-8:UTF-8 script.rb` with a network word in its arguments (an IP, `socket`, `tcp`) was a CRITICAL threat. A real `ruby -e '...'` one-liner with a network indicator is still flagged.
- [Bug Fix] **The NFT network monitor no longer flags firewall-allowed LAN traffic at session start** — like the security monitor, it waits for the firewall rules before checking its first packet, so a LAN host reachable under `allow_local_network_access` but not in `[[network.hosts]]` is not reported as a private-network connection.
- [Bug Fix] **Restarting a stopped container reports protected paths only after Incus has added them** — when Incus refused a protected path's device on `coi shell` of a stopped persistent container or with `--container`, coi printed `Protected paths (mounted read-only)` and set the host-side immutable flags before it failed. It now fails without them, as a new container does.
- [Bug Fix] **`coi shell` suggests `coi container stop` to restart or stop a persistent container, not `coi shutdown`** — the warnings for a reused running container whose hardening settings or resource limits differ from the config, and the hint when a persistent session ends with the container running, named `coi shutdown` or `coi kill`, which delete the container and everything installed in it. The warnings now say to stop it with `coi container stop <container>` and launch again; the hint says to stop it (`coi container stop <container>`, `--force` to force it). The no-sudo Docker refusal of a stopped `--container` says to turn the listed keys off on the container or in the Incus profile that sets them, not to unset them, which does not clear a key a profile sets.
- [Bug Fix] **The security monitor pauses again after `coi unfreeze`** — once it had paused a session (or met a container frozen by hand), it logged every later HIGH threat as `logged (already paused)` and never paused that session again. It now pauses whenever the container is running; a HIGH threat on a frozen container is only logged.
- [Bug Fix] **A restricted or allowlist container and a container coi did not create cannot reach each other on the same bridge** — port isolation only keeps two isolated bridge ports apart, so a plain Incus container on coi's bridge and a restricted or allowlist coi container reached each other directly, in both directions, past the firewall. Coi now drops every frame the bridge switches from or to such a container's veth (a `coi-iso-<name>` chain in the `bridge coi` table); traffic to the host, DHCP, DNS and internet egress through the gateway are unaffected. The chain goes in with the boot block, so the boot window is covered too, and setup fails if it cannot be installed. Open mode is unchanged and removes a chain left from an earlier restricted session.
- [Bug Fix] **A coi container cannot send into another coi container on the same bridge through a route via the gateway** — port isolation stops direct traffic between containers on one Incus bridge, but root in a container could route a sibling's address via the gateway, and the host routed the packets back onto the bridge, where they reached the sibling. The sibling's replies go back directly and port isolation drops them, so one compromised container got one-way delivery (UDP, raw packets) into any sibling, also a restricted one, and two compromised containers that both routed via the gateway got a full channel. Whether the forward chain allowed it depended on the mode; open and learn mode always did. Every coi container, in every mode, now gets a `coi-hp-<name>` chain on the bridge output hook that drops what the host sends onto the container's own bridge with the container's own address. Frames the bridge switches between ports never pass that hook, so traffic to containers coi does not isolate is unaffected, also on hosts with `br_netfilter` (Docker), and so are replies, DHCP, DNS and Incus network forwards (masqueraded). Containers on another Incus bridge are unchanged: `allow_local_network_access` reaches them as LAN.
- [Bug Fix] **`coi shell --resume`, `coi audit --follow` and restricted/allowlist sessions work for host UIDs above 65535** — `--resume` restores the saved session files instead of starting without them, `coi audit --follow` starts its in-container agent, and with an Incus client older than 7.5, `coi shell` / `coi run` in restricted or allowlist mode install the IPv4-only network config instead of warning and waiting on IPv6. `coi file push` still keeps the host owner.
- [Bug Fix] **`coi shell --resume` and `coi info` pick the newer of two sessions saved in the same second** — `saved_at` in a session's `metadata.json` had whole seconds, so two sessions saved or started in one second (e.g. parallel `coi run` launches from a script) tied, and the one whose session ID sorts first was taken as the latest. `metadata.json` now stores `saved_at` with sub-second precision; `coi list --all`, `coi list --format json` and `coi info` still print it at whole seconds, and sessions saved by an older coi are still read.
- [Bug Fix] **A read-only mount under a tool's config dir no longer leaves the session logged out (#1232)** — a `[[mounts]]` entry under `~/.claude` (e.g. `skills`, a statusline script, `settings.json`) or at `~/.claude.json` stopped coi 0.18.0 from copying the tool config in: the container started without `.credentials.json`, `settings.json`, the host `CLAUDE.md` and `~/.claude.json`. coi now leaves mount points alone when it fixes file ownership, and a file it cannot fix or a `settings.json` it cannot write is a warning. `--resume` into a new container restores the saved session around the mounts instead of stopping at the first one.
- [Bug Fix] **The monitor no longer kills the container for reverse-shell commands named in another program's arguments** — a search pattern (`grep -rn "bash -i" .`), a commit message, an agent prompt, or a here-document or comment in a shell command (`cat > notes.md <<EOF`) that contained one was CRITICAL. The reverse-shell patterns now match the command a process runs and the code it passes to an interpreter (`sh -c`, `python -c`, `perl -e`, `ruby -e`, `php -r`); real reverse shells are still CRITICAL.
- [Bug Fix] **`coi shell` saves a stopped leftover container's session before removing it (#1204)** — also without `--resume` or when resuming another session: the leftover's latest turns go to the session that ran in it, of any tool. If that save fails, coi warns, writes the failure to the session log, removes the container and goes on with the launch. A leftover created after the newest save that names it (its own session failed to set up, or was resumed on another slot) is still removed unsaved, with a log line.
- [Bug Fix] **Environment values reach the tmux session without appearing on any command line** — coi hands the session's variables to tmux in a temporary file only the session user can read, removed after use; the tmux processes in the container no longer list them in their arguments.
- [Bug Fix] **A failed or interrupted `coi shell` setup no longer leaves the container behind** — when a setup step fails (e.g. resource limits, NIC security or the container start) or Ctrl+C or SIGTERM interrupts it, a container the launch created is removed; a persistent one, or a stopped one the launch restarted, is stopped and kept. The host-side immutable flags the launch set on protected paths are cleared too.
- [Bug Fix] **Session saves and tool data copies stop when the container stops sending data** — the one-stream session save gives up after 15 s without data (or after 30 minutes) and falls back to the file pull, and copying opencode2 plans out of a reused container skips FIFOs, sockets and devices it cannot read instead of waiting on them.
- [Bug Fix] **The file pull of a session save and the opencode2 plan copy stop at 8 GiB, like the one-stream session save** — they wrote a container's directory to the host whatever its size, for up to 30 minutes, so one huge file in it could fill the host disk. Past 8 GiB of file content the pull now fails and keeps nothing on the host: the session save fails, and the plans stay in the container, hidden by the mount.
- [Bug Fix] **The network monitor reads the network namespace of every thread** — not only the one of each process's main thread, so connections in a namespace that only another thread of a process uses are checked too.

## 0.18.0 (2026-12-04)

### Features

- [Feature] **tmux settings live in `[shell.tmux]`, and right-click no longer opens tmux's menu (#1186)** — a right-click goes to the program in the pane, Shift+right-click reaches the terminal's menu, and the wheel still scrolls. Set `right_click_menu = true` to keep tmux's menu; in a persistent container it comes back after the tmux server restarts.
- [Feature] **`coi shell` and `coi run` warn when a reused persistent container runs an outdated image (#1173)** — after `coi build --force`, coi says to recreate the container. `coi list` shows `Image outdated:` and `coi list --json` an `image_outdated` field.
- [Feature] **`coi list` shows why coi stopped or froze a container (#1174)** — a `Reason:` line (`monitor:<threat>`, `max_duration` or `user`), and `state_reason` / `state_reason_at` in `--json`.
- [Feature] **`[container] keep_on_failed_save` (#1134)** — keeps a non-persistent container whose session save failed, so the conversation can be saved later with `coi shell --resume=<id>`.
- [Feature] **The sandbox context says when `[tool] memory = "fresh"` reset the tool's memory (#1168)** — so the agent knows what earlier sessions installed is still there.

### Breaking

- [Breaking] **Config files refuse unknown keys (#1186)** — `~/.coi/config.toml`, `$COI_CONFIG` and a project `.coi/config.toml` fail to load and name each unknown key, as profiles already did. Removed sections fail too: delete `[network.logging]`.
- [Breaking] **`[shell] use_tmux` is now `[shell.tmux] enabled` (#1186)** — rename the key; the old one fails to load.
- [Breaking] **Removed config-shaped flags fail as plain unknown flags (#1186)** — `--tmux`, `--tool`, `--image`, `--persistent`, `coi build --compression` and `coi shutdown --timeout` no longer print a migration hint.
- [Breaking] **`coi list` rejects positional arguments (#1180)** — `coi list foo` exits 2 instead of ignoring `foo`. Filter with `--running`, `--stopped` or `--status`.
- [Breaking] **`restricted` and `allowlist` modes need NIC anti-spoofing on `eth0`, also on a reused persistent container (#1167)** — coi sets the missing keys on restart and refuses to start when it cannot. `open` mode still only warns.
- [Breaking] **A connection attempt the firewall rejects is a WARNING, not a HIGH threat (#995, #1169, #1183)** — it no longer pauses the container. Attempts to `[monitoring] rejected_burst_threshold` (default 10) destinations within `rejected_burst_window_sec` (default 60) are HIGH. `coi monitor` rates them the same way.
- [Breaking] **The security monitor flags writes to the code user's persistence and credential files (#1157)** — `~/.ssh/authorized_keys`, `~/.bashrc`, `~/.profile`, the user crontab and copied-in tool credential files. A write is HIGH and pauses the session; run `coi unfreeze` to continue.

### Changed

- [Change] **The `hardened` profile uses `allowlist` network mode (#1166)** — with a default host list; `coi profile info hardened` shows it.
- [Change] **Faster session start (#1162, #1187)** — tool config is set up in one exec and one push per file, and a reused container's device changes are applied in one Incus update.

### Bug Fixes

- [Bug Fix] **Claude Code's "Autocompact now defaults to 400k tokens" dialog no longer blocks every new container (#1185)** — coi marks it as seen in the copied `~/.claude.json`, as pressing Esc would.
- [Bug Fix] **`coi run --prompt` and `coi tool spec` pass prompts starting with `-` and prompts of 128 KiB or more (#1181, #1188)** — the prompt goes to claude on stdin (to codex after `--`).
- [Bug Fix] **`coi validate profile` names the unknown key in a nested section (#1186)** — instead of only `/network: validation failed`.
- [Bug Fix] **`coi shell` refusals for a running container suggest `coi container stop` (#1184)** — not `coi shutdown`, which also deletes a persistent container.
- [Bug Fix] **`opencode2 upgrade` works (#964, #1179)** — OpenCode v2 is installed with mise.
- [Bug Fix] **`/tmp` files are no longer removed after one hour unused (#1172)** — `[limits.disk] tmp_max_age` (default `"7d"`) and `tmp_max_size` (default `"4GiB"`, least recently used first) replace it; `"0"` turns a limit off. The size limit takes effect after `coi build --force`.
- [Bug Fix] **Session start fails when a protected path cannot be protected (#1165)** — instead of continuing without it.
- [Bug Fix] **Session save no longer hangs on FIFOs and sockets in the tool config directory (#1145)**.
- [Bug Fix] **`coi shell --resume` saves a stopped session container before removing it (#1133, #1161)** — so the session's latest turns are kept after a host reboot or a killed coi.
- [Bug Fix] **`coi update patterns` updates existing GTFOBins and Sigma databases (#1159)**.
- [Bug Fix] **The security monitor checks connections in nested network namespaces (#1164)** — e.g. from a Docker container inside the session.
- [Bug Fix] **The security monitor no longer flags firewall-allowed LAN traffic at session start (#1189)** — its first poll waits for the firewall rules.
- [Bug Fix] **The security monitor no longer flags a service on a port you permitted (#1139)** — an explicit `host:port` permit skips the suspicious-port check.
- [Bug Fix] **The security monitor finds the right container in a non-default Incus project (#1157)**.
- [Bug Fix] **Sensitive-file monitoring detects access when coi runs as root or with the needed capabilities (#1153)**.
- [Bug Fix] **IPv6 and boot-time egress are dropped at the container's veth (#1136)** — so `restricted` and `allowlist` modes also hold on bridged networks.
- [Bug Fix] **omp keeps its sessions in the workspace and gets the sandbox context and your credentials (#1142)**.
- [Bug Fix] **`coi profile info` prints every `[container]` key it detects (#1177)**.
- [Bug Fix] **`coi exec --capture` keeps the command's exit code (#1178)** — an Incus error no longer collapses it to 1 or prefixes the JSON stderr.

## 0.17.0 (2026-11-25)

### Features

- [Feature] **goose support (#978, #982, #1049, #1083, #1085)** — add `"goose"` to `[container.build] agents` and set `[tool] name = "goose"`. coi brings in your goose config and credentials, keeps sessions per workspace, supports `--resume`, `permission_mode` and `coi run --prompt`. Fixes #970.
- [Feature] **`[tool] memory = "fresh"` (#1124)** — a persistent container starts each new session without the tool's earlier conversation history and memory; packages, files and settings stay. `--resume` still brings back the resumed session. Fixes #1096.
- [Feature] **`coi shell --json` (#1086)** — prints the startup access summary as JSON.
- [Feature] **The security monitor detects more reverse shells (#1156)** — a shell whose input or output is a network connection is flagged as critical.

### Breaking

- [Breaking] **`open` mode blocks the cloud metadata endpoint (#1143)** — set `block_metadata_endpoint = false` to reach it.
- [Breaking] **`restricted` and `allowlist` modes block Tailscale and CGNAT addresses (#1135)** — `100.64.0.0/10` is treated as a private network. To reach a peer, use `[[network.hosts]]` or `allow_local_network_access = true`.
- [Breaking] **The security monitor flags LAN connections in `restricted` mode (#1081)** — as it already did in `allowlist` mode. Destinations the firewall allows are not flagged.
- [Breaking] **LAN traffic in `open` mode is no longer flagged (#1006)** — use `restricted` or `allowlist` mode to have it detected.
- [Breaking] **Persistent containers are reused when config doesn't say otherwise (#1146)** — a container made persistent (e.g. with `coi persist`) is restarted and kept instead of being replaced. Set `[container] persistent = false` for the old behaviour.
- [Breaking] **I/O alerts count workspace I/O where possible (#1140)** — installing packages or pulling images no longer counts as a large workspace read. Where coi can't tell the two apart, the alert says "container I/O".
- [Breaking] **`coi build` uses Ubuntu 26.04 LTS (#972, #1109)** — existing images keep their base until rebuilt. To stay on 24.04, set `[container.build] base = "ubuntu:24.04"`.
- [Breaking] **The image no longer includes snapd (#1047)** — it caused monitor alerts at startup. Takes effect after `coi build --force`.
- [Breaking] **Restarting a persistent container applies the current `[limits]` (#974)** — limits set by hand with `incus config` are replaced; move them into `[limits]`.
- [Breaking] **`coi kill`, `coi shutdown` and `coi attach` reject ambiguous arguments (#1038, #1061, #1048)** — e.g. `--slot` or `--all <name>`, which used to be ignored or act on every container. To target a slot, use `<alias>-<N>` or the container name.
- [Breaking] **An alias ending in `-<N>` means the alias (#979)** — `app-2` is no longer read as slot 2 of `app` when an alias with that full name exists.
- [Breaking] **`coi run` passes everything after the command to the command (#968)** — put coi flags before the command.
- [Breaking] **`coi clean --orphans` only removes network interfaces coi created (#1067)** — remove older leftovers with `sudo ip link delete <veth>`.
- [Breaking] **`coi file pull` refuses symlinks on every Incus version (#1025)** — pull the target path instead.
- [Breaking] **An invalid `[ports]` section in a config file is an error (#1093, #1026)** — config files get the same checks as profiles.

### Changed

- [Change] **The `hardened` profile runs without sudo (#1138)** — the agent can't become root. New setting: `[security] passwordless_sudo` (default `true`).
- [Change] **`restricted` and `allowlist` modes block services on the host (#981)** — allow one with `[[network.hosts]]` or `allowed_domains`, or all with `[network] allow_host_access = true`.
- [Change] **Warning for private `allowed_domains` addresses that allowlist mode blocks (#1089)**
- [Change] **Faster commands on busy hosts (#999, #1000, #1001, #1003, #1004, #1007, #1020)** — with many containers, sessions, profiles or large allowlists.
- [Change] **A broken profile only fails commands that use it (#1003)**
- [Change] **Clear message when the configured tool is not installed (#986)**
- [Change] **`coi build` no longer connects to SSH port 22 (#1022)**
- [Change] **`coi shell <alias>` warns when `-w` is ignored (#1078)**
- [Change] **`strip_attribution` also covers pull requests (#973)**
- [Change] **Smaller sandbox context file (#941)** — it uses less of the agent's context window.
- [Change] **Incus 7.5 is the recommended version (#953)** — the minimum stays 6.1.
- [Change] **`[network.logging]` is removed (#961)** — it never did anything; configs that set it still load, with a warning.
- [Change] **`coi image list` hints are up to date (#950)**

### Bug Fixes

- [Bug Fix] **`block_metadata_endpoint` works in allowlist mode with local network access on (#1143)**
- [Bug Fix] **`coi persist` keeps the container (#1146)** — it is no longer deleted at the end of the session.
- [Bug Fix] **An interrupted session save no longer loses the saved session (#1132)**
- [Bug Fix] **A reused persistent container drops socket forwards that config no longer asks for (#1137)**
- [Bug Fix] **A session that ends while Incus is unreachable is left intact (#1131)** — coi no longer reports it as removed.
- [Bug Fix] **The security monitor keeps running when Incus or the container hangs (#1080, #1056)**
- [Bug Fix] **auth.log and syslog monitoring no longer stops at random (#1055)**
- [Bug Fix] **The security monitor no longer pauses containers for harmless traffic (#1041, #1005, #972)** — nested Docker, DNS lookups in allowlist mode, and systemd-resolved. Fixes #995.
- [Bug Fix] **Long-lived allowlisted connections no longer pause the container (#1044)**
- [Bug Fix] **Blocked DNS lookups in allowlist mode fail at once (#972)**
- [Bug Fix] **More git files are protected from the container (#945, #954, #1063, #1071, #1079, #1084, #1097, #1098, #1099, #1113, #1117)** — submodule and nested repositories, linked worktrees, `commondir`, and paths with special characters.
- [Bug Fix] **A slow `poweroff` no longer leaves an ephemeral container running (#1054)**
- [Bug Fix] **Containers from OCI registry images work with network rules and host entries (#1047)** — fixes #977.
- [Bug Fix] **OpenCode no longer asks for confirmation in bypass mode (#1046)** — fixes #1045.
- [Bug Fix] **opencode2 fixes (#937, #947, #956, #959)** — uses your v2 settings, keeps its own history and plan files, and leaves no background server running.
- [Bug Fix] **Files keep their owners on newer Incus versions (#962, #1052, #1116)** — for `coi file push` and the files coi copies in.
- [Bug Fix] **Files and dirs coi creates in the container belong to the code user (#1106, #1120)**
- [Bug Fix] **The container hostname resolves from the start (#1060)** — takes effect after `coi build --force`.
- [Bug Fix] **The mouse wheel scrolls `coi shell` history (#948, #969)** — takes effect after `coi build`. Fixes #930.
- [Bug Fix] **Image builds no longer hang on a slow apt mirror (#943)**
- [Bug Fix] **`coi build` and `coi health` work for host UIDs above 65535 (#1043)** — `coi build` no longer fails to push its build files, and `coi health` skips the secret masking check with a warning instead of failing it.
- [Bug Fix] **Image builds with pi no longer fail to find the installed pi binary (#1035)**
- [Bug Fix] **pnpm works in the image again (#967)** — rebuild with `coi build --force`.
- [Bug Fix] **Files written to `/tmp` at startup are kept (#955)**
- [Bug Fix] **Network fixes for containers on a non-default network (#1024, #1032)**
- [Bug Fix] **No false bridge forwarding warning (#1002)**
- [Bug Fix] **Session logs describe LAN access correctly (#1108, #1121)**
- [Bug Fix] **coi leaves other containers and their network interfaces alone (#997)**
- [Bug Fix] **Alias fixes (#957, #1076, #1123)** — aliases no longer remember `[defaults] profile`, work when they start with the container prefix, and reach frozen containers.
- [Bug Fix] **`coi list` and `coi top` show the right session, mode and workspace (#1070, #1125)**
- [Bug Fix] **`coi top` is fast again on Incus 7.5 (#966)**
- [Bug Fix] **`coi attach` ignores stopped containers (#1048)**
- [Bug Fix] **`coi shell --slot N` falls back to a lower free slot (#975)**
- [Bug Fix] **`coi shell --resume=<id> --continue` resumes `<id>` (#1078)**
- [Bug Fix] **`coi run` rejects `--resume` and `--continue` (#968)**
- [Bug Fix] **`coi file` fixes (#1051, #1077)** — relative container paths in `pull -r`, and a usage error instead of a crash for an empty path.
- [Bug Fix] **An explicit `max_processes = 0` overrides an earlier limit (#936)** — `0` (unlimited) in a later config or profile layer was ignored, so a limit from an earlier layer stayed.
- [Bug Fix] **Config fixes (#1033, #1126, #1128)** — a config file named twice loads once, an unknown `permission_mode` warns, and a bad workspace config exits 5.
- [Bug Fix] **`coi shell --resume` no longer prints a misleading persistent-mode message (#1019)**
- [Bug Fix] **Help and messages are accurate (#998, #1107, #1127)**

## 0.16.0 (2026-10-23)

### Features

- [Feature] **`coi shell` shows what the session can access (#901)** — at startup, one summary lists what the container can reach on the host: mounts, network, forwarded credentials and environment variables, Docker, and resource limits.
- [Feature] **`coi run --prompt` works with opencode (#904)** — headless prompts now run with opencode as well as claude.
- [Feature] **Agent skill for writing profiles (#900)** — `skills/coi-profile/SKILL.md` helps a coding agent write and check a coi profile.
- [Feature] **OpenCode v2 support (#924)** — `[tool] name = "opencode2"` runs OpenCode v2, which can be installed next to v1.

### Breaking

- [Breaking] **The image ships OpenCode v2 instead of v1 by default (#924)** — to keep using v1, add `"opencode"` to `[container.build] agents`. Takes effect on the next `coi build`.
- [Breaking] **The `default` and `hardened` profiles can't be deleted (#925)** — `coi profile delete` now refuses both names.
- [Breaking] **`coi file push -r` no longer merges into an existing directory (#914)** — it follows the same destination rules as `coi file pull` and won't overwrite an existing target.
- [Breaking] **Project config can't forward host secrets (#898)** — `forward_env` and `[ssh] forward_agent = true` in a repo's `.coi/` config are ignored. Set them in `~/.coi/config.toml` or a profile under `~/.coi/profiles/`.

### Changed

- [Change] **OpenCode v1 is kept on v1.x (#903)** — `coi build` no longer jumps to a new major version on its own.
- [Change] **Faster container removal and build progress (#902)** — removing containers is quicker, and `coi build` shows progress while it runs.

### Bug Fixes

- [Bug Fix] **Resumed sessions use the right profile (#939)** — `coi shell --resume` applies a single profile in the documented order instead of mixing two.
- [Bug Fix] **Resuming opencode reopens the same session (#905)**
- [Bug Fix] **Correct exit codes when Incus is unavailable (#910)** — `coi shell`, `coi run` and `coi build` exit 3, matching the docs.
- [Bug Fix] **`--slot` rejects negative numbers (#921)**
- [Bug Fix] **opencode data no longer fills up the workspace (#933)** — it is stored outside the project, and existing data is moved automatically. Fixes #929.
- [Bug Fix] **`coi audit --file --follow` stops on Ctrl+C (#934)**
- [Bug Fix] **Resume opens the latest Claude conversation (#932)** — it no longer picks an old or empty one.
- [Bug Fix] **`--profile default` works with config mounts (#928)**
- [Bug Fix] **`coi run` keeps an alias's saved profile (#927)**
- [Bug Fix] **`coi file push -r` respects the destination name (#914)**
- [Bug Fix] **`refresh_interval_minutes = 0` turns off allowlist refresh (#895)**
- [Bug Fix] **The README profile example works again (#890, #894)**
- [Bug Fix] **`coi audit` shows security monitor events (#897)**
- [Bug Fix] **Auto-pause and auto-kill settings apply to network threats (#896)**
- [Bug Fix] **`coi tool spec --help` describes `env` correctly (#906)**

## 0.15.0 (2026-10-12)

### Features

- [Feature] **Allowlist mode can reach a single LAN service (#887, #888)** — a `[[network.hosts]]` entry with a private IP and `ports` (e.g. `ports = [443]`) is reachable on just those ports, without `allow_local_network_access` opening the whole LAN. Ports 53 and 853 are refused. Security monitoring, in restricted and allowlist mode, no longer flags (or auto-pauses on) a connection the firewall deliberately allows to a LAN host: a `[[network.hosts]]` service, one added with `coi hosts add`, or a pinned LAN resolver. Other ports on that host are still flagged.

### Breaking

- [Breaking] **Image: guest `apparmor.service` is now masked (#889)** — profiles from `/etc/apparmor.d` are no longer loaded inside the container; Docker's `docker-default` profile and Playwright are unaffected. On hosts that restrict unprivileged user namespaces (Ubuntu 24.04+), tools whose guest profile granted them lose that grant when run as a non-root user: Google Chrome's own sandbox (use `--no-sandbox`), rootless Podman and Buildah (use `sudo`), and Flatpak. Snaps installed inside a container may also stop working. Applies to containers created after the next `coi build`. To get the profiles back in one container, run `sudo systemctl unmask apparmor.service && sudo systemctl start apparmor.service` inside it.

### Bug Fixes

- [Bug Fix] **`coi container stop` removes the container's firewall rules (#891)** — every `coi shell --background` session stopped with `coi container stop` left its rules behind, one leaked set per run until `coi clean --orphans`. Stop now removes them. `coi shell`, `coi run` and now `coi container start` re-apply them on the next start, so a persistent container keeps its isolation.
- [Bug Fix] **`coi container start` and `coi container launch` apply the network isolation (#891)** — both used to only start the container, usually with no firewall rules. Both now install the boot block and the configured mode's rules, as `coi shell` does, and stop the container if they can't be applied. In allowlist mode the resolved addresses are pinned, since no coi process stays behind to refresh them. Containers outside coi's naming scheme are left alone.
- [Bug Fix] **The IPv6 block and boot block follow the container's new veth (#891)** — after a stop that skipped coi's cleanup (`incus stop`, a `poweroff` inside the container, a host crash), setup kept the rule naming the old veth, so the new veth had no IPv6 drop and in-container root could re-enable IPv6 and bypass the firewall. A rule naming another veth is now replaced.

## 0.14.0 (2026-10-09)

### Changed

- [Change] **Faster start and exit for `coi shell` and `coi run`, especially when reusing a persistent container (#871, #872, #874)** — far fewer Incus and firewall calls per launch, and session state is saved in one step on exit. Rebuild the image (`coi build`) to also get instant `exit` detection.
- [Change] **Faster container boot: cloud-init is disabled in the coi image (#873)** — keep it with `[container.build] cloud_init = true`. Takes effect on the next `coi build`.
- [Change] **Primary name is now `Coi`** — `Coi` (Code on Incus) is the product name and `coi` the command. Cosmetic only.
- [Change] **The project moved to [github.com/coipond/coi](https://github.com/coipond/coi) (#848)** — install, update and wiki links point there; old links redirect, and `coi update` from earlier versions keeps working.

### Breaking

- [Breaking] **Direct commits and pushes to `main` and `master` are blocked by default** — agents work on a feature branch and open a PR instead; `git pull` keeps working. Turn it off with `[git] protected_branches = []`.

### Bug Fixes

- [Bug Fix] **Network monitoring rules are removed when a monitored session ends (#882)** — a race in the session's watcher teardown could leave them behind, and the next container given the same IP inherited them.
- [Bug Fix] **coi commands no longer fail when a profile is removed while they run (#885)** — e.g. by an orchestrator that creates and deletes a profile per session; the missing profile is skipped.
- [Bug Fix] **macOS: no Keychain login hint when `CLAUDE_CODE_OAUTH_TOKEN` is set (#851)** — a long-lived `claude setup-token` token needs no Keychain login.
- [Bug Fix] **Git identity on macOS comes from your Mac's gitconfig, not the Colima/Lima/OrbStack VM's (#853)** — including `include.path` files; on a multi-user Mac only your own home is used.
- [Bug Fix] **Parallel launches of the same workspace no longer collide (#876)** — each launch gets its own container instead of failing or disturbing another launch.
- [Bug Fix] **Containers no longer fail to start at random when many share one git identity (#875)** — the shared `[git] readonly` identity file is no longer rewritten on every launch.
- [Bug Fix] **A failed container start is reported right away (#875)** — with the errors from the container's start log, instead of a 30 s wait and "failed to become ready".
- [Bug Fix] **Attaching to a running restricted-mode container no longer leaves it briefly unfiltered (#872)** — its firewall rules are replaced atomically.
- [Bug Fix] **A failed session save no longer deletes the previous saved copy (#872)**.
- [Bug Fix] **An auto-killed container is always removed (#871)** — it could be left behind, stopped.
- [Bug Fix] **Background and detached sessions stay protected (#869)** — security monitoring and the runtime limit keep running until the container stops, not just while `coi shell` runs.
- [Bug Fix] **Profiles can set `[git] protected_branches` and `[limits.disk] size`** — a profile containing either no longer fails to load.
- [Bug Fix] **A repository's profiles can no longer pull files from your machine into the container** — `context_file` and `context_json_file` are ignored in project profiles, as in project config.
- [Bug Fix] **`[tool] binary` now works** — coi launches the configured executable instead of ignoring it.
- [Bug Fix] **Installer works on fresh container and minimal images** — building from source no longer fails on missing package lists.
- [Bug Fix] **Setting up passwordless sudo can no longer break sudo** — the installer and `coi health --fix` validate the rule before installing it.
- [Bug Fix] **`coi health` accepts its own UID-mapping fix** — it stops reporting the problem once the suggested fix is applied.
- [Bug Fix] **`coi health` no longer misses missing sudo rules** — a recently typed sudo password no longer hides them.
- [Bug Fix] **Security monitor no longer stops containers for everyday commands (#846, #855)** — searching code, waiting for a local service, or installing networking tools no longer looks like a reverse shell.
- [Bug Fix] **Reverse-shell detection is harder to evade (#856–#859)** — `/dev/tcp` connections written with quotes, variables or command substitution, and less common shells, are caught.
- [Bug Fix] **Large host UIDs (e.g. Google Cloud OS Login) no longer yield an unwritable workspace (#838)** — coi stops with a clear explanation instead.

### Features

- [Feature] **Run commands before the agent starts: `[tool] pre_launch` (#852)** — e.g. `pre_launch = ["claude update"]` keeps the agent current without rebuilding the image.

## 0.13.0 (2026-09-28)

### Changed

- [Change] **Minimum Go version is now 1.26** — building from source now needs Go 1.26+.

### Bug Fixes

- [Bug Fix] **Clean install no longer leaves a half-configured host (#823, #830)** — Incus setup and detection run via sudo, so a fresh session's not-yet-active group can't silently skip initialization; the Incus client config is handed back to the user afterwards.
- [Bug Fix] **Installer prompts read full answers (#831)** — typing "YES" no longer bleeds leftover characters into the next prompt and silently declines it.
- [Bug Fix] **macOS: hint how to bring a Keychain-stored login into the container (#818)** — `coi shell` prints how to bridge a macOS Keychain OAuth token into the container.
- [Bug Fix] **macOS/Colima: tool credentials now seed from the shared Mac home (#817)** — seeds credentials and config from the Mac's shared home when the guest home has none.
- [Bug Fix] **Image build no longer hangs on broken container IPv6** — `coi build` forces IPv4 with bounded apt timeouts so base-dependency installs no longer stall.

### Features

- [Feature] **Frictionless clean-Ubuntu install (#823, #830)** — `curl | bash` on an empty machine now installs Incus from the Zabbly repo, adds you to `incus-admin`, and initializes storage and networking end-to-end, each step consent-gated (`COI_ASSUME_YES=1` for unattended runs).
- [Feature] **`coi build`/`coi shell` work right after install — no re-login (#830)** — coi transparently re-execs under the fresh `incus-admin` group via sudo when the group isn't active yet.
- [Feature] **`coi health --fix` (#826, #832)** — applies safe remediations for failing checks (incus-admin membership, IPv4 forwarding, passwordless nft sudo), with `--dry-run` to preview.
- [Feature] **Storage pool sized to half the disk (#830)** — the installer creates the zfs/btrfs pool at 50% of disk (50GiB floor) instead of a fixed 50GiB.
- [Feature] **`stop` poweroff alias inside containers (#825)** — `stop` now works alongside `close` and `shutdown`.
- [Feature] **Source builds install their own toolchain (#834)** — the installer offers to install git/make/gcc when building from source, with consent.
- [Feature] **Per-mount UID/GID shifting: `shift` on `[[mounts]]` (#604)** — a bind mount can set `shift = true`/`false` to override the session-wide UID-shifting decision.
- [Feature] **Forensics survive an auto-kill: `[monitoring] forensics_on_kill`** — preserves a forensic copy of a container before an auto-kill deletes it. Opt-in.
- [Feature] **Health probes honor the kernel-surface policy** — `coi health` probes boot with the user's `docker`/`reduce_kernel_surface` policy instead of the full surface.
- [Feature] **Clean commit authorship: `[git] strip_attribution` (#788)** — strips AI-injected attribution (`Co-Authored-By`, "Generated with…") from every commit. On by default.
- [Feature] **`[git] readonly` now makes the commit identity truly unoverridable** — pins `GIT_AUTHOR_*`/`GIT_COMMITTER_*` env and re-stamps commits so the locked identity can't be bypassed.
- [Feature] **Kernel attack-surface hardening: `[container] docker` and `[security] reduce_kernel_surface`** — make Docker-in-container a flag and optionally deny risky syscall families (io_uring, bpf, userfaultfd, keyring).
- [Feature] **Stricter kernel-surface tier: `[security] reduce_kernel_surface_strict` (#790)** — opt-in tier that additionally denies `perf_event_open`. Implies `reduce_kernel_surface`.
- [Feature] **Freshness checks in `coi health`** — warns on old kernel build age, disabled CPU mitigations, near/past-EOL distro, and outdated Incus.

## 0.12.0 (2026-09-09)

### Features

- [Feature] **Switch AI tools on the same container via profiles (#708)** — profiles sharing a `[container] session_name` re-enter the same persistent container with a different AI tool.
- [Feature] **Headless "fire and forget" prompt runs (#701)** — `coi run --prompt` runs the agent to completion on a prompt and exits with its status code.
- [Feature] **Cap a container's disk with `[limits.disk] size` (#728)** — bound a container's root filesystem from a profile (needs a CoW pool).
- [Feature] **`--json` on every command** — any command offering `--format text|json` now also accepts `--json` as shorthand.
- [Feature] **`coi tool spec` — launch spec for external orchestrators (#751)** — prints the exact command and environment to run the profile's AI tool in an existing container.
- [Feature] **`coi top` — live per-container resource usage (#707)** — shows per-container CPU, memory, disk, and network usage, busiest first, with per-process drill-down.
- [Feature] **Machine-readable `~/SANDBOX_CONTEXT.json` (#705)** — A structured companion to `SANDBOX_CONTEXT.md` for programmatic consumers; toggle with `[tool] context_json`.
- [Feature] **OpenAI Codex CLI is now supported (#698, thanks @breml)** — `[tool] name = "codex"` launches straight into codex with per-tool model and effort.
- [Feature] **Oh My Pi (`omp`) is now supported (#743, thanks @VIVAAN-DHAWAN)** — `[tool] name = "omp"` launches straight into omp.
- [Feature] **Per-host ports on `[[network.hosts]]`** — scope a single LAN service to specific ports while the rest of the internet stays open.
- [Feature] **`[git] readonly = true`** — Lock the container's git commit identity so the agent can't change who commits are authored by.
- [Feature] **Per-destination ports in `allowed_domains` (#704)** — Allowlist entries take a `:ports` suffix (`"github.com:443"`), so each destination is reachable only on its own ports.
- [Feature] **`[network] dns_servers` and `allowed_ports` (#704)** — Pin which DNS resolvers are reachable and cap outbound ports for tighter egress control.

### Changed

- [Change] **Mount blocks and `env_command_timeout` now work identically in config and profiles (#783)** — `[mounts]` blocks and `env_command_timeout` can be set in global config, project config, and profiles alike.
- [Change] **More reliable container-status checks (#782)** — status comparisons are now case-insensitive everywhere.
- [Change] **Leaner injected sandbox context, ~30% fewer per-session tokens (#718)** — removed duplicated sections from the injected `SANDBOX_CONTEXT.md`.

### Bug Fixes

- [Bug Fix] **`coi build` works on a non-default `[incus] project` (#777, thanks @marshalfevzi)** — building on a non-default project no longer fails with "image not found".
- [Bug Fix] **Sandbox context no longer duplicates in a Windows-edited `CLAUDE.md`/`AGENTS.md` (#674 follow-up)** — CRLF files no longer get a fresh context block appended every session.
- [Bug Fix] **`coi shell` works under kitty and similar terminals (#772)** — terminals exporting `TERM=xterm-kitty` (and `foot`/`rio`/`contour`/`st-…`) no longer fail with "missing or unsuitable terminal".
- [Bug Fix] **`[limits.disk] tmpfs_size` now applies on `coi run` too (#728 follow-up)** — Previously only `coi shell` honored it.
- [Bug Fix] **`permission_mode = "interactive"` keeps Claude Code's auto mode selectable (#764)** — Interactive mode no longer silently disables the in-session Shift+Tab auto-mode toggle.
- [Bug Fix] **Per-tool model/effort reaches external `coi container exec` and reused containers (#744)** — a profile's `[tool.claude] model`/`effort_level` now applies on `coi container exec` and reused containers.
- [Bug Fix] **Security monitor no longer false-freezes a healthy container** — a transient I/O-counter blip is now clamped so it can't trigger an auto-pause.
- [Bug Fix] **Clearer ephemeral-launch retry messages (#716)** — a failed launch no longer blames UID isolation for unrelated causes.
- [Bug Fix] **`[limits.disk] tmpfs_size` now actually resizes `/tmp` (#733)** — the setting previously had no effect; `/tmp` is now sized as configured.
- [Bug Fix] **`coi shell` honors `[container] storage_pool` (#726)** — Interactive sessions now land on the configured pool instead of always the Incus default.
- [Bug Fix] **`coi run` gets the same hardening as `coi shell` (#726 follow-up)** — NIC anti-spoofing, boot-window egress block, IPv6 disable, credential seeding, and git locks now apply to `coi run`.
- [Bug Fix] **Container no longer blocks host suspend (#706, thanks @blegat)** — masked the container's `udisks2` service so it doesn't stop the host from sleeping.
- [Bug Fix] **`install.sh` initializes a fresh Incus correctly (#703)** — it no longer skips `incus admin init` on real hosts.
- [Bug Fix] **Fewer leaked firewall rules (#696)** — `coi container delete` and `coi clean` now fully reclaim a container's firewall rules.
- [Bug Fix] **Writable workspace on OrbStack ≥2.2.2 (#691)** — `coi container start` applies the UID-mapping fix a pre-upgrade container needs.
- [Bug Fix] **`coi health` flags slow non-thin LVM pools (#686)** — a non-thin (or cluster) LVM pool re-copies the whole image every launch; health now warns.

## 0.11.2 (2026-08-11)

### Bug Fixes

- [Bug Fix] **`coi health` detects firewalld zone bloat, and the installer prevents it (#695)** — a new health check flags ballooned firewalld rulesets, and `install.sh` prevents the enrollment.
- [Bug Fix] **Closed the first nft teardown leaks from the #696 audit** — `coi kill`/`shutdown` now remove the container's IPv6 egress block.

## 0.11.1 (2026-08-11)

### Bug Fixes

- [Bug Fix] **Storage-pool driver check hardened (#684 follow-up)** — the `dir`-driver warning is now sourced from structured data and no longer flakes.

### Features

- [Feature] **`[container] session_name` — named sessions that survive workspace moves** — key a session on a name instead of its workspace path. Trusted-scope only.
- [Feature] **`coi health` flags a `dir` storage pool driver (#659, thanks @technicalpickles)** — a `dir` pool re-unpacks the whole image every launch; the health check warns.

### Bug Fixes

- [Bug Fix] **Workspace filesystem is checked before using a `shift=true` mount (#683, thanks @technicalpickles)** — FUSE-backed shares are detected up front and use `raw.idmap`.
- [Bug Fix] **Reusing a stopped persistent container no longer hard-fails on hosts without idmapped mounts (#685, thanks @technicalpickles)** — reuse applies the same UID-mapping fallback fresh launches use.
- [Bug Fix] **Hosts whose kernel can't do idmapped mounts now fall back automatically (#678, thanks @technicalpickles)** — coi converts to `raw.idmap` and retries instead of failing to launch.
- [Bug Fix] **Fixed a doubled `v` in release versions and a broken `coi update` check (#673, thanks @sklarsa)** — `coi update` no longer wrongly reports you're already on the latest version.
- [Bug Fix] **Sandbox context no longer grows `~/.claude/CLAUDE.md` every session (#674)** — the injected block is delimited and rewritten in place, and already-bloated files are healed.

## 0.11.0 (2026-07-29)

### Breaking Changes

- [Breaking] **`model` moved to `[tool.claude] model` and is now actually wired** — set the Claude model under `[tool.claude]`; a root/`[defaults]` `model` is no longer honored.

### Features

- [Feature] **`COI_TIMING_DEBUG=1` reports where a session's startup time went** — a wall-clock timeline of every `incus`/`nft` call, to help diagnose slow launches.
- [Feature] **`[[network.hosts]]` and `coi hosts` (#605)** — give a container fixed `/etc/hosts` name→address entries with matching firewall reachability. Trusted-scope only.
- [Feature] **`[defaults] profile` (#607)** — pick the profile a bare `coi` uses when `--profile` isn't passed. Trusted-scope only.
- [Feature] **`coi close` is an alias for `coi shutdown` (#593)** — mirrors the `close` verb you type inside a container.

### Bug Fixes

- [Bug Fix] **The installer no longer auto-installs ZFS where that can break the system (#666)** — coi uses ZFS only where it's safe and falls back to btrfs otherwise.
- [Bug Fix] **`raw.idmap` is set when `code_uid` matches the host UID and shift is off (#667)** — fixes an unwritable `/workspace` on that configuration.
- [Bug Fix] **Claude Code's dangerous-permissions confirmation is now actually suppressed in sandbox mode (#649)** — non-interactive sandbox startup no longer stalls on the prompt.
- [Bug Fix] **The installer falls back to btrfs when ZFS can't be set up, and skips ZFS on OrbStack (#661)** — containers no longer silently stay on the slow default storage pool.
- [Bug Fix] **`[[network.hosts]]` in allowlist mode honors `allow_local_network_access` for private targets (#605)** — a private-address host entry no longer aborts setup when local-network access is enabled.
- [Bug Fix] **`coi kill` no longer reports a failure when it loses a delete race for a container it killed (#609)** — a container that's already gone now counts as killed.
- [Bug Fix] **`coi run -- <cmd>` runs with `HOME`/`USER` set (#623)** — `~` and `git config --global` work under `coi run`, matching `coi shell`.
- [Bug Fix] **A `code_uid` remap no longer aborts setup when a read-only mount lives under `/home/code` (#608, thanks @technicalpickles)**.
- [Bug Fix] **A persistent container no longer wedges on restart when a protected path was removed from the workspace (#610)** — security mounts are reconciled on restart and re-established for the current workspace.
- [Bug Fix] **Allowlist mode now works with domains behind rotating IP pools (Vertex, Bedrock, most cloud APIs)** — coi resolves allowlisted domains host-side and pins the same addresses in the container's `/etc/hosts`.
- [Bug Fix] **Allowlist firewall refresh/teardown hardened** — the firewall uses atomic named sets and teardown no longer leaks nft sets across sessions.
- [Bug Fix] **Typing `close` no longer mislabels a shutting-down container as "kept running" or leaks a stopped ephemeral container (#616)**, plus a round of shutdown-detection hardening (#597).
- [Bug Fix] **`coi shell --container <missing>` fails fast with a clear error** instead of a misleading 30s timeout.
- [Bug Fix] **`managed-settings.json` lands root-owned and world-readable (#364 follow-up)** — Claude Code no longer fails OAuth when the host UID differs from the container's code user.

### Security

- [Security] **A container in allowlist mode can no longer reach any nameserver** — DNS egress is blocked so it can't learn an address the firewall wasn't already given.
- [Security] **`coi kill` no longer fails when the container is already gone, and now reports why a delete actually failed** instead of a bare exit code.

## 0.10.1 (2026-07-12)

### Features

- [Feature] **Host port publishing: `[ports] pool` and `[[ports.map]]` (#558)** — publish container ports to `localhost:<port>`: `pool = N` identity-mapped ports, `[[ports.map]]` named services.
- [Feature] **`coi list` shows published ports (#558)** — published ports appear in text output and as `published_ports` in `--format json`.

### Bug Fixes

- [Bug Fix] **`coi list --stopped` no longer titles the output "Active Containers:" (#592)** — the heading now follows the status filter.
- [Bug Fix] **`close`/poweroff inside `coi shell` is no longer mislabeled as a normal exit (#597)** — cleanup now waits for the real shutdown and honors the ephemeral/persistent contract.
- [Bug Fix] **`coi tmux capture` / `send` / `list` and `coi attach` no longer target the wrong user's tmux socket (#588)** — they now resolve the `code` user's actual UID instead of root's socket.

## 0.10.0 (2026-07-10)

### Breaking Changes

- [Breaking] **The legacy `claude-on-incus` name is fully retired** — the installer no longer creates the compatibility symlink and removes a leftover one on upgrade.
- [Breaking] **All env-var config overrides removed (`COI_LIMIT_*`, `CLAUDE_ON_INCUS_*`)** — configuration is now config/profiles only; set the equivalent config keys instead.
- [Breaking] **Config-shaped CLI flags removed** — `--image`, `--persistent`, `--tmux`, `--tool`, and others now live in config/profiles; a removed flag prints its replacement key.

### Features

- [Feature] **Generic credential catalog with `[[credentials]]` (#549)** — seed any provider's credential file into the container via a named bundle or ad-hoc host/container file pair.
- [Feature] **`coi list` status filters: `--running`, `--stopped`, `--status <state>` (#578)** — narrow the listing to containers in a given state.
- [Feature] **Workspace run script: `coi run` with no command runs `./coi-run` in the sandbox** — an executable `coi-run` at the workspace root is booted and executed, propagating its exit code.
- [Feature] **`coi run` streams output live and connects piped stdin** — long builds show output as it's produced, and `cat data | coi run -- ./process.sh` works.
- [Feature] **`coi run` now starts security monitoring** — arbitrary commands and run scripts get the same watchers as agent sessions.
- [Feature] **Persistent `coi run` reuses its stopped container** — state actually persists across runs instead of launching a fresh container each time.
- [Feature] **Resume can change a session's persistence via config** — an explicit `[container] persistent` now wins over the resumed session's recorded mode.
- [Feature] **Explicit `--profile` wins over the workspace overlay** — a project `.coi/config.toml` can no longer override the profile's `[container]` settings.
- [Feature] **Built-in `hardened` profile for untrusted repos (#496)** — `--profile hardened` bundles Coi's strongest controls into one preset.
- [Feature] **Non-sudoers mode `[network] use_sudo = false` (#508)** — run without the passwordless-sudo nft rule; restricted/allowlist modes fail closed, open mode works.

### Improvements

- [Enhancement] **Configurable container readiness window** — new `[container] ready_timeout` (default 30s) for slow hosts, also applied to `coi run`.
- [Enhancement] **`coi health` now proves isolation at runtime** — adversarial checks confirm secret masking, host-credential isolation, and network blocking actually hold.
- [Enhancement] **Broadened the `hardened` profile's default secret-mask set (#496)** — also masks `*.p12`, `*.tfvars`, `*.tfstate`, `.git-credentials`, `kubeconfig`, and more.

### Security

- [Security] **Workspace secret-path masking `[security] secret_paths` (#494)** — an opt-in list of workspace globs masked read-only inside the container. Fail-closed and symlink-safe.
- [Security] **`.claude/settings.json` / `settings.local.json` are now mounted read-only** — a contained agent can't plant a `hooks` command a later session would auto-execute.
- [Security] **New `[security] writable_paths` opt-out** — remove specific entries from `protected_paths`; trusted-scope only.
- [Security] **All protection-weakening config fields are now trusted-scope only** — an untrusted project config can only add protections, never disable them.
- [Security] **`coi run` now protects per-worktree git config (#542)** — `.git/worktrees/<name>/config.worktree` is covered on the `coi run` path too, matching `coi shell`.

### Added

- [Feature] **The base image can install only the AI agents you use (#454)** — `[container.build] agents = [...]` installs just the listed agents.
- [Feature] **Git worktrees / bare-repo checkouts now work inside the container, securely (#533)** — Coi mounts the worktree's external gitdir while keeping hook/config RCE-sink files read-only.

### Bug Fixes

- [Bug Fix] **`coi file pull` no longer recursively deletes an existing destination directory** — it now places the pulled entry inside an existing directory, like `cp`/`scp`.
- [Bug Fix] **Container boot no longer hangs when IPv6 is disabled (#548)** — restricted/allowlist mode no longer wedges `network-online.target`.
- [Bug Fix] **Profile schema accepts every field the code supports** — `stale_base_check` and the two monitoring thresholds now validate.
- [Bug Fix] **Profile inheritance no longer drops the parent's `sockets` and `env_commands`**.
- [Bug Fix] **Container git identity is set from your host git config, configurable via `[git]` (#556)** — every tool gets the same commit author; `[git] name`/`email` pin an explicit identity.
- [Bug Fix] **OrbStack is no longer misdetected as Colima/Lima (#553, thanks @technicalpickles)** — fixes an unwritable `/workspace` on OrbStack.
- [Bug Fix] **Virtiofs-backed workspaces no longer break `coi run` (#534)** — disk devices attach before start so the isolation fallback covers them.
- [Bug Fix] **Workspace writes work under Colima/Lima and any host-UID ≠ 1000 (#530)** — `raw.idmap` is set on a UID mismatch so the code user can write `/workspace`.
- [Bug Fix] **Log-rotation threat detection no longer permanently disables itself after a transient read blip**.
- [Bug Fix] **Auto-killed containers no longer leak their per-IP firewall rules**.
- [Bug Fix] **Background monitoring/network diagnostics no longer leak onto the attached terminal (#372)** — diagnostic output goes to the session log instead of corrupting the TUI.
- [Bug Fix] **Monitoring no longer crashes at session start when the GTFOBins detection DB is present (#505)**.
- [Bug Fix] **opencode is installed for the host CPU architecture instead of always x86_64 (#506)** — fixes arm64 hosts.

## 0.9.0 (2026-06-17)

### Security

- [Security] **Out-of-workspace mounts from an untrusted project config now require `coi trust`** — such mounts are dropped unless approved with `coi trust`.
- [Security] **`coi file pull` / session-state save no longer recreate container symlinks or special files on the host** — closes a symlink-extraction host-tampering vector.
- [Security] **Stale per-IP firewall rules are purged before applying policy** — closes a DHCP-lease-reuse egress bypass.
- [Security] **`coi clean --orphans` now also removes orphaned IPv6 drop rules**.
- [Security] **Allowlist mode scopes egress to TCP/UDP + rate-limited ICMP** — closes ICMP-tunnel and raw-IP covert channels to allowed hosts.
- [Security] **The remaining git config/attribute sinks are now read-only** — `.git/info/attributes`, `.git/config.worktree`, and per-worktree config are locked (they could run host commands).
- [Security] **Workspace `.coi/` is now read-only inside the container** — an agent can no longer plant project config or profiles applied on the next launch.
- [Security] **An untrusted project config can no longer weaken network isolation** — settings that would expose metadata or private networks are dropped; only strengthening values honored.
- [Security] **The default `coi` image builds from the embedded build script, not the workspace copy** — an agent can't poison `coi-default` by editing `build.sh` in the workspace.
- [Security] **Bridge NIC anti-spoofing and port isolation** — blocks source IP/MAC spoofing and container-to-container lateral movement.
- [Security] **IPv6 egress is now enforced host-side** — replaces a container-reversible in-container sysctl; fails closed in restricted/allowlist mode.
- [Security] **Boot-time network block now fails closed in restricted/allowlist mode**, and covers persistent-container restarts so planted startup scripts can't get an unrestricted boot window.

### Features

- [Feature] **Mint short-lived secrets at session start with `[defaults.env_commands]`** — maps an env var to a host command whose stdout is injected at launch. Trusted-scope only.
- [Feature] **Forward arbitrary host Unix sockets into the container with `[[sockets]]`** — generalizes SSH agent forwarding to any host socket. Untrusted sockets require `coi trust`.

### Bug Fixes

- [Bug Fix] **`coi update` on a dev build no longer fails or hides its `--force` guidance when the GitHub API is unavailable** — it refuses offline-safely before any network call.
- [Bug Fix] **`DirExists`/`FileExists`/`Chown` now handle container paths with spaces or shell metacharacters** — args are passed verbatim instead of through the shell.
- [Bug Fix] **Bridge firewall rules are no longer removed when `incus list` output can't be parsed** — the default is now to keep rules.
- [Bug Fix] **`coi run` network setup now respects Ctrl+C** — SIGINT is honored during network setup.
- [Bug Fix] **`max_duration` remaining-time now reports the actual time left** instead of always the full duration.
- [Bug Fix] **Suspicious-exec pattern matching is now case-insensitive**.
- [Bug Fix] **Allowlist firewall rules no longer momentarily drop to zero during a DNS refresh** — the rule set is never empty mid-transition, closing a brief unrestricted window.
- [Bug Fix] **Session metadata no longer corrupts on paths or profile names with special characters** — fixes broken `coi list` / `--resume` for such workspaces.

### Security

- [Security] **Sigma `linux/process_creation` rules as a second detection source** — `coi update sigma` sparse-clones community Sigma rules the exec monitor loads.
- [Security] **Runtime-loadable exec pattern database** — the exec watcher loads GTFOBins patterns from `~/.coi/gtfobins/` via `coi update patterns`.
- [Security] **Unified `coi update`** — updates the binary and the pattern database together; `coi update core` / `coi update patterns` for granular control.
- [Security] **Sensitive-file access monitored host-side via fanotify** — credential reads and persistence writes raise HIGH/CRITICAL threats, tamper-resistant from inside the container.
- [Security] **Network, UDP, and process monitoring read host-side from the container's namespace/cgroup** — an attacker inside can no longer hide connections or processes (#430, #432, #428).
- [Security] **Fork-bomb and process-spawn-rate detection** — raises CRITICAL when process count or spawn rate exceeds a configurable threshold.
- [Security] **Host-side auth.log / syslog monitoring** — detects failed logins, invalid users, and sudo/su privilege-escalation attempts (WARNING/HIGH threats).
- [Security] **Real-time process-exec monitoring via PROC_EVENTS** — flags reverse shells, netcat `-e`, socket one-liners, and root privilege escalation at exec time.
- [Security] **UID-namespace isolation per container** (`security.idmap.isolated`) — eliminates cross-container UID overlap on shared hosts.
- [Security] **Docker bridge CIDR isolation** — moves the docker0 bridge and network pool to `172.30/172.31` to avoid conflicts with corporate VPNs/cloud subnets.

### Improvements

- [Enhancement] **`coi profile create default` scaffolds a documented starter config** — writes a fully-commented `config.toml` with every value commented out. Never overwrites an existing config.
- [Enhancement] **Stale base image detection** — `coi shell`/`coi run` warn when a custom image predates its rebuilt base. Resolves #456.
- [Enhancement] **`coi build --all`** — builds every profile with a `[container.build]` section, base image first. Resolves #455.
- [Enhancement] **`coi version --format json`** — machine-readable version output.
- [Enhancement] **`use_tmux` config option** — set `use_tmux = false` in `[shell]` instead of passing `--tmux=false` every time. Resolves #399.
- [Enhancement] **Base image downloaded directly from Canonical's CDN (#388)** — `coi build` fetches Ubuntu from `cloud-images.ubuntu.com`; override via `[container.build] base`.
- [Enhancement] **Interactive build prompt when the image is missing** — `coi shell`/`coi run` offer to build inline instead of failing; non-interactive use is unchanged.
- [Enhancement] **Sudo ownership guidance in SANDBOX_CONTEXT.md (#368)** — tells the tool to `chown` workspace files after `sudo`, which otherwise leaves them root-owned.

**Note:** `coi health --format json` renamed several keys in this release (`firewall`→`nft`, `orphaned_firewall_rules`→`orphaned_nft_rules`, `bridge_firewalld_zone`→`bridge_forward_rules`) as part of the firewalld→nftables naming cleanup — update any consumers.

### Bug Fixes

- [Bug Fix] **Disk I/O limits now work** — applied as device-level keys on the root disk (the correct Incus API) instead of container-level config.
- [Bug Fix] **Negative and zero `max_duration` values are now rejected**.
- [Bug Fix] **`coi run` now enforces `max_duration` at runtime** — previously only `coi shell` honored it.
- [Bug Fix] **`coi shell --resume` now works when the container is already Running (#413)** — fixes a post-reboot "slot already in use" failure.
- [Bug Fix] **Error messages no longer suggest removed CLI flags** — they now point at the `config.toml` settings that replaced them (#398).
- [Bug Fix] **Allowlist IP-refresh logs no longer pollute the terminal** — background refresh output goes to a log file (#372).
- [Bug Fix] **`poweroff` / `close` now work cleanly in Ubuntu 24.04 containers** — bypasses a systemd-logind transaction conflict; also fixes the `unable to resolve host` warning before sudo.
- [Bug Fix] **Clearer error when the incus-admin group isn't active yet** — tells you to log out/in or run `newgrp incus-admin` (#383).
- [Bug Fix] **Escape key now works in nested tmux sessions** — ships `escape-time 10` so Esc reaches opencode/vim promptly (#378).
- [Bug Fix] **Effort level no longer locked when not configured** — Coi only injects `CLAUDE_CODE_EFFORT_LEVEL` when `effort_level` is set, so you can change it mid-session (#376).
- [Bug Fix] **`coi run` now applies network isolation and SSH agent forwarding from config** — previously it ignored `[network]`/`[ssh]` (#373).
- [Bug Fix] **Fixed a double `v` prefix (`vv0.8.x`) in the version display**.
- [Bug Fix] **Session data no longer lost on `sudo poweroff`** — the session-state save retries once the container has stopped instead of failing on a transient SFTP error (#397).
- [Bug Fix] **Incus errors now surface stderr** — e.g. `Error: Instance not found` instead of a bare `exit status 1` (#276).

### Features

- [Feature] **`coi audit` — live threat-event streaming (#362, contributed by @ChrisJr404)** — streams container file/network/exec events as JSON Lines for piping into a SIEM or `jq`.

## 0.8.1 (2026-05-07)

### Improvements

- [Enhancement] **Stronger git identity discovery instructions in SANDBOX_CONTEXT.md** — the injected hints now mandate discovering a real identity before the first commit and forbid fabricated ones.

### Bug Fixes

- [Bug Fix] **Suppress Claude Code auto-mode / bypassPermissions prompts in sandbox (#364)** — sandbox startup no longer stalls on the interactive auto-mode confirmation.
- [Bug Fix] **Sandbox settings injection is now pure Go instead of Python (#351, #355)** — merging sandbox settings no longer depends on `python3` in the container.
- [Bug Fix] **Removed the `sg` dependency (#349)** — coi runs `incus` directly, fixing breakage on distros where `sg` is root-only.
- [Bug Fix] **Secure env-var forwarding in tmux sessions (#352, contributed by @SimonArnu)** — forwarded variables are passed via tmux's environment instead of inline `export`, so secrets don't show in `ps`.

### Features

- [Feature] **Profile auto-resume** — `coi shell --resume` restores the profile the session was created with; passing `--profile` overrides it. (#342)
- [Feature] Added `close` command inside containers as an alias for `poweroff`, a safe alternative to prevent accidental host shutdowns.
- [Feature] **Better git auth hints in SANDBOX_CONTEXT.md** — adds a `Git Configuration` section guiding tools to prefer SSH and derive commit identity from the SSH key. (#337)
- [Feature] **Git identity guard** — containers set `user.useConfigOnly true` so git refuses commits until a real identity is configured.

## 0.8.0 (2026-04-16)

### Breaking Changes

- [Breaking] **Host-side immutable protection for protected paths** — Coi `chattr +i`'s protected paths on the host before start, closing the `unshare -m` + `umount` bypass.
- [Breaking] **Default image renamed `coi` → `coi-default`** — run `coi build` after updating.
- [Breaking] **Removed `coi build custom`** — build custom images through profiles instead.
- [Breaking] **Auto-build on missing image removed** — `coi shell`/`coi run` now error and tell you to `coi build` first.
- [Breaking] **Many CLI flags removed in favor of config/profiles** — `--mount`, `--env`, `--network`, `--ssh-agent`, all `--limit-*`, and others now live in `config.toml`.
- [Breaking] **Project config moved from `.coi.toml` to `.coi/config.toml`** (#251) — only `~/.coi/` and `./.coi/` are scanned now.
- [Breaking] **New `[container]` config section** consolidates image, persistence, storage pool, and build settings (#302).
- [Breaking] **Health check `incus_storage_pool` → `incus_storage_pools`** — now a per-pool map in JSON output.
- [Breaking] **`coi resume` renamed to `coi unfreeze`** — avoids confusion with `coi shell --resume`.

### Features

- [Feature] **Container aliases** — `[container] alias = "myproject"` lets you `coi shell/attach/kill/unfreeze myproject` from any directory (#304).
- [Feature] **Per-profile storage pool** — `[container] storage_pool` routes a project to a specific Incus pool (#302).
- [Feature] **Storage-pool visibility** — `coi list` shows POOL, `coi health` reports per-pool usage, and `coi clean --pools` removes containers in unreferenced pools.
- [Feature] **Guest API disabled by default** (`security.guestapi=false`) — stops containers querying host source paths.
- [Feature] **Profiles** — self-contained profile directories with an embedded built-in `default` and inheritance via `inherits`. Part of #114.
- [Feature] **Read-only mount support** — `readonly = true` on a mount entry shares host dirs without letting the container modify them (#260).
- [Feature] **Self-update command (`coi update`)** — downloads the latest release, verifies its SHA256, and atomically replaces the binary.
- [Feature] **Build configuration in project config** — `[container.build]` defines how to build a custom image so `coi build` builds it automatically (#251).
- [Feature] **Host timezone inheritance** — containers inherit the host timezone by default; configurable via `[timezone]` (`host`/`fixed`/`utc`) (#236).
- [Feature] **Auto-inject sandbox context into AI tool sessions** — `~/SANDBOX_CONTEXT.md` is loaded into each tool's native context. Opt out with `[tool] auto_context = false` (#243).
- [Feature] **Expanded container toolset with mise-managed runtimes** — adds `fd`, `bat`, `tree`, `strace`, `lsof`, `sqlite3`, DB clients, and mise-managed Python/pnpm/TypeScript/tsx.
- [Feature] **SSH agent forwarding** — `[ssh] forward_agent = true` bridges the host `SSH_AUTH_SOCK` into the container.
- [Feature] **Environment variable forwarding** — `forward_env = [...]` reads named host vars at session start without storing them in config.
- [Feature] **TTL-aware DNS refresh for allowlist mode** — re-resolves allowed domains on their actual DNS TTL (60s floor) so rotating CDN/cloud IPs stay reachable.
- [Feature] **Safety guards and version checks** — a privileged-container hard block, security-posture health check, and minimum-version checks for Incus and nftables (#237, #212, #214).
- [Feature] **Image compression flag** — `--compression` on `coi build` / `coi image publish` (thanks @rominf, #233).
- [Feature] **Auto-trust mise config files in the workspace** — no manual `mise trust` needed inside the container (#328).

### Bug Fixes

- [Bug Fix] **Strengthened sandbox context prompt to reduce unnecessary permission requests** — an explicit "Autonomous Operation" section tells the AI it has full autonomy in its sandbox (#308).
- [Bug Fix] **`coi shell` cleanup no longer prints a scary "Failed to save session data" warning when the tool config dir doesn't exist** — a missing directory is treated as benign.
- [Bug Fix] **`coi shell` now runs custom `[container.build]` images as `code`, not root** — the user is probed at runtime instead of matched by image alias.
- [Bug Fix] **`coi shell` no longer truncates long outputs to 2000 lines** — the default image ships `history-limit 50000` (#312).
- [Bug Fix] **Non-existent protected paths are now materialized before mounting** — closes a host-persistence attack via the writable workspace mount.
- [Bug Fix] **CLI no longer dumps usage/help after output on a non-zero exit** (e.g. degraded `coi health`) (#287).
- [Bug Fix] **`coi health` no longer shows negative free space on a fresh Incus pool** — storage unit suffixes (MiB/GiB/…) are normalized (#285).
- [Bug Fix] **Incus bridge outside the firewalld trusted zone is now auto-fixed at runtime** — no more 30s "Waiting for network…" hang with only a copy-paste hint (#220).
- [Bug Fix] **Build-from-source now fails with actionable messages** when the Go toolchain or `libsystemd-dev` is missing (including the `sudo` strips-PATH pitfall).
- [Bug Fix] **Profile operations no longer mutate global config** (pointer aliasing), and profile inheritance now merges `additional_protected_paths` instead of replacing them.
- [Bug Fix] **`attach` now respects the global `--workspace` flag**, and `list`/`info`/`clean`/`persist`/`monitor`/`health` now respect `--profile` (they previously reloaded config and dropped it).
- [Bug Fix] **`coi run` and 62 other call sites now clean up on non-zero exit** — replaced `os.Exit()` with cobra error returns so deferred cleanup runs.
- [Bug Fix] **IPv6 bypass of all network isolation rules closed** — IPv6 is disabled in the container in restricted/allowlist modes.
- [Bug Fix] **Allowlist refresh no longer leaves an unprotected window** — new rules are applied before old ones are removed.
- [Bug Fix] **`StopGraceful` semantics no longer inverted** — a graceful stop is no longer a force-stop; adds a 5s force-stop escalation.
- [Bug Fix] **Dynamic UID mapping for workspace mounts** — `raw.idmap` maps a mismatched host UID to the code user, fixing "Permission denied" on non-1000 hosts and CI (#226).
- [Bug Fix] **IPv4 preferred for Claude CLI install in containers** — avoids IPv6 timeouts/403s (#224).
- [Bug Fix] **Raw-iptables fallback for Docker's FORWARD DROP without firewalld** — fixes a "Waiting for network…" hang when Docker is installed (#83).
- [Bug Fix] **`install.sh` now works correctly under `curl | bash`** — interactive detection and `read` use `/dev/tty` (#215, #222, thanks @dgrant).

### Enhancements

- [Enhancement] **`coi update` restores `cap_linux_immutable` after replacing the binary** (or prints the manual `setcap` command).
- [Enhancement] **`coi profile create` / `edit` / `delete`** — manage profiles from the CLI instead of hand-editing config (#114).
- [Enhancement] **Standardized CLI table output** across `snapshot list`, `image list`, `profile list`, `tmux list`, with `--format text|json` (#141).
- [Enhancement] **`coi monitor` auto-detects the container** from the workspace, with a `--workspace` override (#112).
- [Enhancement] **Expanded env-scanning detection** — catches Python/Node/Ruby/awk env reads and `/proc/*/environ` access via `strings`/`xxd`/`hexdump`.

### Improvements

- [Improvement] **Installer detects active ufw before installing firewalld** — avoids container-networking breakage when both manage netfilter; adds a `ufw_conflict` health check (#281).
- [Improvement] **`-a`/`--all` and `-f`/`--force` short flags** added across the relevant commands.
- [Improvement] **`profile show` renamed to `profile info`** (old verb kept as a hidden alias); new `container info` / `image info` subcommands; `coi images` removed (use `coi image list`).
- [Improvement] **Installer auto-initializes Incus** (`incus admin init --auto`) on fresh installs and quiets its raw command output.
- [Improvement] **Profiles loaded from both `~/.coi/profiles/` and `./.coi/profiles/`** — a name defined in both is a hard error.

## 0.7.0 (2026-03-10)

### Bug Fixes

- [Fix] **opencode session resume in ephemeral mode** — `--continue` now resumes correctly, with the SQLite session DB persisted on the host mount across container recreation (#196). Also fixed opencode session detection (#183), XDG config location (#158), interactive permission mode (#186), and the install URL (#157).
- [Fix] **`coi build --force` works from any directory** — build assets are embedded via `//go:embed` (#176).
- [Bug Fix] **Docker Compose now works inside session containers** — nesting/sysctl-intercept flags are set before first boot on the `coi shell` path, and `ip_unprivileged_port_start` is pre-set to avoid an AppArmor-blocked write (#187).
- [Bug Fix] **Docker works without `sudo` for the `code` user** — the socket is created with group `code` (#134).
- [Bug Fix] **Persistent-session resume reuses the stopped container** instead of creating a fresh one, so system-level changes aren't lost (#190).
- [Bug Fix] **Container user UID/GID remapped for a non-default `code_uid`** — fixes "Permission denied" / "I have no name!" (#166).
- [Bug Fix] **Config merge no longer silently drops boolean settings** — security-critical defaults (`block_private_networks`, `auto_kill_on_critical`, …) survive multi-layer merges (converted to `*bool`).
- [Bug Fix] **`[incus]` config values are now actually applied** to Incus command execution (`project`, `group`, `code_uid`, `code_user`).
- [Bug Fix] **`settings.json` merge preserves the user's `env` section** (deep merge) — no longer drops e.g. AWS Bedrock vars.
- [Bug Fix] **`preserve_workspace_path` honored everywhere** — `coi attach`/`run`/`container exec` and protected-path mounts use the dynamic workspace path, with guards against mounting over system dirs.
- [Bug Fix] **`/tmp` exhaustion no longer hangs agents silently** — `/tmp` is backed by the root disk by default (opt-in RAM tmpfs via `tmpfs_size`), with auto-cleanup of stale files (#135).
- [Bug Fix] **NFT/firewall rule cleanup completed across all termination paths** — `coi shutdown`, `coi container delete`, `coi kill`, and responder auto-kill all clean firewall + NFT-monitoring rules and veth zone bindings, fixing rule accumulation that could hang the system (#119, #130). RFC1918 host traffic is no longer flagged in open mode.
- [Bug Fix] **NFT monitor / security-monitoring output no longer corrupts the TUI or spams alerts** — errors route through `OnError`, threats dedupe in a 30s window, and only pause/kill actions print to stderr.
- [Bug Fix] **Cross-device / symlink handling when saving session data** — `PullDirectory` falls back to recursive copy on `EXDEV` and recreates symlinks (thanks @psaab, #106).

### Features

- [Feature] **Security Monitoring System** — always-on, host-side monitoring detects reverse shells, data exfiltration, secret scanning, and unexpected network connections, escalating log → alert → pause → kill with a JSONL audit log. `coi monitor` shows a live dashboard. Addresses #112.
- [Feature] **nftables-based network monitoring** — kernel-level, tamper-resistant visibility into all container network activity (including short-lived and blocked connections), flagging metadata-endpoint access, suspicious ports, and allowlist violations.
- [Feature] **Large-write and disk-space detection** — flags large filesystem writes (exfil vector) and `/tmp` above 80%.
- [Feature] **opencode support** — opencode is a supported tool (`[tool] name = "opencode"` / `coi shell --tool opencode`), installed in the base image, with permission-bypass config and `--continue` resume (#117).
- [Feature] **Configurable permission mode** — `[tool] permission_mode` toggles `bypass` (default) vs `interactive` (human-in-the-loop), for Claude and opencode.
- [Feature] **Configurable protected paths** — `[security]` `protected_paths` / `additional_protected_paths` / `disable_protection` control the read-only set (defaults: `.git/hooks`, `.git/config`, `.husky`, `.vscode`); symlinks rejected.
- [Feature] **`preserve_workspace_path`** — mount the workspace at its host absolute path instead of `/workspace`, so path-relative session data persists (#108).
- [Feature] **Claude effort-level config** — `[tool.claude] effort_level` prevents interactive prompts in autonomous sessions.
- [Feature] **`coi unfreeze`** — unfreeze a security-paused container (or all frozen Coi containers).
- [Feature] **`--tool` flag for `coi shell`** — override the configured tool for one session.
- [Feature] **New health checks** — Incus storage pool, container connectivity (real in-container DNS/HTTP test), and network restriction (verifies restricted mode actually blocks private IPs) (#102).
- [Feature] **`coi container list` and `-t/--tty` for `coi container exec`** — low-level listing and PTY allocation for programmatic/interactive use (#123, #124).
- [Feature] **Base image adds ripgrep and fzf**.

## 0.6.0 (2026-02-02)

### Bug Fixes

- [Bug Fix] **`settings.json` is now merged, not overwritten** — user config (AWS Bedrock creds, env vars, custom settings) is preserved when sandbox permissions are added (#76).
- [Bug Fix] **`coi list --all` session listing fixed** — the Saved Sessions section always appears, and detection is tool-agnostic via `tool.ConfigDirName()` instead of hardcoded `.claude` (#81).
- [Bug Fix] **Image-build DNS auto-fix broadened** — handles localhost/`127.x.x.x` and missing nameservers, fixing a "Waiting for network…" hang (#83).

### Features

- [Feature] **Resource and time limits** — `[limits]` controls CPU, memory, disk I/O, max processes, and a `max_duration` after which the container is auto-stopped (#71).
- [Feature] **`coi health` command** — verifies dependencies (Incus, permissions, image age, bridge, firewalld, storage, …) with `--format json` and exit codes 0/1/2.
- [Feature] **Firewalld-based network isolation** — replaces OVN/OVS with firewalld FORWARD-chain rules scoped by container IP, working on any standard Incus bridge.
- [Feature] **Automatic Docker/nested-container support** — sets the nesting/syscall-intercept flags so Docker works out of the box.
- [Feature] **Automatic Colima/Lima detection** — disables UID shifting inside those VMs (which handle mapping themselves); manual override via `[incus] disable_shift`.
- [Feature] **AWS Bedrock validation for Colima/Lima** — fails fast with actionable errors when the Bedrock/`.aws` setup is incomplete (#76).
- [Feature] **`coi snapshot`** — create/list/restore/delete container snapshots (optionally stateful) for checkpoint/rollback workflows (#72).
- [Feature] **`coi persist`** — convert running ephemeral containers to persistent (`--all`, `--force`).
- [Feature] **`coi list` shows IPv4 addresses** for running containers (#66).

### Enhancements

- [Enhancement] **Claude CLI now installed via the official native installer** instead of the deprecated npm package; rebuild the base image with `coi build --force` (#82).
- [Enhancement] **macOS/Colima docs and UX** — clearer setup and an open-mode-without-firewalld warning.

## 0.5.2 (2026-01-19)

### Bug Fixes

- [Bug Fix] Fix version mismatch in released binaries - Version 0.5.1 was incorrectly showing as 0.5.0 due to hardcoded version string in source code.

### Enhancements

- [Enhancement] Implement dynamic version injection via ldflags during build - Version is now automatically set from git tags at build time instead of being hardcoded in source code.
- [Enhancement] Add version verification step in GitHub Actions release workflow - Build process now validates that the binary version matches the git tag before creating releases, preventing future version mismatches.
- [Enhancement] Update Makefile to inject version from git tags using `git describe --tags --always --dirty`, with fallback to "dev" for local builds without tags.

### Technical Details

Version injection implementation:
- **Source code**: Changed `Version` from `const` to `var` with default value "dev" in `internal/cli/root.go`
- **Build system**: Added `VERSION` variable and `LDFLAGS` to Makefile for dynamic version injection
- **Release workflow**: Pass `VERSION` environment variable to build step and verify binary version matches expected tag
- **Verification**: Release workflow now extracts version from built binary and compares against git tag, failing build on mismatch

## 0.5.1 (2026-01-17)

### Features

- [Feature] Auto-detect and fix DNS misconfiguration during image build. On Ubuntu systems with systemd-resolved, containers may receive `127.0.0.53` as their DNS server, which doesn't work inside containers; coi now injects public DNS servers (8.8.8.8, 8.8.4.4, 1.1.1.1) to unblock the build.
- [Feature] Built images now include conditional DNS fix that activates only when DNS is misconfigured, ensuring containers work regardless of host Incus network configuration.
- [Feature] Allowlist mode now supports raw IPv4 addresses in addition to domain names. Users can add entries like `8.8.8.8` directly to `allowed_domains` without needing to resolve them.

### Bug Fixes

- [Bug Fix] Suppress spurious "Error: The instance is already stopped" message during successful image builds.
- [Bug Fix] Fix spurious "Error: The instance is already stopped" message during `coi run --persistent` cleanup when the container already stopped itself.
- [Bug Fix] Fix potential race condition in `coi shutdown` where force-kill could attempt to stop a container whose graceful shutdown already completed.

### Documentation

- [Docs] Added Troubleshooting section to README with DNS issues documentation and permanent fix instructions.

### Testing

- [Testing] Added integration test `tests/build/no_spurious_errors.py` to verify no spurious errors appear during successful builds
- [Testing] Added integration test `tests/run/run_persistent_no_spurious_errors.py` to verify no spurious errors during persistent run cleanup
- [Testing] Added integration test `tests/shutdown/shutdown_no_spurious_errors.py` to verify no spurious errors during shutdown with timeout
- [Testing] Added integration test `tests/build/build_dns_autofix.py` to verify DNS auto-fix works during builds with misconfigured DNS
- [Testing] Added unit test `internal/network/resolver_test.go` for raw IPv4 address support in allowlist mode

## 0.5.0 (2026-01-15)

**Major architectural refactoring to support multiple AI coding tools**

This release introduces a comprehensive tool abstraction layer that allows code-on-incus to support multiple AI coding assistants beyond Claude Code. The refactoring was completed in three phases (Phase 1-3) with minimal user-facing changes.

### Breaking Changes

**Session Directory Structure:**
- Old: `~/.coi/sessions/<session-id>/`
- New: `~/.coi/sessions-claude/<session-id>/` (for Claude)
      `~/.coi/sessions-aider/<session-id>/` (for Aider, future)
      etc.

**Migration:** Old sessions in `~/.coi/sessions/` will not be automatically migrated. You can manually move session directories if needed, or start fresh sessions.

### Features

**Phase 1: Tool Abstraction Layer (#18)**
- [Feature] New `tool.Tool` interface for AI coding tool abstraction
- [Feature] `ClaudeTool` implementation with session discovery and command building
- [Feature] Tool registry system for registering and retrieving tools
- [Feature] Config-based tool selection via `tool.name` configuration option

**Phase 2: Runtime Integration (#19)**
- [Feature] Tool abstraction wired throughout runtime (shell, setup, cleanup)
- [Feature] Tool-specific configuration directory handling (e.g., `.claude`, `.aider`)
- [Feature] Tool-specific sandbox settings injection
- [Feature] Support for both config-based and ENV-based tool authentication

**Phase 3: Tool-Specific Session Directories (#20)**
- [Feature] Separate session directories per tool (`sessions-claude`, `sessions-aider`)
- [Feature] Session isolation between different AI tools
- [Feature] Extensible architecture for adding new tools without affecting existing sessions

### Configuration

New `tool` configuration section:
```toml
[tool]
name = "claude"          # AI coding tool to use (currently supports: claude)
# binary = "claude"      # Optional: override binary name
```

### Code Quality & Testing

- [Enhancement] Added golangci-lint to CI with essential linters
- [Enhancement] Added race detector to Go unit tests (`-race` flag)
- [Enhancement] Added test coverage reporting (local, no third-party uploads)
- [Enhancement] Auto-formatted entire codebase with gofmt/gofumpt
- [Enhancement] Removed unused code and functions

### Documentation

- [Documentation] Updated README from "claude-on-incus" to "code-on-incus"
- [Documentation] Rebranded to emphasize multi-tool support
- [Documentation] Added "Supported AI Coding Tools" section
- [Documentation] Updated all CLI help text to be tool-agnostic
- [Documentation] Noted Claude Code as default tool with extensibility for others

### Technical Details

**Tool Interface:**
```go
type Tool interface {
    Name() string                  // "claude", "aider", "cursor"
    Binary() string                // binary name to execute
    ConfigDirName() string         // config directory (e.g., ".claude")
    SessionsDirName() string       // sessions directory name
    BuildCommand(...) []string     // build CLI command
    DiscoverSessionID(...) string  // find session ID from state
    GetSandboxSettings() map[string]interface{}  // sandbox settings
}
```

### New Files
- `internal/tool/tool.go` - Tool abstraction interface and Claude implementation
- `internal/tool/registry.go` - Tool registry for factory pattern
- `internal/tool/tool_test.go` - Comprehensive tool abstraction tests
- `internal/session/paths.go` - Tool-specific session directory helpers

### Modified Files
- `internal/cli/shell.go` - Tool-aware session management
- `internal/cli/list.go` - Tool-specific session listing
- `internal/cli/info.go` - Tool-specific session info
- `internal/cli/clean.go` - Tool-specific session cleanup
- `internal/cli/root.go` - Updated CLI descriptions to be tool-agnostic
- `internal/cli/attach.go` - Generic "AI coding session" terminology
- `internal/cli/build.go` - Multi-tool support noted
- `internal/cli/tmux.go` - Generic session references
- `internal/session/setup.go` - Tool-aware setup logic
- `internal/session/cleanup.go` - Tool-aware cleanup logic
- `internal/config/config.go` - Added ToolConfig section
- `.golangci.yml` - Comprehensive linter configuration
- `.github/workflows/ci.yml` - Added golangci-lint, race detector, coverage
- `README.md` - Rebranded to emphasize multi-tool support

### Future Tool Support

The architecture now supports adding new AI coding tools with minimal changes:
1. Implement the `Tool` interface
2. Register in `tool/registry.go`
3. Tool-specific sessions automatically isolated

Example tools that can be added:
- Aider - AI pair programming assistant
- Cursor - AI-first code editor
- Any CLI-based AI coding assistant

## 0.4.0 (2026-01-14)

Add comprehensive network isolation with domain allowlisting and IP-based filtering, enabling high-security environments where containers can only communicate with approved domains.

### Features
- [Feature] Domain allowlisting mode - Restrict container network access to only approved domains
- [Feature] DNS resolution with automatic IP refresh (every 30 minutes by default)
- [Feature] IP caching for DNS failure resilience and container restarts
- [Feature] Background goroutine for periodic IP refresh without container restart
- [Feature] Per-profile domain allowlists for different security contexts

### Enhancements
- [Enhancement] New `allowlist` network mode alongside existing `restricted` and `open` modes
- [Enhancement] Always block RFC1918 private networks in allowlist mode
- [Enhancement] Persistent IP cache at `~/.coi/network-cache/<container>.json`
- [Enhancement] Graceful DNS failure handling with last-known-good IPs
- [Enhancement] Comprehensive logging for DNS resolution and IP refresh operations
- [Enhancement] Dynamic ACL recreation for IP updates without container restart

### Configuration
- `network.mode = "allowlist"` - Enable domain allowlisting
- `network.allowed_domains = ["github.com", "api.anthropic.com"]` - List of allowed domains
- `network.refresh_interval_minutes = 30` - IP refresh interval (default: 30, 0 to disable)

### Documentation
- [Documentation] Updated README.md with network isolation modes and configuration
- [Documentation] Added DNS failure handling and IP refresh behavior explanations
- [Documentation] Documented security limitations and best practices
- [Documentation] Simplified networking documentation for better accessibility

### Technical Details
Allowlist implementation:
- **DNS Resolution**: Resolves domains to IPv4 addresses on container start
- **ACL Structure**: Default-deny with explicit allow rules for resolved IPs
- **IP Refresh**: Background goroutine checks for IP changes every 30 minutes
- **Cache Format**: JSON file with domain-to-IPs mapping and last update timestamp
- **Graceful Degradation**: Uses cached IPs on DNS failures, only fails if no IPs ever resolved
- **ACL Update**: Full ACL recreation (delete + create + reapply) for IP changes (~100ms network interruption)

### New Files
- `internal/network/cache.go` - IP cache persistence manager
- `internal/network/resolver.go` - DNS resolver with caching and fallback
- `tests/network/test_allowlist.py` - Integration test framework for allowlist mode

### Modified Files
- `internal/config/config.go` - Added `AllowedDomains`, `RefreshIntervalMinutes`, `NetworkModeAllowlist`
- `internal/network/acl.go` - Added `CreateAllowlist()`, `buildAllowlistRules()`, `RecreateWithNewIPs()`
- `internal/network/manager.go` - Added `setupAllowlist()`, `startRefresher()`, `stopRefresher()`, `refreshAllowedIPs()`
- `README.md` - Added network isolation section with all three modes
- `.github/workflows/ci.yml` - Increased storage pool from 5GiB to 15GiB
- `tests/meta/installation_smoke_test.py` - Added retry logic for transient network issues

## 0.3.2 (2026-01-14)

Add network isolation to prevent containers from accessing local/internal networks while allowing full internet access for development workflows.

### Features
- [Feature] Network isolation - Block container access to private networks (RFC1918) and cloud metadata endpoints by default
- [Feature] `--network` flag to control network mode: `restricted` (default) or `open`
- [Feature] Dynamic gateway discovery in tests to work on any network configuration
- [Feature] Comprehensive network isolation test suite (6 tests covering restricted/open modes)

### Bug Fixes
- [Fix] Dummy image build - Fix `buildCustom()` to push dummy file to container, enabling test image builds
- [Fix] Incus ACL configuration - Add explicit `egress action=allow` rule to prevent default deny behavior

### Enhancements
- [Enhancement] Network documentation - Add comprehensive `NETWORK.md` with security model, configuration, and testing guide
- [Enhancement] Two-step ACL application - Use `device override` followed by `device set` for proper ACL attachment
- [Enhancement] Integration tests use backgrounded containers for consistency and reliability
- [Enhancement] README updated with network isolation section and security information

### Technical Details
Network isolation implementation:
- **Restricted mode (default)**: Blocks RFC1918 ranges (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16) and cloud metadata (169.254.0.0/16), allows all public internet
- **Open mode**: No restrictions (previous behavior)
- **Implementation**: Incus network ACLs applied at container network interface level
- **Tests**: 6 integration tests validate blocking private networks, metadata endpoints, and local gateway while allowing internet access

## 0.3.1 (2026-01-13)

Re-release of 0.3.0 with proper GitHub release automation.

## 0.3.0 (2026-01-13)

Add machine-readable output formats to enable programmatic integration with claude_yard Ruby project.

### Features
- [Feature] Add `--format=json` flag to `coi list` command for machine-readable output
- [Feature] Add `--format=raw` flag to `coi container exec --capture` for raw stdout output (exit code via $?)

### Bug Fixes
- [Fix] Power management permissions - Add wrapper scripts for shutdown/poweroff/reboot commands to work without sudo prefix (uses passwordless sudo internally)

### Enhancements
- [Enhancement] Enable programmatic integration between coi and claude_yard projects
- [Enhancement] Add 5 integration tests for new output formats (3 for list, 2 for exec)
- [Enhancement] Add integration test for power management commands without sudo
- [Enhancement] Update README with --format flag documentation and examples
- [Enhancement] Normalize all "fake-claude" references to "dummy" throughout codebase (tests, docs, scripts)
- [Enhancement] Remove FAQ.md - content no longer relevant after refactoring

## 0.2.0 (2026-01-03)

Major internal refactoring to make coi CLI-agnostic (zero breaking changes). Enables future support for tools beyond Claude Code (e.g., Aider, Cursor). Includes bug fixes for persistent containers, slot allocation, and CI improvements.

### Features
- [Feature] Add `shutdown` command for graceful container shutdown (separate from `kill`)
- [Feature] Add `attach` command to attach to running sessions
- [Feature] Add `images` command to list available Incus images
- [Feature] Add `version` command for displaying version information
- [Feature] Add GitHub Actions workflow for automated releases with pre-built binaries
- [Feature] Add automatic `~/.claude` config mounting (enabled by default)
- [Feature] Add CHANGELOG.md for version history tracking
- [Feature] Add one-shot installer script (`install.sh`)

### Refactoring (Internal API - Non-Breaking)
- [Refactor] Rename functions: `runClaude()` → `runCLI()`, `runClaudeInTmux()` → `runCLIInTmux()`, `GetClaudeSessionID()` → `GetCLISessionID()`, `setupClaudeConfig()` → `setupCLIConfig()`
- [Refactor] Rename variables: `claudeBinary` → `cliBinary`, `claudeCmd` → `cliCmd`, `claudeDir` → `stateDir`, `claudePath` → `statePath`, `claudeJsonPath` → `stateConfigPath`
- [Refactor] Rename struct fields: `ClaudeConfigPath` → `CLIConfigPath`
- [Refactor] Rename test infrastructure: "fake-claude" → "dummy", `COI_USE_TEST_CLAUDE` → `COI_USE_DUMMY`
- [Refactor] Update all internal documentation to use generic "CLI tool" terminology

### Bug Fixes
- [Fix] Persistent container filesystem persistence - Files now survive container stop/start
- [Fix] Resume flag inheritance - `--resume` properly inherits persistent/privileged flags from session metadata
- [Fix] Slot allocator race condition - Improved slot allocation logic to prevent conflicts
- [Fix] Environment variable passing in `run` command - Variables now properly passed to containers
- [Fix] Attach command container detection - Improved reliability of attach operations
- [Fix] CI networking issues - Better timeout handling (180s) and diagnostics for slower environments
- [Fix] Test suite stability - Various fixes to make tests more reliable and deterministic
- [Fix] Persistent container indicator in `coi list` - Shows "(persistent)" label correctly
- [Fix] CI cache key updated to use `testdata/dummy/**` pattern
- [Fix] Documentation inconsistencies between README and actual implementation
- [Fix] **Tmux server persistence in CI** - Explicitly start tmux server before session operations; ensures sessions work in CI and new containers
- [Fix] **Test isolation for parallel execution** - Fixed auto_attach_single_session test to use --slot flag, preventing conflicts when other sessions are running

### Enhancements
- [Enhancement] Update image builder to use `dummy` instead of `test-claude`
- [Enhancement] Improve CI networking with HTTP/HTTPS fallback tests
- [Enhancement] Add backwards-compatible test fixtures (`fake_claude_path` → `dummy_path`)
- [Enhancement] Update dummy script with generic terminology and documentation
- [Enhancement] Improve README with complete command documentation (attach, images, version, shutdown)
- [Enhancement] Update configuration examples with `mount_claude_config` option
- [Enhancement] Document `--storage` flag in README
- [Enhancement] Add refactoring documentation (CLAUDE_REFERENCES_ANALYSIS.md, REFACTORING_SUMMARY.md, REFACTORING_PHASE2.md)
- [Enhancement] Add "See Also" section in README with links to documentation
- [Enhancement] **Tmux architecture** - Sessions created detached then attached separately; tmux server explicitly started before operations for reliability
- [Enhancement] **Python linting with ruff** - Added ruff linter (Python equivalent of rubocop) to CI, auto-fixed 68 issues, formatted 166 test files for consistency
- [Enhancement] **CI tests now run all attach tests** - Removed skipif decorators after fixing tmux persistence, all tests pass in CI

### Changes
- [Change] Rename images from `claudeyard-*` to `coi-*` for consistency
- [Change] **Session creation pattern** - Changed from `tmux new-session` (single command) to `tmux new-session -d` + `tmux attach` (two-step pattern) for better detach/reattach support

## 0.1.0 (2025-12-11)

Initial release of claude-on-incus (coi) - Run Claude Code in isolated Incus containers.

### Core Features

- [Feature] Multi-slot support for running parallel Claude sessions on same workspace
- [Feature] Session persistence with `.claude` directory restoration
- [Feature] Persistent container mode to keep containers alive between sessions
- [Feature] Workspace isolation with automatic mounting
- [Feature] TOML-based configuration system with profile support
- [Feature] Automatic UID mapping for correct file permissions (no permission hell)
- [Feature] Environment variable passing to containers
- [Feature] Persistent storage mounting across sessions

### CLI Commands

- [Feature] `shell` command - Interactive Claude sessions with full resume support
- [Feature] `run` command - Execute commands in ephemeral containers
- [Feature] `build` command - Build sandbox and privileged Incus images
- [Feature] `list` command - List active containers and saved sessions
- [Feature] `info` command - Show detailed session information
- [Feature] `clean` command - Clean up stopped containers and old sessions
- [Feature] `tmux` command - Tmux integration for background processes

### Container Images

- [Feature] Sandbox image (`coi-sandbox`) - Ubuntu 22.04 + Docker + Node.js + Claude CLI + tmux
- [Feature] Privileged image (`coi-privileged`) - Sandbox + GitHub CLI + SSH + Git config
- [Feature] Automatic container lifecycle management (ephemeral vs persistent)

### Configuration

- [Feature] Configuration hierarchy: built-in defaults → system → user → project → env vars → CLI flags
- [Feature] Named profiles with environment override support
- [Feature] Project-specific configuration (`.claude-on-incus.toml`)
- [Feature] User configuration (`~/.config/claude-on-incus/config.toml`)

### Session Management

- [Feature] Automatic session saving on exit
- [Feature] Resume from previous sessions with `--resume` flag
- [Feature] Session auto-detection (resume latest session for workspace)
- [Feature] Graceful Ctrl+C handling with cleanup
- [Feature] Session metadata tracking (workspace, slot, timestamp, flags)

### Testing

- [Feature] Comprehensive integration test suite (3,900+ lines)
- [Feature] CLI command tests for all commands
- [Feature] Feature scenario tests for workflows
- [Feature] Error handling tests for edge cases

### Documentation

- [Feature] Comprehensive README with Quick Start guide
- [Feature] Why Incus vs Docker comparison section
- [Feature] Architecture diagrams and explanations
- [Feature] Configuration examples and hierarchy documentation
- [Feature] Persistent mode guide (`PERSISTENT_MODE.md`)
- [Feature] Integration testing documentation (`INTE.md`)
