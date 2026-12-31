package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/container"
	"github.com/coipond/coi/internal/logger"
	"github.com/coipond/coi/internal/sshagent"
	"github.com/spf13/cobra"
)

// A container's forwarded SSH agent must be filtered so it can list keys,
// sign and bind its SSH session but not add, remove or lock keys on the host
// agent. The filter is a host
// relay (`coi agent-relay`, detached with setsid) that sits between the
// container's proxy device and $SSH_AUTH_SOCK and lives as long as the
// container runs. It is its own process, not part of `coi supervise`: the
// supervisor starts only from `coi shell` and only with monitoring or a runtime
// limit, so it would not run for a plain `coi run` or a re-attach.

// agentRelayPollInterval is how often the relay checks whether its container
// still exists. Each poll is an `incus list`, so it is slower than the
// supervisor's: the relay only needs to stop within one poll of the container
// going away. A package var so a test can shorten it.
var agentRelayPollInterval = 10 * time.Second

// agentRelayDialTimeout bounds how long startAgentRelay waits for a relay to
// start listening before it gives up and reports the agent as not forwarded. A
// package var so a test can shorten it.
var agentRelayDialTimeout = 5 * time.Second

// agentRelayDialPoll is how often startAgentRelay retries the relay socket.
const agentRelayDialPoll = 10 * time.Millisecond

// maxUnixSocketPath is the usable length of a Unix socket path (sun_path is 108
// bytes including the terminating NUL). Go reports only "invalid argument" for
// a longer one, so the start path checks it and names the path.
const maxUnixSocketPath = 107

// agentRelayState is what a session hands the agent relay: the container to
// watch and the host SSH agent socket to forward listing, signing and session
// binds to. Only
// the [incus] section is kept, for the same process-wide settings the relay
// needs to query the container; nothing secret is written.
type agentRelayState struct {
	ContainerName string             `json:"container_name"`
	AgentSocket   string             `json:"agent_socket"`
	Incus         config.IncusConfig `json:"incus"`
}

// agentRelayPaths returns the state, socket, lock and log paths for a
// container's agent relay, all under ~/.coi/run. The Incus project is part of
// the key: the same container name in two projects gets two relays, each
// watching its own container.
func agentRelayPaths(containerName, project string) (statePath, sockPath, lockPath, logPath string, err error) {
	dir, err := coiRunDir()
	if err != nil {
		return "", "", "", "", err
	}
	base := filepath.Join(dir, containerName+"."+project+".agent")
	return base + ".json", base + ".sock", base + ".lock", base + ".log", nil
}

// readAgentRelayState reads the state a session wrote for an agent relay.
func readAgentRelayState(statePath string) (agentRelayState, error) {
	var state agentRelayState
	data, err := os.ReadFile(statePath)
	if err != nil {
		return state, fmt.Errorf("read agent relay state: %w", err)
	}
	if err := json.Unmarshal(data, &state); err != nil {
		return state, fmt.Errorf("parse agent relay state: %w", err)
	}
	return state, nil
}

// writeAgentRelayState writes the relay state atomically (temp file + rename),
// so a relay reading it never sees a half-written file.
func writeAgentRelayState(statePath string, state agentRelayState) error {
	data, err := json.Marshal(state)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(statePath), ".agent-state-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName) // no-op once the rename succeeds
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, statePath)
}

// startAgentRelayProcess launches the detached relay process for statePath,
// logging startup failures to logPath. A test seam.
var startAgentRelayProcess = func(exe, statePath, logPath string) error {
	return startDetachedProcess(exe, []string{"agent-relay", "--state", statePath}, logPath)
}

// startAgentRelay brings up the filtering relay for a container's SSH agent
// and returns the socket the proxy device should connect to. It reuses a relay
// already listening (a re-attach rewrites the state so a new SSH_AUTH_SOCK is
// picked up without a restart); otherwise it starts one. If no relay is
// listening within agentRelayDialTimeout it returns an error naming the relay
// log: the caller then forwards no agent rather than the unfiltered socket.
func (a *App) startAgentRelay(containerName, agentSocket string) (string, error) {
	var incus config.IncusConfig
	if a != nil && a.cfg != nil {
		incus = a.cfg.Incus
	}
	statePath, sockPath, lockPath, logPath, err := agentRelayPaths(containerName, incus.Project)
	if err != nil {
		return "", err
	}
	if len(sockPath) > maxUnixSocketPath {
		return "", fmt.Errorf("agent relay socket path is too long for a Unix socket (%d bytes, max %d): %s", len(sockPath), maxUnixSocketPath, sockPath)
	}
	state := agentRelayState{ContainerName: containerName, AgentSocket: agentSocket, Incus: incus}

	deadline := time.Now().Add(agentRelayDialTimeout)
	started := false
	for {
		if unixSocketReady(sockPath) {
			// A relay is listening: point it at this agent socket. It re-reads
			// the state per connection, so no restart is needed.
			if err := writeAgentRelayState(statePath, state); err != nil {
				return "", err
			}
			return sockPath, nil
		}
		if !started {
			held, err := lockSupervisor(lockPath)
			if err != nil {
				return "", fmt.Errorf("agent relay lock: %w", err)
			}
			if held != nil {
				// Free: record the state, clear the log for this start, and
				// launch the relay. The relay takes the lock itself, so release
				// ours now; a concurrent start finds it held and keeps dialling.
				if err := writeAgentRelayState(statePath, state); err != nil {
					_ = held.Close()
					return "", err
				}
				truncateFile(logPath)
				_ = held.Close()
				exe, err := os.Executable()
				if err != nil {
					return "", err
				}
				if err := startAgentRelayProcess(exe, statePath, logPath); err != nil {
					return "", fmt.Errorf("start agent relay: %w", err)
				}
				started = true
			}
			// held == nil: another relay is starting or exiting; keep dialling.
		}
		if time.Now().After(deadline) {
			return "", fmt.Errorf("agent relay did not start for %s within %s (log %s): %s",
				containerName, agentRelayDialTimeout, logPath, relayLogText(logPath))
		}
		time.Sleep(agentRelayDialPoll)
	}
}

// runAgentRelay is the relay process body: it forwards SSH agent listing,
// signing and session binds from the container's proxy device to the host
// agent, and runs
// until its container stops or is deleted, then removes its socket, state and
// log. A second relay for the same container exits at once.
func runAgentRelay(statePath string) error {
	lockPath := strings.TrimSuffix(statePath, ".json") + ".lock"
	held, err := lockSupervisor(lockPath)
	if err != nil {
		return fmt.Errorf("agent relay lock: %w", err)
	}
	if held == nil {
		return nil // another relay already runs for this container
	}
	defer held.Close()

	state, err := readAgentRelayState(statePath)
	if err != nil {
		return err
	}
	container.Configure(state.Incus.Project, state.Incus.CodeUser, state.Incus.CodeUID)

	log := logger.NewStderr()
	sockPath := strings.TrimSuffix(statePath, ".json") + ".sock"

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP)
	defer stop()

	// Serve until the container is gone. The verdict is confirmed after the
	// listener closed: a start whose dial lands while the last status query is
	// still in flight must either connect to a relay that keeps serving or
	// find no socket at all, never a relay that dies right after it answered.
	for {
		ln, err := listenAgentSocket(sockPath)
		if err != nil {
			return err
		}
		serveCtx, cancelServe := context.WithCancel(ctx)
		var serving sync.WaitGroup
		serving.Add(1)
		go func() {
			defer serving.Done()
			if err := sshagent.Serve(serveCtx, ln, func() (net.Conn, error) {
				return dialAgentSocket(statePath)
			}); err != nil && serveCtx.Err() == nil {
				log.Errorf("[agent-relay] %v", err)
			}
		}()
		superviseUntilGone(ctx, state.ContainerName, "[agent-relay]", agentRelayPollInterval, supervisorMaxQueryFailure, log)
		cancelServe()
		serving.Wait()
		_ = ln.Close()
		if ctx.Err() != nil {
			break // signalled: shut down whatever the container does
		}
		if gone, _, err := containerGone(state.ContainerName); err == nil && !gone {
			continue // the container came back while we were stopping: keep serving
		}
		break
	}

	// Remove the relay's files while still holding the lock, so a start that
	// takes the lock next cannot see a half-removed relay. The lock file stays,
	// as the supervisor keeps its own.
	_ = os.Remove(sockPath)
	_ = os.Remove(statePath)
	_ = os.Remove(strings.TrimSuffix(statePath, ".json") + ".log")
	return nil
}

// listenAgentSocket binds the relay's unix socket: a stale socket file left by
// a killed relay is removed first (it would refuse the bind), and the socket
// is owner-only because it forwards the user's agent.
func listenAgentSocket(sockPath string) (net.Listener, error) {
	_ = os.Remove(sockPath)
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		return nil, fmt.Errorf("listen on %s: %w", sockPath, err)
	}
	if err := os.Chmod(sockPath, 0o600); err != nil {
		_ = ln.Close()
		return nil, err
	}
	return ln, nil
}

// dialAgentSocket dials the host agent socket named in the current state, so a
// new SSH_AUTH_SOCK (rewritten by a later start) is used without a restart.
func dialAgentSocket(statePath string) (net.Conn, error) {
	state, err := readAgentRelayState(statePath)
	if err != nil {
		return nil, err
	}
	return net.Dial("unix", state.AgentSocket)
}

// unixSocketReady reports whether something is listening on a Unix socket. A
// leftover socket file with no listener refuses the dial, so it never counts as
// a running relay.
func unixSocketReady(path string) bool {
	c, err := net.DialTimeout("unix", path, 500*time.Millisecond)
	if err != nil {
		return false
	}
	_ = c.Close()
	return true
}

// truncateFile empties (or creates) a file, so a relay's log holds only the
// output of the start that is about to launch.
func truncateFile(path string) {
	if f, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600); err == nil {
		_ = f.Close()
	}
}

// relayLogText quotes the tail of a relay's log for a start-failure message,
// or says it is empty.
func relayLogText(path string) string {
	data, err := os.ReadFile(path)
	if err != nil || len(bytes.TrimSpace(data)) == 0 {
		return "(no output)"
	}
	text := strings.TrimSpace(string(data))
	const keep = 500
	if len(text) > keep {
		text = "..." + text[len(text)-keep:]
	}
	return strconv.Quote(text)
}

var agentRelayStatePath string

var agentRelayCmd = &cobra.Command{
	Use:    "agent-relay",
	Short:  "Forward SSH agent listing, signing and session binds to a container (internal)",
	Hidden: true,
	Args:   usageArgs(cobra.NoArgs),
	RunE: func(cmd *cobra.Command, _ []string) error {
		return runAgentRelay(agentRelayStatePath)
	},
}

// init registers the relay's --state flag: the detached process is started
// with only its state file path, everything else it needs is in that file.
func init() {
	agentRelayCmd.Flags().StringVar(&agentRelayStatePath, "state", "", "Path to the agent relay state file")
	_ = agentRelayCmd.MarkFlagRequired("state")
}
