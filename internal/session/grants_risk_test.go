package session

import (
	"reflect"
	"strings"
	"testing"
)

func TestExfiltrationRisk(t *testing.T) {
	restricted := NetworkGrants{Mode: "restricted", LANBlocked: true, MetadataBlock: true}
	toolFile := []CredentialGrant{{HostPath: "/home/u/.claude/.credentials.json", ContainerPath: "/home/code/.claude/.credentials.json"}}
	egress := func(mode string) exfiltrationLeg {
		return exfiltrationLeg{Kind: riskEgress, Items: []string{mode}}
	}
	cases := []struct {
		name string
		g    *Grants
		want []exfiltrationLeg
	}{
		{
			name: "no private data",
			g:    &Grants{Workspace: MountGrant{HostPath: "/p", ContainerPath: "/workspace"}, Network: restricted},
		},
		{
			name: "allowlist egress",
			g:    &Grants{ToolFiles: toolFile, Network: NetworkGrants{Mode: "allowlist", AllowedDomains: []string{"api.anthropic.com"}}},
		},
		{
			name: "tool files, restricted",
			g:    &Grants{ToolFiles: toolFile, Network: restricted},
			want: []exfiltrationLeg{{Kind: riskToolFiles, Items: []string{"/home/u/.claude/.credentials.json"}}, egress("restricted")},
		},
		{
			name: "credentials, open",
			g:    &Grants{Credentials: []CredentialGrant{{HostPath: "/home/u/.aws/credentials", Earlier: true}}, Network: NetworkGrants{Mode: "open"}},
			want: []exfiltrationLeg{{Kind: riskCredentials, Items: []string{"/home/u/.aws/credentials"}}, egress("open")},
		},
		{
			name: "mounts, learn",
			g:    &Grants{Mounts: []MountGrant{{HostPath: "shared", ContainerPath: "/shared", Pool: "default", Readonly: true}}, Network: NetworkGrants{Mode: "learn"}},
			want: []exfiltrationLeg{{Kind: riskMounts, Items: []string{"/shared"}}, egress("learn")},
		},
		{
			name: "ssh agent, restricted",
			g: &Grants{Sockets: []SocketEntry{{
				HostPath: "/run/user/1000/agent.sock", ContainerPath: "/tmp/ssh-agent.sock",
				EnvVar: "SSH_AUTH_SOCK", DeviceName: "ssh-agent",
			}}, Network: restricted},
			want: []exfiltrationLeg{{Kind: riskSockets, Items: []string{"/tmp/ssh-agent.sock"}}, egress("restricted")},
		},
		{
			name: "docker socket, restricted",
			g:    &Grants{Sockets: []SocketEntry{{HostPath: "/var/run/docker.sock", ContainerPath: "/var/run/docker.sock", DeviceName: "socket-0"}}, Network: restricted},
			want: []exfiltrationLeg{{Kind: riskSockets, Items: []string{"/var/run/docker.sock"}}, egress("restricted")},
		},
		{
			name: "sockets, allowlist",
			g: &Grants{Sockets: []SocketEntry{
				{HostPath: "/run/user/1000/agent.sock", ContainerPath: "/tmp/ssh-agent.sock", EnvVar: "SSH_AUTH_SOCK"},
				{HostPath: "/var/run/docker.sock", ContainerPath: "/var/run/docker.sock"},
			}, Network: NetworkGrants{Mode: "allowlist"}},
		},
		{
			name: "host env, no network config",
			g:    (&Grants{}).WithEnv(EnvGrants{FromHost: []string{"GH_TOKEN"}, Minted: []string{"AWS_SESSION_TOKEN"}, Configured: []string{"FOO"}}, ToolStarted),
			want: []exfiltrationLeg{{Kind: riskHostEnv, Items: []string{"GH_TOKEN", "AWS_SESSION_TOKEN"}}, egress("open")},
		},
		{
			// The tool's own env wins over forward_env, so the host value
			// does not reach the agent.
			name: "host env overridden by tool env",
			g: (&Grants{Env: EnvGrants{Tool: []string{"GH_TOKEN"}}, Network: restricted}).
				WithEnv(EnvGrants{FromHost: []string{"GH_TOKEN"}}, ToolStarted),
		},
		{
			name: "every leg",
			g: (&Grants{
				Mounts:      []MountGrant{{HostPath: "/data", ContainerPath: "/mnt/data"}},
				Sockets:     []SocketEntry{{HostPath: "/var/run/docker.sock", ContainerPath: "/var/run/docker.sock"}},
				Credentials: []CredentialGrant{{HostPath: "/home/u/.npmrc"}},
				ToolFiles:   toolFile,
				Network:     restricted,
			}).WithEnv(EnvGrants{FromHost: []string{"GH_TOKEN"}}, ToolStarted),
			want: []exfiltrationLeg{
				{Kind: riskToolFiles, Items: []string{"/home/u/.claude/.credentials.json"}},
				{Kind: riskCredentials, Items: []string{"/home/u/.npmrc"}},
				{Kind: riskMounts, Items: []string{"/mnt/data"}},
				{Kind: riskSockets, Items: []string{"/var/run/docker.sock"}},
				{Kind: riskHostEnv, Items: []string{"GH_TOKEN"}},
				egress("restricted"),
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.g.exfiltrationRisk(); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("exfiltrationRisk() = %+v, want %+v", got, tc.want)
			}
		})
	}
}

func TestGrantsRender_ExfiltrationRisk(t *testing.T) {
	g := &Grants{
		Workspace: MountGrant{HostPath: "/p", ContainerPath: "/workspace"},
		ToolFiles: []CredentialGrant{
			{HostPath: "/home/u/.claude/.credentials.json", ContainerPath: "/home/code/.claude/.credentials.json"},
			{HostPath: "/home/u/.claude.json", ContainerPath: "/home/code/.claude.json"},
		},
		Credentials: []CredentialGrant{{HostPath: "/home/u/.aws/credentials", ContainerPath: "/home/code/.aws/credentials"}},
		Network:     NetworkGrants{Mode: "restricted", LANBlocked: true, MetadataBlock: true},
	}
	want := `Effective grants:
  Workspace    /p -> /workspace (read-write)
  Mounts       none
  Protected    none
  Network      restricted: internet (LAN blocked, metadata endpoint blocked)
  Sockets      none
  Env          none
  Tool config  /home/u/.claude/.credentials.json -> /home/code/.claude/.credentials.json
               /home/u/.claude.json -> /home/code/.claude.json
  Credentials  /home/u/.aws/credentials -> /home/code/.aws/credentials
  Agent        runs as non-root, Docker available
  Risk         exfiltration: tool config (.credentials.json, .claude.json) + credentials (credentials) + public egress (restricted)
               content the agent reads can steer it to send these out; remove a leg: [network] mode = "allowlist", or grant less
`
	if got := g.Render(); got != want {
		t.Errorf("Render() =\n%s\nwant:\n%s", got, want)
	}

	g.Network = NetworkGrants{Mode: "allowlist"}
	if got := g.Render(); strings.Contains(got, "Risk") {
		t.Errorf("allowlist mode: unexpected Risk row in:\n%s", got)
	}

	g = &Grants{
		Workspace: MountGrant{HostPath: "/p", ContainerPath: "/workspace"},
		Sockets: []SocketEntry{
			{HostPath: "/run/user/1000/agent.sock", ContainerPath: "/tmp/ssh-agent.sock", EnvVar: "SSH_AUTH_SOCK"},
			{HostPath: "/var/run/docker.sock", ContainerPath: "/var/run/docker.sock"},
		},
		Network: NetworkGrants{Mode: "restricted", LANBlocked: true, MetadataBlock: true},
	}
	want = `Effective grants:
  Workspace  /p -> /workspace (read-write)
  Mounts     none
  Protected  none
  Network    restricted: internet (LAN blocked, metadata endpoint blocked)
  Sockets    /run/user/1000/agent.sock -> /tmp/ssh-agent.sock (SSH_AUTH_SOCK)
             /var/run/docker.sock -> /var/run/docker.sock
  Env        none
  Agent      runs as non-root, Docker available
  Risk       exfiltration: sockets (/tmp/ssh-agent.sock, /var/run/docker.sock) + public egress (restricted)
             content the agent reads can steer it to send these out; remove a leg: [network] mode = "allowlist", or grant less
`
	if got := g.Render(); got != want {
		t.Errorf("Render() =\n%s\nwant:\n%s", got, want)
	}

	g.Network = NetworkGrants{Mode: "allowlist"}
	if got := g.Render(); strings.Contains(got, "Risk") {
		t.Errorf("allowlist mode: unexpected Risk row in:\n%s", got)
	}
}

func TestGrantsJSON_ExfiltrationRisk(t *testing.T) {
	g := &Grants{
		Mounts:      []MountGrant{{HostPath: "shared", ContainerPath: "/shared", Pool: "default"}},
		Credentials: []CredentialGrant{{HostPath: "/home/u/.aws/credentials", ContainerPath: "/home/code/.aws/credentials"}},
		Sockets: []SocketEntry{
			{HostPath: "/run/user/1000/agent.sock", ContainerPath: "/tmp/ssh-agent.sock", EnvVar: "SSH_AUTH_SOCK"},
			{HostPath: "/var/run/docker.sock", ContainerPath: "/var/run/docker.sock"},
		},
		Network: NetworkGrants{Mode: "open"},
	}
	got, err := g.JSON()
	if err != nil {
		t.Fatal(err)
	}
	sameJSON(t, got, `{
		"workspace": null,
		"mounts": [{"pool": "default", "volume": "shared", "container_path": "/shared", "readonly": false}],
		"devices_unread": false,
		"protected": [],
		"masked": [],
		"network": {"mode": "open", "allowed_domains": null, "lan": null, "metadata_endpoint": "not_blocked",
			"host_access": null, "allowed_ports": null, "dns_servers": null, "hosts": []},
		"ports": [],
		"sockets": [{"host_path": "/run/user/1000/agent.sock", "container_path": "/tmp/ssh-agent.sock", "env_var": "SSH_AUTH_SOCK"}, {"host_path": "/var/run/docker.sock", "container_path": "/var/run/docker.sock"}],
		"env": {"launch": "started", "tool": [], "from_host": [], "env_commands": [], "configured": [], "container": []},
		"tool_files": [],
		"credentials": [{"host_path": "/home/u/.aws/credentials", "container_path": "/home/code/.aws/credentials", "state": "copied"}],
		"leftovers_unchecked": false,
		"agent": {"run_as_root": false, "docker_available": true},
		"limits": [],
		"exfiltration_risk": [
			{"kind": "credentials", "items": ["/home/u/.aws/credentials"]},
			{"kind": "mounts", "items": ["/shared"]},
			{"kind": "sockets", "items": ["/tmp/ssh-agent.sock", "/var/run/docker.sock"]},
			{"kind": "egress", "items": ["open"]}
		]
	}`)
}
