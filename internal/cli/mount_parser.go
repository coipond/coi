package cli

import (
	"fmt"
	"path/filepath"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/session"
)

// ParsePortConfig creates a PortConfig from the config [ports] section
// (pool + [[ports.map]] entries). Values were already validated at config
// load; host ports are resolved later (session.ResolvePorts) once the final
// slot is known.
func ParsePortConfig(cfg *config.Config) *session.PortConfig {
	pc := &session.PortConfig{
		Pool:                cfg.Ports.Pool,
		PoolUntrusted:       cfg.Ports.PoolUntrusted,
		PoolSourcePath:      cfg.Ports.PoolSourcePath,
		PoolTrustedFallback: cfg.Ports.PoolTrustedFallback,
		Ports:               []session.PortEntry{},
	}
	for _, p := range cfg.Ports.Map {
		pc.Ports = append(pc.Ports, session.PortEntry{
			Name:          p.Name,
			ContainerPort: p.Container,
			HostPort:      p.Host,
			Listen:        p.Listen,
			Untrusted:     p.Untrusted,
			SourcePath:    p.SourcePath,
		})
	}
	return pc
}

// ParseSocketConfig creates a SocketConfig from config file [[sockets]] entries.
func ParseSocketConfig(cfg *config.Config) (*session.SocketConfig, error) {
	sc := &session.SocketConfig{Sockets: []session.SocketEntry{}}
	for i, s := range cfg.Sockets {
		hostPath := config.ExpandPath(s.Host)
		absHost, err := filepath.Abs(hostPath)
		if err != nil {
			return nil, fmt.Errorf("invalid socket host path '%s': %w", s.Host, err)
		}
		if !filepath.IsAbs(s.Container) {
			return nil, fmt.Errorf("socket container path must be absolute: %s", s.Container)
		}
		sc.Sockets = append(sc.Sockets, session.SocketEntry{
			HostPath:      absHost,
			ContainerPath: filepath.Clean(s.Container),
			EnvVar:        s.Env,
			DeviceName:    fmt.Sprintf("socket-%d", i),
			Untrusted:     s.Untrusted,
			SourcePath:    s.SourcePath,
		})
	}
	return sc, nil
}

// ParseMountConfig creates MountConfig from config file mounts
func ParseMountConfig(cfg *config.Config) (*session.MountConfig, error) {
	mountConfig := &session.MountConfig{
		Mounts: []session.MountEntry{},
	}

	deviceNameCounter := 0

	// Add config file default mounts
	for _, cfgMount := range cfg.Mounts.Default {
		// Expand host path
		hostPath := config.ExpandPath(cfgMount.Host)
		absHost, err := filepath.Abs(hostPath)
		if err != nil {
			return nil, fmt.Errorf("invalid config mount host path '%s': %w", cfgMount.Host, err)
		}

		// Validate container path is absolute
		if !filepath.IsAbs(cfgMount.Container) {
			return nil, fmt.Errorf("config mount container path must be absolute: %s", cfgMount.Container)
		}

		mountConfig.Mounts = append(mountConfig.Mounts, session.MountEntry{
			HostPath:      absHost,
			ContainerPath: filepath.Clean(cfgMount.Container),
			DeviceName:    fmt.Sprintf("mount-%d", deviceNameCounter),
			Readonly:      cfgMount.Readonly,
			Shift:         cfgMount.Shift,
			Untrusted:     cfgMount.Untrusted,
			SourcePath:    cfgMount.SourcePath,
		})
		deviceNameCounter++
	}

	return mountConfig, nil
}
