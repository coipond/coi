package session

import (
	"github.com/coipond/coi/internal/instance"
)

// UIDMappingFor is ConfigureUIDMapping for an instance kind. A VM never
// shifts: its workspace is a virtiofs share and raw.idmap is written at init
// (container.VMRawIdmap) and verified before the first start, so there is no
// shift-versus-raw.idmap decision to make and nothing to set here.
func UIDMappingFor(t instance.Type, containerName string, sources []string, disableShift bool, logger func(string)) (useShift, idmapApplied bool, err error) {
	if t != nil && t.Kind() == instance.KindVM {
		return false, true, nil
	}
	return ConfigureUIDMapping(containerName, sources, disableShift, logger)
}

// ReuseUIDMappingFor is ResolveReuseUIDMapping for an instance kind: a reused
// VM keeps its init-time raw.idmap and never shifts.
func ReuseUIDMappingFor(t instance.Type, containerName string, sources []string, disableShift bool, logger func(string)) bool {
	if t != nil && t.Kind() == instance.KindVM {
		return false
	}
	return ResolveReuseUIDMapping(containerName, sources, disableShift, logger)
}
