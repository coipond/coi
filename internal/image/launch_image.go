package image

import (
	"github.com/coipond/coi/internal/config"
)

// ResolveImageName returns the effective image name using: config
// container.image (globally, per project, or per profile) > CoiAlias.
func ResolveImageName(cfg *config.Config) string {
	if cfg.Container.Image != "" {
		return cfg.Container.Image
	}
	return CoiAlias
}

// ResolveLaunchImage is the image a session launches: ResolveImageName in the
// namespace of the configured instance kind (instance.Type.ImageAlias), the
// same mapping `coi build` stores the image under ("coi-default" for a
// container, "coi-default-vm" for a VM). It is the one definition: the session
// launch, `coi build` and `coi health` all call it.
func ResolveLaunchImage(cfg *config.Config) (string, error) {
	t, err := cfg.InstanceType()
	if err != nil {
		return "", err
	}
	return t.ImageAlias(ResolveImageName(cfg)), nil
}
