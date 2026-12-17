package cli

import (
	"strings"
	"testing"

	"github.com/coipond/coi/internal/config"
	"github.com/coipond/coi/internal/image"
)

// On a terminal the build prompt names the image that will be built: the VM
// image for a VM, and no prompt at all when coi cannot build the image.
func TestAutoBuildIfNeeded_PromptNamesTheStoredImage(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	fakeIncusCases(t, "x", "", "", `  *"image list"*) echo "[]" ;;
`)
	forgetKnownImages(t, "coi-default", "coi-default-vm", "my-img", "my-img-vm")
	origTTY, origPrompt := stdinIsTerminal, promptYesNo
	t.Cleanup(func() { stdinIsTerminal, promptYesNo = origTTY, origPrompt })
	stdinIsTerminal = func() bool { return true }
	var prompts []string
	promptYesNo = func(p string) bool { prompts = append(prompts, p); return false }

	for _, tc := range []struct {
		backend, configured, wantPrompt string
	}{
		{"vm", "", "Image 'coi-default-vm' not found. Build it now?"},
		{"container", "", "Image 'coi-default' not found. Build it now?"},
		{"vm", "my-img", ""}, // coi cannot build it: no prompt that can only fail
	} {
		prompts = nil
		cfg := config.GetDefaultConfig()
		cfg.Container.Backend = tc.backend
		cfg.Container.Image = tc.configured
		err := AutoBuildIfNeeded(cfg, image.ResolveImageName(cfg))
		if err == nil || !strings.Contains(err.Error(), "not found") {
			t.Fatalf("%s %q: err = %v, want image-not-found", tc.backend, tc.configured, err)
		}
		switch {
		case tc.wantPrompt == "" && len(prompts) != 0:
			t.Errorf("%s %q: prompted %q, want no prompt", tc.backend, tc.configured, prompts)
		case tc.wantPrompt != "" && (len(prompts) != 1 || !strings.Contains(prompts[0], tc.wantPrompt)):
			t.Errorf("%s %q: prompts = %q, want one containing %q", tc.backend, tc.configured, prompts, tc.wantPrompt)
		}
	}
}
