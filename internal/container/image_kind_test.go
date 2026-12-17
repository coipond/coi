package container

import (
	"strings"
	"testing"

	"github.com/coipond/coi/internal/instance"
)

// The kind of an image comes from the type Incus reports, never the alias: a
// user's container image named "vm-foo" is not a VM image.
func TestCheckImageKind(t *testing.T) {
	fakeIncusScript(t, `case "$*" in
  *"image list"*) echo '[{"fingerprint":"a","type":"container","aliases":[{"name":"kind-vm-foo"},{"name":"kind-plain"}]},{"fingerprint":"b","type":"virtual-machine","aliases":[{"name":"kind-vm-coi"}]}]' ;;
esac`)
	cases := []struct {
		alias   string
		t       instance.Type
		wantErr string
	}{
		{"kind-plain", instance.Container(), ""},
		{"kind-vm-coi", instance.VM(), ""},
		{"kind-vm-foo", instance.VM(), `image "kind-vm-foo" is of type "container" but [container] backend = "vm" needs a "virtual-machine" image`},
		{"kind-vm-coi", instance.Container(), `image "kind-vm-coi" is of type "virtual-machine" but [container] backend = "container" needs a "container" image`},
		{"kind-missing", instance.VM(), ""}, // absence is the caller's error
	}
	for _, tc := range cases {
		err := CheckImageKind(tc.alias, tc.t)
		if tc.wantErr == "" && err != nil {
			t.Errorf("%s as %s: %v, want nil", tc.alias, tc.t.Kind(), err)
		}
		if tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)) {
			t.Errorf("%s as %s: err = %v, want %q", tc.alias, tc.t.Kind(), err, tc.wantErr)
		}
	}
}
