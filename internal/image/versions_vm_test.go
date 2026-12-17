package image

import "testing"

// The VM image "coi-default-vm" starts with the version prefix "coi-default-"
// but is not a version: it is never listed, so Cleanup cannot delete it.
func TestListVersions_VMAliasIsNotAVersion(t *testing.T) {
	fakeIncusBody(t, `case "$*" in
  *"image list"*) echo '[{"fingerprint":"a","aliases":[{"name":"coi-default-20260101-010101"}]},{"fingerprint":"b","aliases":[{"name":"coi-default-vm"}]},{"fingerprint":"c","aliases":[{"name":"coi-default-20260102-010101"},{"name":"coi-default-vm"}]}]' ;;
esac`)
	got, err := ListVersions("coi-default-")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].Fingerprint != "a" || got[1].Fingerprint != "c" {
		t.Fatalf("versions = %+v, want images a and c", got)
	}
	for _, img := range got {
		for _, a := range img.Aliases {
			if a == "coi-default-vm" {
				t.Errorf("image %s lists the VM alias as a version alias", img.Fingerprint)
			}
		}
	}
}
