package instance

import (
	"strings"
	"testing"
)

func TestParseKind(t *testing.T) {
	for _, s := range []string{"container", "vm"} {
		k, err := ParseKind(s)
		if err != nil || string(k) != s {
			t.Errorf("ParseKind(%q) = %q, %v", s, k, err)
		}
	}
	for _, s := range []string{"", "VM", "qemu", " container"} {
		_, err := ParseKind(s)
		if err == nil || !strings.Contains(err.Error(), `"container"`) || !strings.Contains(err.Error(), `"vm"`) {
			t.Errorf("ParseKind(%q) err = %v, want one naming the allowed values", s, err)
		}
	}
}

func TestContainerType(t *testing.T) {
	c := Container()
	if c.Kind() != KindContainer {
		t.Errorf("Kind = %q", c.Kind())
	}
	if len(c.InitFlags()) != 0 {
		t.Errorf("InitFlags = %v, want none", c.InitFlags())
	}
}

// A VM image alias is the container alias with a "-vm" suffix; a container's is
// unchanged.
func TestImageAlias(t *testing.T) {
	if got := VM().ImageAlias("coi-default"); got != "coi-default-vm" {
		t.Errorf("vm alias = %q, want coi-default-vm", got)
	}
	if got := Container().ImageAlias("coi-default"); got != "coi-default" {
		t.Errorf("container alias = %q", got)
	}
}
