package health

import (
	"strings"
	"testing"

	"github.com/coipond/coi/internal/vmhost"
)

// In a VM (Lima on a Mac), the VM's sparse disk reports far more free space
// than the host can back: a real install showed "50.2 GB available" with
// 7.9 GB free on the Mac. The Mac-side coi command passes the host's free
// space in COI_HOST_DISK_FREE_KIB; the check reports the smaller of the two.

const gib = 1024 * 1024 * 1024

func TestDiskSpaceCheck_NoHostInfo(t *testing.T) {
	c := diskSpaceCheck(50*gib, "/home/u/.coi", "", vmhost.KindUnknown)
	if c.Status != StatusOK || c.Message != "50.0 GB available" {
		t.Errorf("got %s %q", c.Status, c.Message)
	}
}

func TestDiskSpaceCheck_HostIsTheLimit(t *testing.T) {
	c := diskSpaceCheck(50*gib, "/home/u/.coi", "8283750", vmhost.KindLimaLike) // 7.9 GiB
	if c.Status != StatusOK {
		t.Errorf("status = %s, want ok", c.Status)
	}
	for _, want := range []string{"7.9 GB available on the host", "the VM's disk shows 50.0 GB"} {
		if !strings.Contains(c.Message, want) {
			t.Errorf("message %q lacks %q", c.Message, want)
		}
	}
	if got := c.Details["available_gb"].(float64); got > 8 {
		t.Errorf("available_gb = %.1f, want the host's 7.9", got)
	}
}

func TestDiskSpaceCheck_HostLowWarns(t *testing.T) {
	c := diskSpaceCheck(50*gib, "/home/u/.coi", "2097152", vmhost.KindLimaLike) // 2 GiB
	if c.Status != StatusWarning || !strings.Contains(c.Message, "Low disk space: 2.0 GB available on the host") {
		t.Errorf("got %s %q", c.Status, c.Message)
	}
}

func TestDiskSpaceCheck_VMSmallerThanHost(t *testing.T) {
	c := diskSpaceCheck(3*gib, "/home/u/.coi", "104857600", vmhost.KindLimaLike) // host 100 GiB
	if c.Status != StatusWarning || !strings.HasPrefix(c.Message, "Low disk space: 3.0 GB available") {
		t.Errorf("got %s %q", c.Status, c.Message)
	}
}

func TestDiskSpaceCheck_InVMWithoutHostInfo(t *testing.T) {
	c := diskSpaceCheck(50*gib, "/home/u/.coi", "", vmhost.KindLimaLike)
	if !strings.Contains(c.Message, "the host's free space is the real limit") {
		t.Errorf("message %q does not say the VM disk is not the real limit", c.Message)
	}
}

func TestDiskSpaceCheck_BadHostValueIgnored(t *testing.T) {
	for _, v := range []string{"abc", "-5", "0"} {
		c := diskSpaceCheck(50*gib, "/home/u/.coi", v, vmhost.KindUnknown)
		if c.Message != "50.0 GB available" {
			t.Errorf("COI_HOST_DISK_FREE_KIB=%q: got %q", v, c.Message)
		}
	}
}

func TestHostDiskLimit_Pool(t *testing.T) {
	// zfs-pool: 45.7 GiB free in the VM, 7.9 GiB on the host.
	status, msg := hostDiskLimit("zfs-pool (zfs)", 45.7, 7.9)
	if status != StatusOK || !strings.Contains(msg, "zfs-pool (zfs): limited by the host's 7.9 GiB free") {
		t.Errorf("got %s %q", status, msg)
	}
	if status, _ := hostDiskLimit("p", 45.7, 3); status != StatusWarning {
		t.Errorf("3 GiB on the host: status %s, want warning", status)
	}
	if status, _ := hostDiskLimit("p", 45.7, 1); status != StatusFailed {
		t.Errorf("1 GiB on the host: status %s, want failed", status)
	}
	if _, msg := hostDiskLimit("p", 5, 100); msg != "" {
		t.Errorf("host has more than the pool: want no note, got %q", msg)
	}
}
