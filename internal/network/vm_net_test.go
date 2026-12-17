package network

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const vmMAC = "10:66:6a:47:b2:9c"

// vmJSON is an instance record of a VM as Incus reports it.
func vmJSON(nics string) string {
	return fmt.Sprintf(`{"type":"virtual-machine",
"expanded_config":{"volatile.eth0.host_name":"tap0123abcd","volatile.eth0.hwaddr":%q},
"expanded_devices":{"eth0":{"type":"nic","network":"incusbr0","name":"eth0"}},
"state":{"network":{%s}}}`, vmMAC, nics)
}

func nic(mac string, v4 ...string) string {
	var addrs []string
	for _, a := range v4 {
		addrs = append(addrs, fmt.Sprintf(`{"family":"inet","address":%q}`, a))
	}
	return fmt.Sprintf(`"hwaddr":%q,"host_name":"tap0123abcd","addresses":[%s]`, mac, strings.Join(addrs, ","))
}

// A VM's candidate address is the one Incus reports on the NIC with the
// device's MAC, whatever the NIC is called: the guest's own name when the agent
// is queried, the synthesized "eth0" when it is not (security.agent.metrics =
// false, as in every coi VM). Never lo, never another NIC, never the first inet.
func TestParseInstanceNet_VMMapsNICByMAC(t *testing.T) {
	cases := []struct {
		name, json, ip string
		wantErr        bool
	}{
		{"guest NIC enp5s0 by MAC", vmJSON(`"lo":{"hwaddr":"","addresses":[{"family":"inet","address":"127.0.0.1"}]},"docker0":{` + nic("02:42:ac:11:00:01", "172.17.0.1") + `},"enp5s0":{` + nic(vmMAC, "10.211.88.87") + `}`), "10.211.88.87", false},
		{"MAC compared case-insensitively", vmJSON(`"ens3":{` + nic(strings.ToUpper(vmMAC), "10.0.0.7") + `}`), "10.0.0.7", false},
		{"synthesized eth0 (agent not queried)", vmJSON(`"eth0":{` + nic(vmMAC, "10.211.88.102") + `}`), "10.211.88.102", false},
		{"no lease yet", vmJSON(`"eth0":{` + nic(vmMAC) + `}`), "", false},
		{"only another NIC has an address", vmJSON(`"docker0":{` + nic("02:42:ac:11:00:01", "172.17.0.1") + `},"enp5s0":{` + nic(vmMAC) + `}`), "", false},
		{"two addresses on the NIC are refused", vmJSON(`"enp5s0":{` + nic(vmMAC, "10.0.0.7", "10.0.0.8") + `}`), "", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			n, err := parseInstanceNet(tc.json)
			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, want error %v", err, tc.wantErr)
			}
			if n.ip != tc.ip {
				t.Errorf("ip = %q, want %q", n.ip, tc.ip)
			}
			if !tc.wantErr && (!n.vm || n.veth != "tap0123abcd" || n.network != "incusbr0" || n.hwaddr != vmMAC) {
				t.Errorf("net = %+v, want vm, tap0123abcd, incusbr0, %s", n, vmMAC)
			}
		})
	}
}

// A container keeps its eth0 lookup.
func TestParseInstanceNet_ContainerUnchanged(t *testing.T) {
	n, err := parseInstanceNet(`{"type":"container","state":{"network":{"eth0":{"host_name":"vethabc","addresses":[{"family":"inet","address":"10.1.2.3"}]}}}}`)
	if err != nil || n.vm || n.ip != "10.1.2.3" || n.veth != "vethabc" {
		t.Fatalf("net = %+v, err = %v", n, err)
	}
}

// fakeVMIncus answers for a VM: its type, its host NIC key (hostName, "" while
// no tap exists) and its full record.
func fakeVMIncus(t *testing.T, hostName, record string) {
	t.Helper()
	dir := t.TempDir()
	script := fmt.Sprintf(`#!/bin/sh
case "$*" in
*"config get"*"volatile.eth0.host_name"*) echo %q ;;
*"recursion=1"*) cat <<'EOF'
%s
EOF
;;
*"query"*) echo '{"type":"virtual-machine"}' ;;
esac
exit 0
`, hostName, record)
	if err := os.WriteFile(filepath.Join(dir, "incus"), []byte(script), 0o700); err != nil { //nolint:gosec // test fake must be executable
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
}

// The VM's boot block is keyed on its tap (volatile.eth0.host_name).
func TestApplyBootBlockRule_VMKeyedOnTap(t *testing.T) {
	if !hostInterfaceExists("lo") {
		t.Skip("no /sys/class/net/lo")
	}
	logPath := fakeBridgeNft(t, "none", "")
	fakeVMIncus(t, "lo", vmJSON(""))
	if err := ApplyBootBlockRule("coi-vm-boot-1"); err != nil {
		t.Fatal(err)
	}
	calls := readCalls(t, logPath)
	if !strings.Contains(calls, bootBlockComment("coi-vm-boot-1")) || !strings.Contains(calls, `device "lo"`) {
		t.Errorf("boot block not keyed on the tap, calls:\n%s", calls)
	}
}

// A VM whose tap never appears fails the launch, naming the wait.
func TestApplyBootBlockRule_VMWithoutTapFails(t *testing.T) {
	fakeBridgeNft(t, "none", "")
	// Stopped or not yet started: Incus has no volatile.eth0.host_name.
	fakeVMIncus(t, "", strings.Replace(vmJSON(""), `"volatile.eth0.host_name":"tap0123abcd",`, "", 1))
	prev := bootBlockTapWaitVM
	bootBlockTapWaitVM = 300 * time.Millisecond
	t.Cleanup(func() { bootBlockTapWaitVM = prev })
	err := ApplyBootBlockRule("coi-vm-boot-2")
	if err == nil || !strings.Contains(err.Error(), "coi-vm-boot-2") || !strings.Contains(err.Error(), "300ms") {
		t.Fatalf("err = %v", err)
	}
}

// use_sudo = false skips a container's best-effort boot block, but a VM's is
// mandatory.
func TestApplyBootBlockRule_VMNeedsSudo(t *testing.T) {
	prev := SudoEnabled()
	SetSudoAllowed(false)
	t.Cleanup(func() { SetSudoAllowed(prev) })
	fakeVMIncus(t, "", vmJSON(""))
	err := ApplyBootBlockRule("coi-vm-boot-3")
	if err == nil || !strings.Contains(err.Error(), "VM coi-vm-boot-3") || !strings.Contains(err.Error(), "use_sudo = false") {
		t.Fatalf("err = %v", err)
	}
}

// guestAddrs fakes the exec in the guest: the interfaces `ip -j -4 addr show`
// would list.
func guestAddrs(t *testing.T, out string, err error) {
	t.Helper()
	prev := vmGuestAddrs
	vmGuestAddrs = func(string) (string, error) { return out, err }
	t.Cleanup(func() { vmGuestAddrs = prev })
}

func guestIfaces(mac, ip string) string {
	return fmt.Sprintf(`[{"ifname":"lo","address":"00:00:00:00:00:00","addr_info":[{"family":"inet","local":"127.0.0.1"}]},{"ifname":"enp5s0","address":%q,"addr_info":[{"family":"inet6","local":"fe80::1"},{"family":"inet","local":%q}]}]`, mac, ip)
}

// A lease Incus shows is only a candidate: the VM's address is the one the
// guest holds on that NIC. A previous boot's lease the guest does not hold is
// never returned, and the error names the VM and the wait.
func TestGetContainerIPWait_VMNeverUsesAnUnconfirmedLease(t *testing.T) {
	const name = "coi-vm-ip-1"
	instanceNetCache.Delete(name)
	fakeVMIncus(t, "tap0123abcd", vmJSON(`"eth0":{`+nic(vmMAC, "10.211.88.102")+`}`))
	for _, tc := range []struct {
		why string
		out string
		err error
	}{
		{"the guest holds another address", guestIfaces(vmMAC, "10.211.88.200"), nil},
		{"the guest holds it on another NIC", guestIfaces("02:42:ac:11:00:01", "10.211.88.102"), nil},
		{"incus-agent is not up", "", fmt.Errorf("vsock: connection refused")},
		{"the guest's answer is not JSON", "garbage", nil},
		{"the address is not an IPv4 one", `[{"address":"` + vmMAC + `","addr_info":[{"family":"inet6","local":"10.211.88.102"}]}]`, nil},
	} {
		t.Run(tc.why, func(t *testing.T) {
			guestAddrs(t, tc.out, tc.err)
			ip, err := getContainerIPWait(name, 1, 1, true)
			if err == nil || ip != "" {
				t.Fatalf("ip = %q, err = %v; want no address", ip, err)
			}
			for _, want := range []string{name, "after 1 seconds", "VM " + name, "10.211.88.102"} {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("error %q lacks %q", err, want)
				}
			}
		})
	}
}

func TestGetContainerIPWait_VMConfirmedByGuest(t *testing.T) {
	const name = "coi-vm-ip-2"
	instanceNetCache.Delete(name)
	t.Cleanup(func() { instanceNetCache.Delete(name) })
	fakeVMIncus(t, "lo", vmJSON(`"eth0":{`+nic(vmMAC, "10.211.88.87")+`}`))
	guestAddrs(t, guestIfaces(strings.ToUpper(vmMAC), "10.211.88.87"), nil)
	ip, err := getContainerIPWait(name, 1, 1, true)
	if err != nil || ip != "10.211.88.87" {
		t.Fatalf("ip = %q, err = %v", ip, err)
	}
}

// shortIPWait makes one "second" of the wait arguments, and the VM confirm
// interval (one such second), d long for the test: the ratios stay the same.
func shortIPWait(t *testing.T, d time.Duration) {
	t.Helper()
	oUnit, oConfirm := ipWaitUnit, vmConfirmInterval
	t.Cleanup(func() { ipWaitUnit, vmConfirmInterval = oUnit, oConfirm })
	ipWaitUnit, vmConfirmInterval = d, d
}

// A VM waits its own, longer time; vmIPWaitSeconds leaves room to boot.
func TestGetContainerIPWait_VMUsesItsOwnWait(t *testing.T) {
	const name = "coi-vm-ip-3"
	instanceNetCache.Delete(name)
	fakeVMIncus(t, "tap0123abcd", vmJSON(""))
	guestAddrs(t, "", fmt.Errorf("no agent"))
	shortIPWait(t, 20*time.Millisecond)
	start := time.Now()
	_, err := getContainerIPWait(name, 1, 2, true)
	if err == nil || !strings.Contains(err.Error(), "after 2 seconds") {
		t.Fatalf("err = %v", err)
	}
	if time.Since(start) < 20*time.Millisecond {
		t.Errorf("returned after %s: the VM wait of 2 units (40ms) was not used", time.Since(start))
	}
	if vmIPWaitSeconds < 60 {
		t.Errorf("vmIPWaitSeconds = %d, a VM needs room to boot", vmIPWaitSeconds)
	}
}

// The guest is a veto, never a source: when it reports a different address
// than the host-side lease, the result is no address at all, not the guest's.
func TestGetContainerIPWait_GuestAddressIsNeverTheResult(t *testing.T) {
	const name = "coi-vm-ip-4"
	instanceNetCache.Delete(name)
	fakeVMIncus(t, "tap0123abcd", vmJSON(`"eth0":{`+nic(vmMAC, "10.211.88.102")+`}`))
	guestAddrs(t, guestIfaces(vmMAC, "10.211.88.250"), nil)
	ip, err := getContainerIPWait(name, 1, 1, true)
	if ip != "" || err == nil {
		t.Fatalf("ip = %q, err = %v; want no address", ip, err)
	}
	if strings.Contains(err.Error(), "10.211.88.250") {
		t.Errorf("the guest's address leaked into the result: %v", err)
	}
}

// The VM confirm polls at vmConfirmInterval (1 s), not every 200 ms: in a wait of
// two such intervals the guest is asked at most 3 times.
func TestGetContainerIPWait_VMConfirmPollsEverySecond(t *testing.T) {
	const name = "coi-vm-ip-5"
	instanceNetCache.Delete(name)
	fakeVMIncus(t, "tap0123abcd", vmJSON(`"eth0":{`+nic(vmMAC, "10.211.88.102")+`}`))
	if vmConfirmInterval != time.Second || ipWaitUnit != time.Second {
		t.Fatalf("vmConfirmInterval = %s, ipWaitUnit = %s, want 1s each", vmConfirmInterval, ipWaitUnit)
	}
	shortIPWait(t, 20*time.Millisecond)
	calls := 0
	prev := vmGuestAddrs
	vmGuestAddrs = func(string) (string, error) { calls++; return "", fmt.Errorf("no agent") }
	t.Cleanup(func() { vmGuestAddrs = prev })
	_, _ = getContainerIPWait(name, 1, 2, true)
	if calls < 1 || calls > 3 {
		t.Errorf("guest asked %d times in a 2 s wait, want 1..3 (about once a second)", calls)
	}
}

// Teardown and cleanup (GetContainerIPFast) use the host-side lease and never
// ask the guest: a failing, hung or lying guest cannot keep its rules alive.
func TestGetContainerIPFast_VMNeverAsksTheGuest(t *testing.T) {
	const name = "coi-vm-ip-6"
	instanceNetCache.Delete(name)
	t.Cleanup(func() { instanceNetCache.Delete(name) })
	fakeVMIncus(t, "lo", vmJSON(`"eth0":{`+nic(vmMAC, "10.211.88.87")+`}`))
	calls := 0
	prev := vmGuestAddrs
	vmGuestAddrs = func(string) (string, error) { calls++; return "", fmt.Errorf("guest hung") }
	t.Cleanup(func() { vmGuestAddrs = prev })
	ip, err := GetContainerIPFast(name)
	if err != nil || ip != "10.211.88.87" || calls != 0 {
		t.Fatalf("ip = %q, err = %v, guest asked %d times; want the lease and 0 asks", ip, err, calls)
	}
}
