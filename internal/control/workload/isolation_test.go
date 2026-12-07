package workload

import (
	"strings"
	"testing"

	"github.com/coollabsio/sentinel/internal/protocol/controlv1"
)

func isolationBase() *controlv1.WorkloadDeployRequest {
	return &controlv1.WorkloadDeployRequest{Name: "coolify-p1test-main"}
}

func sysctl(name, value string) *controlv1.WorkloadSysctl {
	return &controlv1.WorkloadSysctl{Name: name, Value: value}
}

func TestGivesFixedPodmanOptionsInOrder(t *testing.T) {
	request := isolationBase()
	request.CapDrop = []string{"ALL"}
	request.CapAdd = []string{"CHOWN", "NET_ADMIN"}
	request.NoNewPrivileges = true
	request.Sysctls = []*controlv1.WorkloadSysctl{
		sysctl("net.core.somaxconn", "1024"),
		sysctl("net.ipv4.ip_local_port_range", "1024 65000"),
		sysctl("net.ipv4.conf.wg0.src_valid_mark", "1"),
	}
	args, err := isolationArgs(request)
	if err != nil {
		t.Fatal(err)
	}
	assertEqual(t, args, []string{
		"--cap-drop", "ALL",
		"--cap-add", "CHOWN",
		"--cap-add", "NET_ADMIN",
		"--security-opt", "no-new-privileges",
		"--sysctl", "net.core.somaxconn=1024",
		"--sysctl", "net.ipv4.ip_local_port_range=1024 65000",
		"--sysctl", "net.ipv4.conf.wg0.src_valid_mark=1",
	})
	if args, err := isolationArgs(isolationBase()); err != nil || len(args) != 0 {
		t.Fatal(args, err)
	}
}

func TestAcceptsTiersOneAndTwoAndRefusesOtherCapabilities(t *testing.T) {
	for _, name := range append(append([]string{}, tier1CapAdd...), tier2CapAdd...) {
		request := isolationBase()
		request.CapAdd = []string{name}
		if _, err := isolationArgs(request); err != nil {
			t.Fatal(name, err)
		}
	}
	for _, name := range []string{"SYS_ADMIN", "ALL", "SYS_MODULE", "SYS_TIME", "SYS_RAWIO", "DAC_READ_SEARCH", "BPF", "CAP_CHOWN", "chown", "", "CHOWN --privileged"} {
		request := isolationBase()
		request.CapAdd = []string{name}
		if _, err := isolationArgs(request); err == nil || !strings.HasSuffix(err.Error(), "is not allowed.") {
			t.Fatalf("%q: %v", name, err)
		}
	}
	request := isolationBase()
	request.CapAdd = []string{"CHOWN", "CHOWN"}
	_, err := isolationArgs(request)
	assertError(t, err, "The capability CHOWN is added twice.")
	request = isolationBase()
	request.CapAdd = []string{"KILL"}
	request.CapDrop = []string{"KILL"}
	_, err = isolationArgs(request)
	assertError(t, err, "The capability KILL is added and dropped.")
}

func TestDropsAnyLinuxCapability(t *testing.T) {
	request := isolationBase()
	request.CapDrop = append([]string{}, linuxCapabilities...)
	args, err := isolationArgs(request)
	if err != nil || len(args) != 82 {
		t.Fatal(len(args), err)
	}
	for _, name := range []string{"CAP_KILL", "kill", "FOO", ""} {
		request := isolationBase()
		request.CapDrop = []string{name}
		_, err := isolationArgs(request)
		assertError(t, err, "A dropped capability is invalid.", name)
	}
	request = isolationBase()
	request.CapDrop = []string{"ALL", "ALL"}
	_, err = isolationArgs(request)
	assertError(t, err, "The capability ALL is dropped twice.")
}

func TestAcceptsAllowedSysctlsOnly(t *testing.T) {
	for _, name := range []string{"net.ipv4.ip_forward", "net.ipv4.conf.all.src_valid_mark", "net.ipv4.conf.default.forwarding", "net.ipv6.conf.eth0.forwarding", "kernel.shm_rmid_forced"} {
		if !allowedSysctl(name) {
			t.Fatal(name)
		}
	}
	for _, name := range []string{"kernel.msgmax", "kernel.shmmax", "net.ipv4.conf.all.rp_filter", "net.ipv4.conf.Eth0.forwarding", "net.ipv4.conf.abcdefghijklmnop.forwarding", "net.ipv4.conf..forwarding", "net.ipv4.conf.a.b.forwarding", "net.ipv6.conf.all.src_valid_mark", "vm.overcommit_memory"} {
		request := isolationBase()
		request.Sysctls = []*controlv1.WorkloadSysctl{sysctl(name, "1")}
		if _, err := isolationArgs(request); err == nil || !strings.HasSuffix(err.Error(), "is not allowed.") {
			t.Fatalf("%s: %v", name, err)
		}
	}
	for _, value := range []string{"", "1  2", " 1", "1 ", "a", "12345678901", "1 2 3", "1\n"} {
		request := isolationBase()
		request.Sysctls = []*controlv1.WorkloadSysctl{sysctl("net.core.somaxconn", value)}
		_, err := isolationArgs(request)
		assertError(t, err, "The value of the sysctl net.core.somaxconn is invalid.", value)
	}
	request := isolationBase()
	request.Sysctls = []*controlv1.WorkloadSysctl{sysctl("net.core.somaxconn", "1"), sysctl("net.core.somaxconn", "2")}
	_, err := isolationArgs(request)
	assertError(t, err, "The sysctl net.core.somaxconn is set twice.")
	request = isolationBase()
	for range 17 {
		request.Sysctls = append(request.Sysctls, sysctl("net.core.somaxconn", "1"))
	}
	_, err = isolationArgs(request)
	assertError(t, err, "The workload has too many sysctls.")
}
