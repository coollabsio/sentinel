package workload

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/coollabsio/sentinel/internal/protocol/controlv1"
)

// The isolation options of a container: `--cap-add`, `--cap-drop`,
// `--security-opt no-new-privileges`, and `--sysctl` (decisions 0032 and
// 0036 of Coolify). Sentinel accepts the values of tiers 1 and 2 and refuses
// the rest. Coolify decides which users may set tier 2.
var (
	// tier1CapAdd are the capabilities of the Podman default set.
	tier1CapAdd = []string{
		"CHOWN", "DAC_OVERRIDE", "FOWNER", "FSETID", "KILL", "NET_BIND_SERVICE",
		"SETFCAP", "SETGID", "SETPCAP", "SETUID", "SYS_CHROOT",
	}
	// tier2CapAdd is for a team admin or owner only (Coolify checks the role).
	tier2CapAdd = []string{"NET_ADMIN", "NET_RAW", "SYS_PTRACE", "SYS_NICE", "SYS_RESOURCE", "IPC_LOCK"}
	// linuxCapabilities are the values of cap_drop besides ALL.
	linuxCapabilities = []string{
		"CHOWN", "DAC_OVERRIDE", "DAC_READ_SEARCH", "FOWNER", "FSETID", "KILL",
		"SETGID", "SETUID", "SETPCAP", "LINUX_IMMUTABLE", "NET_BIND_SERVICE",
		"NET_BROADCAST", "NET_ADMIN", "NET_RAW", "IPC_LOCK", "IPC_OWNER",
		"SYS_MODULE", "SYS_RAWIO", "SYS_CHROOT", "SYS_PTRACE", "SYS_PACCT",
		"SYS_ADMIN", "SYS_BOOT", "SYS_NICE", "SYS_RESOURCE", "SYS_TIME",
		"SYS_TTY_CONFIG", "MKNOD", "LEASE", "AUDIT_WRITE", "AUDIT_CONTROL",
		"SETFCAP", "MAC_OVERRIDE", "MAC_ADMIN", "SYSLOG", "WAKE_ALARM",
		"BLOCK_SUSPEND", "AUDIT_READ", "PERFMON", "BPF", "CHECKPOINT_RESTORE",
	}
	tier1Sysctls = []string{
		"net.core.somaxconn",
		"net.ipv4.ip_local_port_range",
		"net.ipv4.tcp_syncookies",
		"net.ipv4.ping_group_range",
		"net.ipv4.ip_unprivileged_port_start",
		"net.ipv4.tcp_keepalive_time",
		"net.ipv4.tcp_keepalive_intvl",
		"net.ipv4.tcp_keepalive_probes",
		"net.ipv4.tcp_fin_timeout",
		"kernel.shm_rmid_forced",
	}
	tier2Sysctls = []string{"net.ipv4.ip_forward"}
	// tier2InterfaceSysctls are `<prefix><interface><suffix>`, where the
	// interface is all, default, or 1 to 15 of [a-z0-9].
	tier2InterfaceSysctls = [][2]string{
		{"net.ipv4.conf.", ".src_valid_mark"},
		{"net.ipv4.conf.", ".forwarding"},
		{"net.ipv6.conf.", ".forwarding"},
	}
)

const (
	maxCapAdd  = 32
	maxCapDrop = 64
	maxSysctls = 16
)

func allowedCapAdd(name string) bool {
	return slices.Contains(tier1CapAdd, name) || slices.Contains(tier2CapAdd, name)
}

func allowedCapDrop(name string) bool {
	return name == "ALL" || slices.Contains(linuxCapabilities, name)
}

func allowedSysctl(name string) bool {
	if slices.Contains(tier1Sysctls, name) || slices.Contains(tier2Sysctls, name) {
		return true
	}
	for _, pattern := range tier2InterfaceSysctls {
		rest, ok := strings.CutPrefix(name, pattern[0])
		if !ok {
			continue
		}
		if iface, ok := strings.CutSuffix(rest, pattern[1]); ok && validInterface(iface) {
			return true
		}
	}
	return false
}

func validInterface(name string) bool {
	if name == "all" || name == "default" {
		return true
	}
	if name == "" || len(name) > 15 {
		return false
	}
	for i := 0; i < len(name); i++ {
		if c := name[i]; !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9') {
			return false
		}
	}
	return true
}

// validSysctlValue is one or two numbers of 1 to 10 digits, separated by one
// space.
func validSysctlValue(value string) bool {
	number := func(part string) bool {
		if part == "" || len(part) > 10 {
			return false
		}
		for i := 0; i < len(part); i++ {
			if part[i] < '0' || part[i] > '9' {
				return false
			}
		}
		return true
	}
	if first, second, ok := strings.Cut(value, " "); ok {
		return number(first) && number(second)
	}
	return number(value)
}

// isolationArgs validates the isolation options of the request and returns
// their arguments.
func isolationArgs(request *controlv1.WorkloadDeployRequest) ([]string, error) {
	var args []string
	if len(request.GetCapDrop()) > maxCapDrop {
		return nil, errors.New("The workload drops too many capabilities.")
	}
	dropped := make(map[string]bool, len(request.GetCapDrop()))
	for _, name := range request.GetCapDrop() {
		if !allowedCapDrop(name) {
			return nil, errors.New("A dropped capability is invalid.")
		}
		if dropped[name] {
			return nil, fmt.Errorf("The capability %s is dropped twice.", name)
		}
		dropped[name] = true
		args = append(args, "--cap-drop", name)
	}
	if len(request.GetCapAdd()) > maxCapAdd {
		return nil, errors.New("The workload adds too many capabilities.")
	}
	added := make(map[string]bool, len(request.GetCapAdd()))
	for _, name := range request.GetCapAdd() {
		if !allowedCapAdd(name) {
			return nil, fmt.Errorf("The capability %s is not allowed.", printable(name))
		}
		if added[name] {
			return nil, fmt.Errorf("The capability %s is added twice.", name)
		}
		added[name] = true
		if dropped[name] {
			return nil, fmt.Errorf("The capability %s is added and dropped.", name)
		}
		args = append(args, "--cap-add", name)
	}
	if request.GetNoNewPrivileges() {
		args = append(args, "--security-opt", "no-new-privileges")
	}
	if len(request.GetSysctls()) > maxSysctls {
		return nil, errors.New("The workload has too many sysctls.")
	}
	names := make(map[string]bool, len(request.GetSysctls()))
	for _, sysctl := range request.GetSysctls() {
		name := sysctl.GetName()
		if !allowedSysctl(name) {
			return nil, fmt.Errorf("The sysctl %s is not allowed.", printable(name))
		}
		if names[name] {
			return nil, fmt.Errorf("The sysctl %s is set twice.", name)
		}
		names[name] = true
		if !validSysctlValue(sysctl.GetValue()) {
			return nil, fmt.Errorf("The value of the sysctl %s is invalid.", name)
		}
		args = append(args, "--sysctl", name+"="+sysctl.GetValue())
	}
	return args, nil
}

// printable is a refused value in an error message: at most 64 printable
// ASCII characters.
func printable(value string) string {
	var b strings.Builder
	n := 0
	for _, r := range value {
		if n == 64 {
			break
		}
		if r > ' ' && r <= '~' {
			b.WriteRune(r)
			n++
		}
	}
	return b.String()
}
