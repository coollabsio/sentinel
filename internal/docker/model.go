package docker

import "strings"

type ContainerSummary struct {
	ID     string
	Names  []string
	Image  string
	State  string
	Labels map[string]string
}

func (c ContainerSummary) DisplayName() string {
	return ResolveDisplayName(c.Labels, c.Names, c.ID)
}

// ResolveDisplayName prefers the `coolify.name` label, then the first Docker
// name without its leading '/', then the first 12 characters of the id. Every
// container metric series (cpu, memory, disk) keys on this value.
func ResolveDisplayName(labels map[string]string, names []string, id string) string {
	if n := labels["coolify.name"]; n != "" {
		return n
	}
	if len(names) > 0 && names[0] != "" {
		return strings.TrimLeft(names[0], "/")
	}
	return truncateID(id)
}

func truncateID(id string) string {
	r := []rune(id)
	if len(r) > 12 {
		r = r[:12]
	}
	return string(r)
}

// ContainerDisk holds per-container storage inputs from a `size=1` list.
type ContainerDisk struct {
	// ID is the display name (see ResolveDisplayName), not the Docker id.
	ID            string
	WritableLayer uint64
	// MountSources are host paths of volume and bind mounts; tmpfs mounts
	// (empty source) are left out.
	MountSources []string
}

type ContainerStats struct {
	CPUTotal       uint64
	PreCPUTotal    uint64
	SystemUsage    uint64
	PreSystemUsage uint64
	OnlineCPUs     uint32
	// PercpuUsageLen is the CPU count fallback when OnlineCPUs is 0 (cgroup v1
	// hosts and some Docker Engine builds).
	PercpuUsageLen uint32
	MemUsage       uint64
	MemLimit       uint64
	InactiveFile   uint64
	// NetRx and NetTx are cumulative byte counters summed over every interface.
	NetRx uint64
	NetTx uint64
}
