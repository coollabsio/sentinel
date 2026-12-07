package docker

// CPUPercent is Docker's formula: the CPU count is OnlineCPUs, else the length
// of PercpuUsage, else the result is 0.
func CPUPercent(s ContainerStats) float64 {
	cpuDelta := float64(s.CPUTotal) - float64(s.PreCPUTotal)
	systemDelta := float64(s.SystemUsage) - float64(s.PreSystemUsage)
	if cpuDelta <= 0 || systemDelta <= 0 {
		return 0
	}
	cpus := s.OnlineCPUs
	if cpus == 0 {
		cpus = s.PercpuUsageLen
	}
	if cpus == 0 {
		return 0
	}
	return (cpuDelta / systemDelta) * float64(cpus) * 100
}

func MemoryUsed(s ContainerStats) uint64 {
	if s.InactiveFile >= s.MemUsage {
		return 0
	}
	return s.MemUsage - s.InactiveFile
}

func MemoryPercent(s ContainerStats) float64 {
	used := float64(MemoryUsed(s))
	limit := float64(s.MemLimit)
	if limit <= 0 {
		return 0
	}
	return used / limit * 100
}
