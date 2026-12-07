package docker

import (
	"math"
	"testing"
)

func near(a, b float64) bool { return math.Abs(a-b) < 1e-9 }

func TestCpuPercentMatchesDockerFormula(t *testing.T) {
	s := ContainerStats{CPUTotal: 200, PreCPUTotal: 100, SystemUsage: 2000, PreSystemUsage: 1000, OnlineCPUs: 4}
	if got := CPUPercent(s); !near(got, 40) {
		t.Fatalf("got %v, want 40", got)
	}
}

func TestCpuPercentIsZeroWhenDeltasAreNonPositive(t *testing.T) {
	for _, s := range []ContainerStats{
		{CPUTotal: 100, PreCPUTotal: 100, SystemUsage: 2000, PreSystemUsage: 1000, OnlineCPUs: 4},
		{CPUTotal: 200, PreCPUTotal: 100, SystemUsage: 1000, PreSystemUsage: 1000, OnlineCPUs: 4},
	} {
		if got := CPUPercent(s); got != 0 {
			t.Fatalf("%+v: got %v, want 0", s, got)
		}
	}
}

func TestCpuPercentIsZeroWithNoOnlineCpusAndNoPercpuUsage(t *testing.T) {
	s := ContainerStats{CPUTotal: 200, PreCPUTotal: 100, SystemUsage: 2000, PreSystemUsage: 1000}
	if got := CPUPercent(s); got != 0 {
		t.Fatalf("got %v, want 0", got)
	}
}

func TestCpuPercentFallsBackToPercpuUsageLenWhenOnlineCpusIsZero(t *testing.T) {
	s := ContainerStats{CPUTotal: 200, PreCPUTotal: 100, SystemUsage: 2000, PreSystemUsage: 1000, PercpuUsageLen: 4}
	if got := CPUPercent(s); !near(got, 40) {
		t.Fatalf("got %v, want 40", got)
	}
}

func TestMemoryUsedSubtractsInactiveFile(t *testing.T) {
	if got := MemoryUsed(ContainerStats{MemUsage: 1000, InactiveFile: 400}); got != 600 {
		t.Fatalf("got %d, want 600", got)
	}
}

func TestMemoryUsedIsZeroWhenCacheExceedsUsage(t *testing.T) {
	if got := MemoryUsed(ContainerStats{MemUsage: 100, InactiveFile: 500}); got != 0 {
		t.Fatalf("got %d, want 0", got)
	}
	if got := MemoryUsed(ContainerStats{MemUsage: 100, InactiveFile: 100}); got != 0 {
		t.Fatalf("got %d, want 0", got)
	}
}

func TestMemoryPercentUsesLimitAsDenominator(t *testing.T) {
	if got := MemoryPercent(ContainerStats{MemUsage: 1000, MemLimit: 4000}); !near(got, 25) {
		t.Fatalf("got %v, want 25", got)
	}
}

func TestMemoryPercentIsZeroWithNoLimit(t *testing.T) {
	if got := MemoryPercent(ContainerStats{MemUsage: 1000}); got != 0 {
		t.Fatalf("got %v, want 0", got)
	}
}
