package collector

import (
	"math"
	"testing"
	"time"

	"github.com/coollabsio/sentinel/internal/docker"
)

func testStats(cpuTotal, systemUsage uint64) docker.ContainerStats {
	return docker.ContainerStats{CPUTotal: cpuTotal, SystemUsage: systemUsage, OnlineCPUs: 4}
}

func testCounters(cpuTotal, systemUsage uint64) *counters {
	return &counters{cpuTotal: cpuTotal, systemUsage: systemUsage}
}

func TestFirstSampleHasNoCpu(t *testing.T) {
	if _, ok := cpuPercent(nil, testStats(500, 10_000)); ok {
		t.Fatal("want no cpu")
	}
}

func TestCpuIsDeltaAgainstPreviousSample(t *testing.T) {
	// 250 of 10000 system ticks on 4 cpus is 10%.
	got, ok := cpuPercent(testCounters(1_000, 40_000), testStats(1_250, 50_000))
	if !ok || got != 10.0 {
		t.Fatalf("got %v %v", got, ok)
	}
}

func TestStoppedContainerReportsZeroCpu(t *testing.T) {
	got, ok := cpuPercent(testCounters(0, 0), testStats(0, 0))
	if !ok || got != 0 {
		t.Fatalf("got %v %v", got, ok)
	}
}

func TestCpuCounterResetHasNoCpu(t *testing.T) {
	if _, ok := cpuPercent(testCounters(1_000, 40_000), testStats(10, 50_000)); ok {
		t.Fatal("want no cpu")
	}
}

func TestFirstSampleHasNoRate(t *testing.T) {
	if _, _, ok := netRate(nil, 1_000, 2_000, 5_000); ok {
		t.Fatal("want no rate")
	}
}

func TestRateIsCounterDeltaOverSeconds(t *testing.T) {
	// +5000 rx and +10000 tx over 5 s.
	rx, tx, ok := netRate(&counters{netRx: 1_000, netTx: 2_000, time: 0}, 6_000, 12_000, 5_000)
	if !ok || rx != 1_000 || tx != 2_000 {
		t.Fatalf("got %v %v %v", rx, tx, ok)
	}
}

func TestCounterResetHasNoRate(t *testing.T) {
	if _, _, ok := netRate(&counters{netRx: 10_000, netTx: 20_000}, 5, 5, 5_000); ok {
		t.Fatal("want no rate")
	}
}

func TestNonAdvancingClockHasNoRate(t *testing.T) {
	if _, _, ok := netRate(&counters{time: 5_000}, 100, 100, 5_000); ok {
		t.Fatal("want no rate")
	}
}

func TestNowMillisIsAPlausibleUnixTimestamp(t *testing.T) {
	now := NowMillis()
	if now <= 1_577_836_800_000 || now >= 4_102_444_800_000 {
		t.Fatalf("got %d", now)
	}
}

func TestCpuSampleIsInRange(t *testing.T) {
	p := NewHostSampler().SampleCPU()
	if p < 0 || p > 100 {
		t.Fatalf("cpu percent out of range: %v", p)
	}
}

func TestRepeatedCpuSamplesStayInRange(t *testing.T) {
	s := NewHostSampler()
	for range 3 {
		if p := s.SampleCPU(); p < 0 || p > 100 {
			t.Fatalf("cpu percent out of range: %v", p)
		}
	}
}

func TestMemorySampleIsInternallyConsistent(t *testing.T) {
	m := NewHostSampler().SampleMemory()
	if m.Total == 0 {
		t.Fatal("total memory must be non-zero")
	}
	if m.Used > m.Total || m.Available > m.Total {
		t.Fatalf("used %d / available %d exceed total %d", m.Used, m.Available, m.Total)
	}
	if m.UsedPercent < 0 || m.UsedPercent > 100 {
		t.Fatalf("used percent %v", m.UsedPercent)
	}
	if math.Abs(m.UsedPercent-round2(m.UsedPercent)) >= 1e-9 {
		t.Fatalf("used_percent not rounded to 2 decimals: %v", m.UsedPercent)
	}
}

func TestContainerMemoryPercentIsRoundedToTwoDecimals(t *testing.T) {
	stats := docker.ContainerStats{MemUsage: 12_345_678, MemLimit: 100_000_000}
	if raw := docker.MemoryPercent(stats); math.Abs(raw-12.345_678) >= 1e-9 {
		t.Fatalf("raw percent: %v", raw)
	}
	if got := containerSample("app", 0, stats).MemUsedPercent; math.Abs(got-12.35) >= 1e-9 {
		t.Fatalf("rounded percent: %v", got)
	}
}

func TestHostSamplerNewIsFast(t *testing.T) {
	start := time.Now()
	NewHostSampler()
	if ms := time.Since(start).Seconds() * 1000; ms >= 150 {
		t.Fatalf("NewHostSampler must not sleep a full CPU interval: %v ms", ms)
	}
}
