package collector

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"github.com/coollabsio/sentinel/internal/config"
	"github.com/coollabsio/sentinel/internal/docker"
	"github.com/coollabsio/sentinel/internal/store"
)

// maxConcurrentStats bounds in-flight Docker stats requests per cycle.
const maxConcurrentStats = 10

// NowMillis is the current Unix time in milliseconds.
func NowMillis() int64 {
	return time.Now().UnixMilli()
}

// Collector records host and container metrics every RefreshRateSeconds.
type Collector struct {
	config *config.Config
	store  *store.Store
	docker *docker.Client
}

func New(cfg *config.Config, st *store.Store, dc *docker.Client) *Collector {
	return &Collector{config: cfg, store: st, docker: dc}
}

// Run collects until ctx is cancelled. The first cycle runs one full period
// after start. A cycle that has started runs to completion; a failed step logs
// and the loop continues.
func (c *Collector) Run(ctx context.Context) {
	slog.Info("starting metrics collector",
		"refresh_rate_seconds", c.config.RefreshRateSeconds,
		"retention_days", c.config.CollectorRetentionPeriodDays)

	sampler := NewHostSampler()
	// Previous cumulative counters per Docker id (not display name: a
	// re-created container reuses the name but starts new counters).
	prev := map[string]counters{}
	ticker := time.NewTicker(time.Duration(c.config.RefreshRateSeconds) * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			slog.Info("stopping metrics collector")
			return
		case <-ticker.C:
			c.cycle(context.WithoutCancel(ctx), sampler, prev)
		}
	}
}

func (c *Collector) cycle(ctx context.Context, sampler *HostSampler, prev map[string]counters) {
	t := NowMillis()

	cpu := round2(sampler.SampleCPU())
	mem := sampler.SampleMemory()
	mem.Time = t
	net := sampler.SampleNetwork()
	netRx, netTx := round2(net.RxBytesPerSec), round2(net.TxBytesPerSec)
	load1, load5, load15 := sampler.SampleLoad()
	load1, load5, load15 = round2(load1), round2(load5), round2(load15)
	hostStatus := sampler.SampleHostStatus(t)

	if err := c.store.InsertCPU(t, cpu); err != nil {
		slog.Warn("failed to record host cpu", "error", err)
	}
	if err := c.store.InsertMemory(mem); err != nil {
		slog.Warn("failed to record host memory", "error", err)
	}
	if err := c.store.InsertNetwork(t, netRx, netTx); err != nil {
		slog.Warn("failed to record host network", "error", err)
	}
	if err := c.store.InsertLoad(t, load1, load5, load15); err != nil {
		slog.Warn("failed to record host load average", "error", err)
	}
	if err := c.store.UpsertHostStatus(hostStatus); err != nil {
		slog.Warn("failed to record host status", "error", err)
	}

	c.collectContainers(ctx, t, prev)
}

func (c *Collector) collectContainers(ctx context.Context, t int64, prev map[string]counters) {
	containers, err := c.docker.ListContainers(ctx)
	if err != nil {
		slog.Warn("failed to list containers", "error", err)
		return
	}
	// Every listed container still exists; a status row for any other name
	// belongs to a removed container. An empty listing still prunes.
	listed := make([]string, len(containers))
	for i, ct := range containers {
		listed[i] = ct.DisplayName()
	}

	fetched := c.fetchAll(ctx, containers)

	samples := make([]store.ContainerSample, 0, len(fetched))
	netSamples := make([]store.ContainerNetworkSample, 0, len(fetched))
	statusSamples := make([]store.ContainerStatusSample, 0, len(fetched))
	live := make(map[string]struct{}, len(fetched))
	for _, f := range fetched {
		live[f.dockerID] = struct{}{}
		last, hasLast := prev[f.dockerID]
		var lastPtr *counters
		if hasLast {
			lastPtr = &last
		}
		// No row without a usable baseline: a 0 there would be made up.
		if cpu, ok := cpuPercent(lastPtr, f.stats); ok {
			samples = append(samples, containerSample(f.name, cpu, f.stats))
		}
		if rx, tx, ok := netRate(lastPtr, f.stats.NetRx, f.stats.NetTx, t); ok {
			netSamples = append(netSamples, store.ContainerNetworkSample{
				ContainerID:   f.name,
				RxBytesPerSec: round2(rx),
				TxBytesPerSec: round2(tx),
			})
		}
		prev[f.dockerID] = counters{
			cpuTotal:    f.stats.CPUTotal,
			systemUsage: f.stats.SystemUsage,
			netRx:       f.stats.NetRx,
			netTx:       f.stats.NetTx,
			time:        t,
		}
		// No status row on an inspect failure: the previous row stays.
		if f.inspectOK {
			statusSamples = append(statusSamples, store.ContainerStatusSample{
				ContainerID:  f.name,
				State:        f.state,
				HealthStatus: f.healthStatus,
				RestartCount: f.restartCount,
			})
		}
	}
	for id := range prev {
		if _, ok := live[id]; !ok {
			delete(prev, id)
		}
	}

	if err := c.store.InsertContainerBatch(t, samples); err != nil {
		slog.Warn("failed to record container metrics", "error", err)
	}
	if err := c.store.InsertContainerNetworkBatch(t, netSamples); err != nil {
		slog.Warn("failed to record container network", "error", err)
	}
	if err := c.store.UpsertContainerStatusBatch(t, statusSamples); err != nil {
		slog.Warn("failed to record container status", "error", err)
	}
	if _, err := c.store.PruneContainerStatus(listed); err != nil {
		slog.Warn("failed to prune removed container status", "error", err)
	}
}

// fetchAll fetches every container with at most maxConcurrentStats requests in
// flight. Containers whose stats fail are left out.
func (c *Collector) fetchAll(ctx context.Context, containers []docker.ContainerSummary) []fetchedContainer {
	var (
		mu      sync.Mutex
		wg      sync.WaitGroup
		fetched = make([]fetchedContainer, 0, len(containers))
		sem     = make(chan struct{}, maxConcurrentStats)
	)
	for _, ct := range containers {
		sem <- struct{}{}
		wg.Go(func() {
			defer func() { <-sem }()
			if f, ok := c.fetch(ctx, ct); ok {
				mu.Lock()
				fetched = append(fetched, f)
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	return fetched
}

// counters are a container's cumulative counters from the previous sample.
type counters struct {
	cpuTotal    uint64
	systemUsage uint64
	netRx       uint64
	netTx       uint64
	time        int64
}

// fetchedContainer is one container's one-shot stats plus inspect status.
type fetchedContainer struct {
	dockerID     string
	name         string
	stats        docker.ContainerStats
	state        string
	inspectOK    bool
	healthStatus string
	restartCount uint64
}

func (c *Collector) fetch(ctx context.Context, ct docker.ContainerSummary) (fetchedContainer, bool) {
	name := ct.DisplayName()
	stats, err := c.docker.Stats(ctx, ct.ID)
	if err != nil {
		slog.Warn("failed to get container stats", "container", name, "error", err)
		return fetchedContainer{}, false
	}
	f := fetchedContainer{dockerID: ct.ID, name: name, stats: stats, state: ct.State}
	// An inspect failure keeps the container's cpu/mem/net; only its status
	// write is skipped.
	health, restarts, err := c.docker.HealthAndRestartCount(ctx, ct.ID, ct.State)
	if err != nil {
		slog.Warn("failed to inspect container", "container", name, "error", err)
	} else {
		f.inspectOK, f.healthStatus, f.restartCount = true, health, restarts
	}
	return f, true
}

// netRate is bytes/sec from the counter delta since the previous cycle. It
// reports false on the first sample, on a counter reset (a restart makes
// cur < prev) and on a clock that did not advance.
func netRate(prev *counters, curRx, curTx uint64, now int64) (float64, float64, bool) {
	if prev == nil || now <= prev.time || curRx < prev.netRx || curTx < prev.netTx {
		return 0, 0, false
	}
	dt := float64(now-prev.time) / 1000
	return float64(curRx-prev.netRx) / dt, float64(curTx-prev.netTx) / dt, true
}

// cpuPercent is CPU percent since the previous sample (one-shot stats carry no
// precpu). It reports false on the first sample and on a counter reset.
func cpuPercent(prev *counters, stats docker.ContainerStats) (float64, bool) {
	if prev == nil || stats.CPUTotal < prev.cpuTotal {
		return 0, false
	}
	stats.PreCPUTotal = prev.cpuTotal
	stats.PreSystemUsage = prev.systemUsage
	return round2(docker.CPUPercent(stats)), true
}

// containerSample keeps the old Go collector's shape: free is derived, and
// available is the same derived value.
func containerSample(name string, cpu float64, stats docker.ContainerStats) store.ContainerSample {
	used := docker.MemoryUsed(stats)
	free := saturatingSub(stats.MemLimit, used)
	return store.ContainerSample{
		ContainerID:    name,
		CPUPercent:     cpu,
		MemTotal:       stats.MemLimit,
		MemAvailable:   free,
		MemUsed:        used,
		MemUsedPercent: round2(docker.MemoryPercent(stats)),
		MemFree:        free,
	}
}
