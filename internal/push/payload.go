package push

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"math"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/coollabsio/sentinel/internal/docker"
	"github.com/coollabsio/sentinel/internal/serdejson"
	"github.com/coollabsio/sentinel/internal/store"
)

const maxConcurrentInspects = 10

// hostUsageWindowSeconds is the window of the host_usage averages and peaks.
const hostUsageWindowSeconds = 3600

// Container is one entry of the payload's containers array. Fields are in
// key order: the payload sorts object keys.
type Container struct {
	HealthStatus string            `json:"health_status"`
	ID           string            `json:"id"`
	Image        string            `json:"image"`
	Labels       map[string]string `json:"labels"`
	Name         string            `json:"name"`
	RestartCount uint64            `json:"restart_count"`
	State        string            `json:"state"`
	Time         string            `json:"time"`
}

// Snapshot tells Coolify whether the containers array is complete.
type Snapshot struct {
	Complete           bool `json:"complete"`
	InspectionFailures int  `json:"inspection_failures"`
	Version            int  `json:"version"`
}

func SnapshotMetadata(inspectionFailures int) Snapshot {
	return Snapshot{Complete: inspectionFailures == 0, InspectionFailures: inspectionFailures, Version: 1}
}

// HostSummaryJSON maps the stored host summary rows to the GET /api/summary
// body. The api package owns that shape and depends on this one, so it passes
// the mapping in. The payload re-encodes the result with sorted keys and
// keeps its number literals.
type HostSummaryJSON func(store.HostSummaryRows) any

// PayloadBuilder builds the push body. The push loop and /api/push-payload
// (which Coolify pulls over SSH when it cannot be reached by a push) share it.
type PayloadBuilder struct {
	docker          *docker.Client
	store           *store.Store
	hostSummaryJSON HostSummaryJSON
	// cpuCount is the host's logical CPU count, nil when unknown.
	cpuCount *int
}

func NewPayloadBuilder(dockerClient *docker.Client, st *store.Store, hostSummaryJSON HostSummaryJSON) *PayloadBuilder {
	var cpuCount *int
	if n := procStatCPUCount(); n > 0 {
		cpuCount = &n
	}
	return &PayloadBuilder{docker: dockerClient, store: st, hostSummaryJSON: hostSummaryJSON, cpuCount: cpuCount}
}

// procStatCPUCount counts the per-CPU lines of /proc/stat as sysinfo 0.39
// does: the first line must be the `cpu ` total, then every following line
// that starts with `cpu`.
func procStatCPUCount() int {
	data, err := os.ReadFile("/proc/stat")
	if err != nil {
		return 0
	}
	lines := bytes.Split(data, []byte("\n"))
	if len(lines[0]) < 4 || string(lines[0][:4]) != "cpu " {
		return 0
	}
	count := 0
	for _, line := range lines[1:] {
		if len(line) < 3 || string(line[:3]) != "cpu" {
			break
		}
		count++
	}
	return count
}

// Build returns the payload as serde_json bytes.
func (b *PayloadBuilder) Build(ctx context.Context) (json.RawMessage, error) {
	containers, failures, err := b.containerData(ctx)
	if err != nil {
		return nil, err
	}
	usedPercentage, err := RootUsedPercentage()
	if err != nil {
		return nil, &IOError{Err: err}
	}
	filesystemUsage, containerStorage := b.storageData()

	// filesystem_usage and container_storage are additive: Coolify validates
	// only containers and reads the other keys with data_get().
	return serdejson.Marshal(map[string]any{
		"containers": containers,
		"filesystem_usage_root": map[string]any{
			"used_percentage": strconv.FormatUint(usedPercentage, 10),
		},
		"filesystem_usage":  filesystemUsage,
		"container_storage": containerStorage,
		"snapshot":          SnapshotMetadata(failures),
		"summary":           b.summaryData(),
		"host_usage":        b.hostUsageData(),
	})
}

// summaryData is the latest stored host rows in the GET /api/summary shape.
// A read failure logs and sends null rather than failing the whole push.
func (b *PayloadBuilder) summaryData() json.RawMessage {
	null := json.RawMessage("null")
	rows, err := b.store.HostSummary()
	if err != nil {
		slog.Warn("failed to read host summary for push", "error", err.Error())
		return null
	}
	summary, err := canonicalJSON(b.hostSummaryJSON(rows))
	if err != nil {
		return null
	}
	return summary
}

// hostUsageData is the average and peak of host CPU and memory over the last
// hostUsageWindowSeconds, so Coolify can show sustained load rather than one
// sample. A read failure logs and sends null.
func (b *PayloadBuilder) hostUsageData() any {
	since := time.Now().Unix()*1000 - hostUsageWindowSeconds*1000
	window, err := b.store.HostUsageWindow(since)
	if err != nil {
		slog.Warn("failed to read host usage for push", "error", err.Error())
		return nil
	}
	round2 := func(v float64) serdejson.Float64 { return serdejson.Float64(math.Round(v*100) / 100) }
	var cpu, memory any
	if s := window.CPU; s != nil {
		cpu = map[string]any{
			"avg_percent": round2(s.Avg),
			"max_percent": serdejson.Float64(s.Max),
			"samples":     s.Samples,
		}
	}
	if s := window.Memory; s != nil {
		memory = map[string]any{
			"avg_used_percent": round2(s.Avg),
			"max_used_percent": serdejson.Float64(s.Max),
			"samples":          s.Samples,
		}
	}
	return map[string]any{
		"window_seconds": hostUsageWindowSeconds,
		"cpu_count":      b.cpuCount,
		"cpu":            cpu,
		"memory":         memory,
	}
}

// storageData reads the latest stored storage rows; it never samples live.
// A read failure logs and contributes an empty array.
func (b *PayloadBuilder) storageData() (filesystemUsage, containerStorage []map[string]any) {
	disks, err := b.store.DiskLatest()
	if err != nil {
		slog.Warn("failed to read disk usage for push", "error", err.Error())
	}
	containers, err := b.store.ContainerDiskLatest()
	if err != nil {
		slog.Warn("failed to read container storage for push", "error", err.Error())
	}
	filesystemUsage = make([]map[string]any, 0, len(disks))
	for _, d := range disks {
		filesystemUsage = append(filesystemUsage, map[string]any{
			"mount":       d.Mount,
			"total":       d.Total,
			"used":        d.Used,
			"available":   d.Available,
			"usedPercent": serdejson.Float64(d.UsedPercent),
		})
	}
	containerStorage = make([]map[string]any, 0, len(containers))
	for _, c := range containers {
		containerStorage = append(containerStorage, map[string]any{
			"id":            c.ContainerID,
			"writableLayer": c.WritableLayer,
			"volumesTotal":  c.VolumesTotal,
		})
	}
	return filesystemUsage, containerStorage
}

// containerData inspects every container, up to maxConcurrentInspects at a
// time, in completion order. A container whose inspect fails is skipped and
// counted.
func (b *PayloadBuilder) containerData(ctx context.Context) ([]Container, int, error) {
	summaries, err := b.docker.ListContainers(ctx)
	if err != nil {
		return nil, 0, &DockerError{Err: err}
	}
	if len(summaries) == 0 {
		return []Container{}, 0, nil
	}

	// One timestamp for the whole cycle, so every container in a push shares it.
	now := time.Now().UTC().Format(time.RFC3339Nano)

	out := make([]Container, 0, len(summaries))
	var mu sync.Mutex
	var wg sync.WaitGroup
	slots := make(chan struct{}, maxConcurrentInspects)
	for _, summary := range summaries {
		slots <- struct{}{}
		wg.Go(func() {
			defer func() { <-slots }()
			if c, ok := b.inspect(ctx, summary, now); ok {
				mu.Lock()
				out = append(out, c)
				mu.Unlock()
			}
		})
	}
	wg.Wait()

	skipped := len(summaries) - len(out)
	if skipped > 0 {
		slog.Warn("skipped containers due to inspection errors", "skipped", skipped, "total", len(summaries))
	}
	return out, skipped, nil
}

func (b *PayloadBuilder) inspect(ctx context.Context, summary docker.ContainerSummary, now string) (Container, bool) {
	health, restartCount, err := b.docker.HealthAndRestartCount(ctx, summary.ID, summary.State)
	if err != nil {
		slog.Warn("failed to inspect container", "id", summary.ID, "error", err.Error())
		return Container{}, false
	}
	// The payload uses the raw Docker name, not the coolify.name label the
	// collector uses.
	var name string
	if len(summary.Names) > 0 {
		name = strings.TrimLeft(summary.Names[0], "/")
	} else {
		name = truncateChars(summary.ID, 12)
	}
	return Container{
		HealthStatus: health,
		ID:           summary.ID,
		Image:        summary.Image,
		Labels:       summary.Labels,
		Name:         name,
		RestartCount: restartCount,
		State:        summary.State,
		Time:         now,
	}, true
}
