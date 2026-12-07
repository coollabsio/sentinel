// Package docker is Sentinel's Docker Engine client: container listing, one-shot
// stats, inspect (cached), and volume sizes.
package docker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/volume"
	"github.com/moby/moby/client"
)

const defaultSocket = "/var/run/docker.sock"

// requestTimeout keeps one hung container or daemon from stalling a whole
// collection or push cycle.
const requestTimeout = 10 * time.Second

// socketHost returns DOCKER_HOST when it names a Unix socket (`unix://...` or
// a bare absolute path), else the default Docker socket. Other schemes are
// ignored: Sentinel only talks to a local socket.
func socketHost() string {
	host := os.Getenv("DOCKER_HOST")
	switch {
	case strings.HasPrefix(host, "unix://"):
		return host
	case !strings.Contains(host, "://") && strings.HasPrefix(host, "/"):
		return "unix://" + host
	default:
		return "unix://" + defaultSocket
	}
}

func newRaw(timeout time.Duration) (*client.Client, error) {
	opts := []client.Opt{client.WithHost(socketHost())}
	if timeout > 0 {
		opts = append(opts, client.WithTimeout(timeout))
	}
	c, err := client.New(opts...)
	if err != nil {
		return nil, fmt.Errorf("docker: %w", err)
	}
	return c, nil
}

// StreamingClient returns a raw client for long-lived streams (logs with
// follow, events). It has no request timeout.
func StreamingClient() (*client.Client, error) { return newRaw(0) }

// RequestClient returns a raw client for short requests (list, inspect) with
// the normal timeout.
func RequestClient() (*client.Client, error) { return newRaw(requestTimeout) }

// Client is safe for concurrent use. Share one *Client so the collector and
// push reuse each other's inspect results.
type Client struct {
	api   *client.Client
	cache inspectCache
}

func New() (*Client, error) {
	api, err := newRaw(requestTimeout)
	if err != nil {
		return nil, err
	}
	return &Client{api: api}, nil
}

func (c *Client) Close() error { return c.api.Close() }

func (c *Client) ListContainers(ctx context.Context) ([]ContainerSummary, error) {
	res, err := c.api.ContainerList(ctx, client.ContainerListOptions{All: true})
	if err != nil {
		return nil, fmt.Errorf("docker: %w", err)
	}
	live := make(map[string]struct{}, len(res.Items))
	out := make([]ContainerSummary, 0, len(res.Items))
	for _, s := range res.Items {
		if s.ID != "" {
			live[s.ID] = struct{}{}
		}
		labels := s.Labels
		if labels == nil {
			labels = map[string]string{}
		}
		names := s.Names
		if names == nil {
			names = []string{}
		}
		out = append(out, ContainerSummary{
			ID:     s.ID,
			Names:  names,
			Image:  s.Image,
			State:  string(s.State),
			Labels: labels,
		})
	}
	c.cache.retainIDs(live)
	return out, nil
}

// ListContainerSizes lists all containers with `size=1`, which makes the daemon
// compute each writable layer, so it is heavier than ListContainers.
func (c *Client) ListContainerSizes(ctx context.Context) ([]ContainerDisk, error) {
	res, err := c.api.ContainerList(ctx, client.ContainerListOptions{All: true, Size: true})
	if err != nil {
		return nil, fmt.Errorf("docker: %w", err)
	}
	out := make([]ContainerDisk, 0, len(res.Items))
	for _, s := range res.Items {
		out = append(out, containerDiskFromSummary(s))
	}
	return out, nil
}

// VolumeSizes returns the size of every named volume keyed by host mountpoint
// (the path a container lists as its mount source). It is empty on daemons
// older than API 1.52, see hasVolumeUsage.
func (c *Client) VolumeSizes(ctx context.Context) (map[string]uint64, error) {
	v, err := c.api.ServerVersion(ctx, client.ServerVersionOptions{})
	if err != nil {
		return nil, fmt.Errorf("docker: %w", err)
	}
	if !hasVolumeUsage(v.APIVersion) {
		return map[string]uint64{}, nil
	}
	// Volumes alone, so the daemon does not also size every image, layer,
	// container and the build cache (coollabsio/coolify#12518). API 1.52+
	// returns per-volume items only with verbose.
	df, err := c.api.DiskUsage(ctx, client.DiskUsageOptions{Volumes: true, Verbose: true})
	if err != nil {
		return nil, fmt.Errorf("docker: %w", err)
	}
	return volumeSizesFromItems(df.Volumes.Items), nil
}

// Stats takes a one-shot sample, so the `precpu` fields are zero; the
// collector uses its previous sample as the CPU baseline.
func (c *Client) Stats(ctx context.Context, id string) (ContainerStats, error) {
	res, err := c.api.ContainerStats(ctx, id, client.ContainerStatsOptions{})
	if err != nil {
		return ContainerStats{}, fmt.Errorf("docker: %w", err)
	}
	defer res.Body.Close()
	var s container.StatsResponse
	if err := json.NewDecoder(res.Body).Decode(&s); err != nil {
		if errors.Is(err, io.EOF) {
			return ContainerStats{}, fmt.Errorf("docker returned no stats for %s", id)
		}
		return ContainerStats{}, fmt.Errorf("docker: %w", err)
	}
	return statsFromResponse(s), nil
}

func statsFromResponse(s container.StatsResponse) ContainerStats {
	// cgroup v1 reports total_inactive_file, cgroup v2 only inactive_file.
	inactive := s.MemoryStats.Stats["total_inactive_file"]
	if inactive == 0 {
		inactive = s.MemoryStats.Stats["inactive_file"]
	}
	// Docker omits networks for host or none network mode: zero traffic.
	var rx, tx uint64
	for _, n := range s.Networks {
		rx = saturatingAdd(rx, n.RxBytes)
		tx = saturatingAdd(tx, n.TxBytes)
	}
	return ContainerStats{
		CPUTotal:       s.CPUStats.CPUUsage.TotalUsage,
		PreCPUTotal:    s.PreCPUStats.CPUUsage.TotalUsage,
		SystemUsage:    s.CPUStats.SystemUsage,
		PreSystemUsage: s.PreCPUStats.SystemUsage,
		OnlineCPUs:     s.CPUStats.OnlineCPUs,
		PercpuUsageLen: uint32(len(s.CPUStats.CPUUsage.PercpuUsage)),
		MemUsage:       s.MemoryStats.Usage,
		MemLimit:       s.MemoryStats.Limit,
		InactiveFile:   inactive,
		NetRx:          rx,
		NetTx:          tx,
	}
}

func saturatingAdd(a, b uint64) uint64 {
	if s := a + b; s >= a {
		return s
	}
	return ^uint64(0)
}

// HealthAndRestartCount returns the cached health and restart count when the
// entry is fresh, otherwise a new inspect. state is the container's state from
// the latest listing. A failed inspect is not cached.
func (c *Client) HealthAndRestartCount(ctx context.Context, id, state string) (string, uint64, error) {
	if v, ok := c.cache.get(id, state, time.Now()); ok {
		return v.HealthStatus, v.RestartCount, nil
	}
	res, err := c.api.ContainerInspect(ctx, id, client.ContainerInspectOptions{})
	if err != nil {
		return "", 0, fmt.Errorf("docker: %w", err)
	}
	v := inspectFromResponse(res.Container)
	c.cache.insert(id, state, v, time.Now())
	return v.HealthStatus, v.RestartCount, nil
}

func inspectFromResponse(d container.InspectResponse) inspectResult {
	health := "unknown"
	if d.State != nil && d.State.Health != nil {
		health = string(d.State.Health.Status)
	}
	return inspectResult{HealthStatus: health, RestartCount: uint64(max(d.RestartCount, 0))}
}

// containerDiskFromSummary keys on the display name, not the raw Docker id, so
// the disk series matches the cpu/memory series.
func containerDiskFromSummary(s container.Summary) ContainerDisk {
	sources := []string{}
	for _, m := range s.Mounts {
		if m.Source != "" {
			sources = append(sources, m.Source)
		}
	}
	return ContainerDisk{
		ID:            ResolveDisplayName(s.Labels, s.Names, s.ID),
		WritableLayer: uint64(max(s.SizeRw, 0)),
		MountSources:  sources,
	}
}

// hasVolumeUsage reports whether the daemon answers /system/df with
// VolumeUsage (API 1.52, Docker 29, and later). Older daemons would walk every
// volume for the legacy shape, which Sentinel does not read.
func hasVolumeUsage(apiVersion string) bool {
	major, minor, ok := strings.Cut(apiVersion, ".")
	if !ok {
		return false
	}
	ma, err1 := strconv.ParseUint(major, 10, 32)
	mi, err2 := strconv.ParseUint(minor, 10, 32)
	if err1 != nil || err2 != nil {
		return false
	}
	return ma > 1 || (ma == 1 && mi >= 52)
}

// volumeSizesFromItems leaves out volumes whose size is unknown: Docker
// reports UsageData.Size as -1 for drivers other than `local`.
func volumeSizesFromItems(items []volume.Volume) map[string]uint64 {
	out := make(map[string]uint64, len(items))
	for _, v := range items {
		if v.UsageData == nil || v.UsageData.Size < 0 {
			continue
		}
		out[v.Mountpoint] = uint64(v.UsageData.Size)
	}
	return out
}
