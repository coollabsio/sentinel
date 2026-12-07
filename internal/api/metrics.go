package api

import (
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/coollabsio/sentinel/internal/collector"
	"github.com/coollabsio/sentinel/internal/push"
	"github.com/coollabsio/sentinel/internal/store"
)

const (
	// hostDefaultFrom is the default `from` of the host endpoints.
	hostDefaultFrom = "1970-01-01T00:00:00Z"
	// containerDefaultFrom is one second later than the host default, as in
	// the Go implementation before Rust.
	containerDefaultFrom = "1970-01-01T00:00:01Z"
	// maxMounts bounds the `mount` filter: one SQL parameter each.
	maxMounts = 1000
)

var (
	rangeFields   = []string{"from", "to"}
	historyFields = []string{"from", "to", "bucket_ms"}
)

// resolveRange applies the `from`/`to` defaults (empty counts as absent)
// and parses both.
func resolveRange(q query, defaultFrom string) (from, to int64, resp *response) {
	fromText := q["from"]
	if fromText == "" {
		fromText = defaultFrom
	}
	from, err := parseBound(fromText)
	if err != nil {
		r := badDate("from")
		return 0, 0, &r
	}
	if q["to"] == "" {
		return from, nowBound(), nil
	}
	to, err = parseBound(q["to"])
	if err != nil {
		r := badDate("to")
		return 0, 0, &r
	}
	return from, to, nil
}

// resolveHistory is resolveRange plus the optional `bucket_ms` window; 0
// means raw rows.
func resolveHistory(q query, defaultFrom string) (from, to, bucketMs int64, resp *response) {
	from, to, resp = resolveRange(q, defaultFrom)
	if resp != nil {
		return 0, 0, 0, resp
	}
	if raw := q["bucket_ms"]; raw != "" {
		b, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || b <= 0 {
			r := badRequest("Invalid 'bucket_ms'. Use a positive integer")
			return 0, 0, 0, &r
		}
		bucketMs = b
	}
	return from, to, bucketMs, nil
}

func badDate(field string) response {
	return badRequest("Invalid '" + field + "' date format. Use YYYY-MM-DDTHH:MM:SSZ")
}

// humanTime is `human_friendly_time`, present only in debug mode.
func (s *server) humanTime(ms int64) *string {
	if !s.debug {
		return nil
	}
	t := formatMillis(ms)
	return &t
}

func itoa(v int64) string { return strconv.FormatInt(v, 10) }

// history runs a query on the history slot of the store.
func history[T any](s *server, r *request, read func() (T, error), render func(T) any) response {
	return s.withSlot(r, s.historySlots, func() response {
		rows, err := read()
		if err != nil {
			return internalError(err)
		}
		return ok(render(rows))
	})
}

func (s *server) withSlot(r *request, slots chan struct{}, f func() response) response {
	select {
	case slots <- struct{}{}:
	case <-r.http.Context().Done():
		// The client is gone; nothing reads this.
		return response{status: http.StatusServiceUnavailable}
	}
	defer func() { <-slots }()
	return f()
}

func mapRows[R, T any](rows []R, f func(R) T) []T {
	out := make([]T, 0, len(rows))
	for _, r := range rows {
		out = append(out, f(r))
	}
	return out
}

func (s *server) cpuCurrent(*request) response {
	t := collector.NowMillis()
	percent := s.Sampler.SampleCPU()
	// A json! map: serde_json sorts its keys.
	return ok(struct {
		Percent f64    `json:"percent"`
		Time    string `json:"time"`
	}{f64(percent), itoa(t)})
}

func (s *server) cpuRow(r store.CPURow) cpuUsage {
	return cpuUsage{Time: itoa(r.Time), Percent: fixed2(r.Percent), HumanFriendlyTime: s.humanTime(r.Time)}
}

func (s *server) memRow(r store.MemRow) memUsage {
	return memUsage{
		Time: itoa(r.Time), Total: r.Total, Available: r.Available, Used: r.Used,
		UsedPercent: f64(r.UsedPercent), Free: r.Free, HumanFriendlyTime: s.humanTime(r.Time),
	}
}

func (s *server) diskRow(r store.DiskRow) diskUsage {
	return diskUsage{
		Time: itoa(r.Time), Mount: r.Mount, Total: r.Total, Used: r.Used, Available: r.Available,
		UsedPercent: f64(r.UsedPercent), HumanFriendlyTime: s.humanTime(r.Time),
	}
}

func (s *server) networkRow(r store.NetworkRow) networkUsage {
	return networkUsage{
		Time: itoa(r.Time), RxBytesPerSec: f64(r.RxBytesPerSec), TxBytesPerSec: f64(r.TxBytesPerSec),
		HumanFriendlyTime: s.humanTime(r.Time),
	}
}

func (s *server) loadRow(r store.LoadRow) loadAverage {
	return loadAverage{
		Time: itoa(r.Time), Load1: f64(r.Load1), Load5: f64(r.Load5), Load15: f64(r.Load15),
		HumanFriendlyTime: s.humanTime(r.Time),
	}
}

func (s *server) containerDiskRow(r store.ContainerDiskRow) containerDiskUsage {
	return containerDiskUsage{
		Time: itoa(r.Time), WritableLayer: r.WritableLayer, VolumesTotal: r.VolumesTotal,
		HumanFriendlyTime: s.humanTime(r.Time),
	}
}

func optional[R, T any](row *R, f func(R) T) *T {
	if row == nil {
		return nil
	}
	v := f(*row)
	return &v
}

// hostHistory serves a host history endpoint.
func hostHistory[R, T any](s *server, read func(from, to, bucketMs int64) ([]R, error), render func(R) T) func(*request) response {
	return func(r *request) response {
		q, resp := parseQuery(r.http, historyFields...)
		if resp != nil {
			return *resp
		}
		from, to, bucketMs, resp := resolveHistory(q, hostDefaultFrom)
		if resp != nil {
			return *resp
		}
		return history(s, r, func() ([]R, error) { return read(from, to, bucketMs) },
			func(rows []R) any { return mapRows(rows, render) })
	}
}

// containerHistory serves a per-container history endpoint.
func containerHistory[R, T any](s *server, read func(id string, from, to, bucketMs int64) ([]R, error), render func(R) T) func(*request) response {
	return func(r *request) response {
		params, resp := r.pathParams()
		if resp != nil {
			return *resp
		}
		q, resp := parseQuery(r.http, historyFields...)
		if resp != nil {
			return *resp
		}
		from, to, bucketMs, resp := resolveHistory(q, containerDefaultFrom)
		if resp != nil {
			return *resp
		}
		return history(s, r, func() ([]R, error) { return read(params[0], from, to, bucketMs) },
			func(rows []R) any { return mapRows(rows, render) })
	}
}

func (s *server) memoryCurrent(*request) response {
	row := s.Memory.Get()
	row.Time = collector.NowMillis()
	return ok(memUsage{
		Time: itoa(row.Time), Total: row.Total, Available: row.Available, Used: row.Used,
		UsedPercent: f64(row.UsedPercent), Free: row.Free,
	})
}

func (s *server) diskCurrent(r *request) response {
	return history(s, r, s.Store.DiskLatest, func(rows []store.DiskRow) any { return mapRows(rows, s.diskRow) })
}

func (s *server) diskHistory(r *request) response {
	q, resp := parseQuery(r.http, historyFields...)
	if resp != nil {
		return *resp
	}
	dq, resp := parseQuery(r.http, "mount")
	if resp != nil {
		return *resp
	}
	from, to, bucketMs, resp := resolveHistory(q, hostDefaultFrom)
	if resp != nil {
		return *resp
	}
	var mounts []string
	for _, m := range strings.Split(dq["mount"], ",") {
		if m != "" {
			mounts = append(mounts, m)
		}
	}
	slices.Sort(mounts)
	mounts = slices.Compact(mounts)
	if len(mounts) > maxMounts {
		return badRequest("Too many 'mount' values. Use at most " + strconv.Itoa(maxMounts))
	}
	return history(s, r, func() ([]store.DiskRow, error) { return s.Store.DiskHistory(from, to, bucketMs, mounts) },
		func(rows []store.DiskRow) any { return mapRows(rows, s.diskRow) })
}

func (s *server) networkCurrent(r *request) response {
	return history(s, r, s.Store.NetworkLatest, func(row *store.NetworkRow) any { return optional(row, s.networkRow) })
}

func (s *server) loadCurrent(r *request) response {
	return history(s, r, s.Store.LoadLatest, func(row *store.LoadRow) any { return optional(row, s.loadRow) })
}

func (s *server) containerDiskCurrent(r *request) response {
	params, resp := r.pathParams()
	if resp != nil {
		return *resp
	}
	return history(s, r, func() (*store.ContainerDiskRow, error) { return s.Store.ContainerDiskLatestOne(params[0]) },
		func(row *store.ContainerDiskRow) any { return optional(row, s.containerDiskRow) })
}

func (s *server) stats(r *request) response {
	return history(s, r, s.Store.DBStats, func(db store.DBStats) any {
		memory := s.Memory.Get()
		return statsResponse{
			RowCount:       db.RowCount,
			StorageUsageKB: fixed2(float64(db.StorageBytes) / 1024),
			StorageUsageMB: fixed2(float64(db.StorageBytes) / (1024 * 1024)),
			MemoryUsage: statsMemoryUsage{
				Total: memory.Total, Available: memory.Available, Used: memory.Used,
				UsedPercent: f64(memory.UsedPercent), Free: memory.Free,
			},
			TableSizes: mapRows(db.Tables, func(t store.TableStat) statsTableSize {
				return statsTableSize{
					TableName: t.TableName,
					RowCount:  t.RowCount,
					SizeMB:    fixed2(float64(t.SizeBytes) / (1024 * 1024)),
					SizeKB:    fixed2(float64(t.SizeBytes) / 1024),
				}
			}),
		}
	})
}

func (s *server) summary(r *request) response {
	return history(s, r, s.Store.HostSummary, func(rows store.HostSummaryRows) any { return s.hostSummary(rows) })
}

func (s *server) hostSummary(rows store.HostSummaryRows) hostSummary {
	out := hostSummary{
		CPU: optional(rows.CPU, func(r store.CPURow) cpuCurrent {
			return cpuCurrent{Time: itoa(r.Time), Percent: f64(r.Percent)}
		}),
		Memory:  optional(rows.Memory, s.memRow),
		Network: optional(rows.Network, s.networkRow),
		Load:    optional(rows.Load, s.loadRow),
		Host: optional(rows.Host, func(r store.HostStatusRow) hostInfo {
			return hostInfo{
				Time: itoa(r.Time), UptimeSeconds: r.UptimeSeconds, SwapTotal: r.SwapTotal,
				SwapUsed: r.SwapUsed, SwapFree: r.SwapFree, SwapUsedPercent: f64(r.SwapUsedPercent),
				HumanFriendlyTime: s.humanTime(r.Time),
			}
		}),
	}
	// An empty snapshot is null, like the other keys.
	if len(rows.Disk) > 0 {
		out.Disk = mapRows(rows.Disk, s.diskRow)
	}
	return out
}

// HostSummaryJSON is the /api/summary body without the debug-only fields,
// for push.PayloadBuilder.
func HostSummaryJSON(rows store.HostSummaryRows) any {
	return (&server{}).hostSummary(rows)
}

func (s *server) containersCurrent(r *request) response {
	return history(s, r, s.Store.LatestContainerMetrics, func(rows []store.ContainerMetrics) any {
		return mapRows(rows, func(m store.ContainerMetrics) containerCurrent {
			return containerCurrent{
				ID:      m.ContainerID,
				CPU:     optional(m.CPU, s.cpuRow),
				Memory:  optional(m.Memory, s.memRow),
				Disk:    optional(m.Disk, s.containerDiskRow),
				Network: optional(m.Network, s.containerNetworkRow),
				Status: optional(m.Status, func(r store.ContainerStatusRow) containerStatus {
					return containerStatus{State: r.State, Health: r.HealthStatus, RestartCount: r.RestartCount}
				}),
				Time: itoa(m.LatestTime),
			}
		})
	})
}

func (s *server) pushStatus(*request) response {
	status := s.PushStatus.Snapshot()
	return ok(pushStatusBody{
		LastAttemptAt:       optional(status.LastAttemptAt, formatRFC3339),
		LastSuccessAt:       optional(status.LastSuccessAt, formatRFC3339),
		LastError:           status.LastError,
		LastStatus:          status.LastStatus,
		ConsecutiveFailures: status.ConsecutiveFailures,
	})
}

// formatRFC3339 writes whole seconds in UTC: `2026-10-04T12:00:00Z`.
func formatRFC3339(at time.Time) string {
	return at.UTC().Truncate(time.Second).Format(time.RFC3339)
}

func (s *server) pushPayload(r *request) response {
	payload, err := s.Payload.Build(r.http.Context())
	if err != nil {
		return internalError(errors.New(push.ErrorMessage(err)))
	}
	return ok(pushPayloadBody{Version: s.Config.Version, Payload: payload})
}

func (s *server) containerNetworkRow(r store.ContainerNetworkRow) networkUsage {
	return s.networkRow(r.NetworkRow())
}
