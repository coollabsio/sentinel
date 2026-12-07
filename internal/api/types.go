package api

import "github.com/coollabsio/sentinel/internal/serdejson"

// Wire types. Field order is the JSON key order. Floats are serdejson.Float64
// so a whole value keeps its `.0`. A pointer with omitempty is a Rust
// Option with skip_serializing_if; a plain pointer is an Option that writes
// null.

type f64 = serdejson.Float64

// cpuUsage is a history row. `percent` is a string here but a number in
// /api/cpu/current: the wire format is frozen, Coolify parses it as is.
type cpuUsage struct {
	Time              string  `json:"time"`
	Percent           string  `json:"percent"`
	HumanFriendlyTime *string `json:"human_friendly_time,omitempty"`
}

type cpuCurrent struct {
	Time    string `json:"time"`
	Percent f64    `json:"percent"`
}

// memUsage: `usedPercent` is the only camelCase key of the frozen format.
type memUsage struct {
	Time              string  `json:"time"`
	Total             uint64  `json:"total"`
	Available         uint64  `json:"available"`
	Used              uint64  `json:"used"`
	UsedPercent       f64     `json:"usedPercent"`
	Free              uint64  `json:"free"`
	HumanFriendlyTime *string `json:"human_friendly_time,omitempty"`
}

type diskUsage struct {
	Time              string  `json:"time"`
	Mount             string  `json:"mount"`
	Total             uint64  `json:"total"`
	Used              uint64  `json:"used"`
	Available         uint64  `json:"available"`
	UsedPercent       f64     `json:"usedPercent"`
	HumanFriendlyTime *string `json:"human_friendly_time,omitempty"`
}

type containerDiskUsage struct {
	Time              string  `json:"time"`
	WritableLayer     uint64  `json:"writableLayer"`
	VolumesTotal      uint64  `json:"volumesTotal"`
	HumanFriendlyTime *string `json:"human_friendly_time,omitempty"`
}

type pushStatusBody struct {
	LastAttemptAt       *string `json:"last_attempt_at"`
	LastSuccessAt       *string `json:"last_success_at"`
	LastError           *string `json:"last_error"`
	LastStatus          *uint16 `json:"last_status"`
	ConsecutiveFailures uint64  `json:"consecutive_failures"`
}

type pushPayloadBody struct {
	Version string `json:"version"`
	Payload any    `json:"payload"`
}

type statsResponse struct {
	RowCount       int64            `json:"row_count"`
	StorageUsageKB string           `json:"storage_usage_kb"`
	StorageUsageMB string           `json:"storage_usage_mb"`
	MemoryUsage    statsMemoryUsage `json:"memory_usage"`
	TableSizes     []statsTableSize `json:"table_sizes"`
}

type statsMemoryUsage struct {
	Total       uint64 `json:"total"`
	Available   uint64 `json:"available"`
	Used        uint64 `json:"used"`
	UsedPercent f64    `json:"usedPercent"`
	Free        uint64 `json:"free"`
}

type statsTableSize struct {
	TableName string `json:"table_name"`
	RowCount  int64  `json:"row_count"`
	SizeMB    string `json:"size_mb"`
	SizeKB    string `json:"size_kb"`
}

type networkUsage struct {
	Time              string  `json:"time"`
	RxBytesPerSec     f64     `json:"rxBytesPerSec"`
	TxBytesPerSec     f64     `json:"txBytesPerSec"`
	HumanFriendlyTime *string `json:"human_friendly_time,omitempty"`
}

type loadAverage struct {
	Time              string  `json:"time"`
	Load1             f64     `json:"load1"`
	Load5             f64     `json:"load5"`
	Load15            f64     `json:"load15"`
	HumanFriendlyTime *string `json:"human_friendly_time,omitempty"`
}

type hostInfo struct {
	Time              string  `json:"time"`
	UptimeSeconds     uint64  `json:"uptimeSeconds"`
	SwapTotal         uint64  `json:"swapTotal"`
	SwapUsed          uint64  `json:"swapUsed"`
	SwapFree          uint64  `json:"swapFree"`
	SwapUsedPercent   f64     `json:"swapUsedPercent"`
	HumanFriendlyTime *string `json:"human_friendly_time,omitempty"`
}

type containerStatus struct {
	State        string `json:"state"`
	Health       string `json:"health"`
	RestartCount uint64 `json:"restartCount"`
}

// hostSummary is the /api/summary body; a series with no rows is null.
type hostSummary struct {
	CPU     *cpuCurrent   `json:"cpu"`
	Memory  *memUsage     `json:"memory"`
	Disk    []diskUsage   `json:"disk"`
	Network *networkUsage `json:"network"`
	Load    *loadAverage  `json:"load"`
	Host    *hostInfo     `json:"host"`
}

type containerCurrent struct {
	ID      string              `json:"id"`
	CPU     *cpuUsage           `json:"cpu"`
	Memory  *memUsage           `json:"memory"`
	Disk    *containerDiskUsage `json:"disk"`
	Network *networkUsage       `json:"network"`
	Status  *containerStatus    `json:"status"`
	Time    string              `json:"time"`
}

// Traffic analytics: new wire format, snake_case and numeric throughout.

type trafficOverview struct {
	Requests       int64                  `json:"requests"`
	BytesIn        int64                  `json:"bytes_in"`
	BytesOut       int64                  `json:"bytes_out"`
	Status         trafficStatusBreakdown `json:"status"`
	Latency        trafficLatency         `json:"latency"`
	UniqueVisitors uint64                 `json:"unique_visitors"`
}

type trafficStatusBreakdown struct {
	S2xx int64 `json:"s2xx"`
	S3xx int64 `json:"s3xx"`
	S4xx int64 `json:"s4xx"`
	S5xx int64 `json:"s5xx"`
}

type trafficLatency struct {
	P50 f64 `json:"p50"`
	P95 f64 `json:"p95"`
	P99 f64 `json:"p99"`
}

type trafficPath struct {
	Path     string `json:"path"`
	App      string `json:"app"`
	Requests int64  `json:"requests"`
	BytesOut int64  `json:"bytes_out"`
	S4xx     int64  `json:"s4xx"`
	S5xx     int64  `json:"s5xx"`
	P50      f64    `json:"p50"`
	P95      f64    `json:"p95"`
}

// trafficBreakdownEntry: lat/lon appear only on city values with
// coordinates, never as null.
type trafficBreakdownEntry struct {
	Value    string `json:"value"`
	Requests int64  `json:"requests"`
	BytesOut int64  `json:"bytes_out"`
	Lat      *f64   `json:"lat,omitempty"`
	Lon      *f64   `json:"lon,omitempty"`
}

type trafficSeriesBucket struct {
	Bucket         int64  `json:"bucket"`
	Requests       int64  `json:"requests"`
	BytesIn        int64  `json:"bytes_in"`
	BytesOut       int64  `json:"bytes_out"`
	S2xx           int64  `json:"s2xx"`
	S3xx           int64  `json:"s3xx"`
	S4xx           int64  `json:"s4xx"`
	S5xx           int64  `json:"s5xx"`
	UniqueVisitors uint64 `json:"unique_visitors"`
	P95            f64    `json:"p95"`
}

type trafficAttribution struct {
	Attribution *string `json:"attribution"`
}

type trafficDashboard struct {
	Overview    trafficOverview       `json:"overview"`
	Paths       []trafficPath         `json:"paths"`
	Breakdowns  trafficBreakdowns     `json:"breakdowns"`
	Series      []trafficSeriesBucket `json:"series"`
	Attribution *string               `json:"attribution"`
	Apps        *[]trafficAppEntry    `json:"apps,omitempty"`
}

type trafficBreakdowns struct {
	Country   []trafficBreakdownEntry `json:"country"`
	City      []trafficBreakdownEntry `json:"city"`
	Referer   []trafficBreakdownEntry `json:"referer"`
	Browser   []trafficBreakdownEntry `json:"browser"`
	OS        []trafficBreakdownEntry `json:"os"`
	Device    []trafficBreakdownEntry `json:"device"`
	Protocol  []trafficBreakdownEntry `json:"protocol"`
	Cache     []trafficBreakdownEntry `json:"cache"`
	Status    []trafficBreakdownEntry `json:"status"`
	Agent     []trafficBreakdownEntry `json:"agent"`
	IP        []trafficBreakdownEntry `json:"ip"`
	Useragent []trafficBreakdownEntry `json:"useragent"`
}

type trafficAppEntry struct {
	UUID     string          `json:"uuid"`
	Overview trafficOverview `json:"overview"`
}
