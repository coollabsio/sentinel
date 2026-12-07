package store

import (
	"database/sql"
	"fmt"
	"slices"
	"sort"
	"strings"
)

type CPURow struct {
	Time    int64
	Percent float64
}

type MemRow struct {
	Time        int64
	Total       uint64
	Available   uint64
	Used        uint64
	UsedPercent float64
	Free        uint64
}

type ContainerSample struct {
	ContainerID    string
	CPUPercent     float64
	MemTotal       uint64
	MemAvailable   uint64
	MemUsed        uint64
	MemUsedPercent float64
	MemFree        uint64
}

// DiskRow is server filesystem usage, one row per real mountpoint per cycle.
type DiskRow struct {
	Time        int64
	Mount       string
	Total       uint64
	Used        uint64
	Available   uint64
	UsedPercent float64
}

// DiskSample is collector input for one mountpoint (time is stamped once per
// cycle).
type DiskSample struct {
	Mount       string
	Total       uint64
	Used        uint64
	Available   uint64
	UsedPercent float64
}

// ContainerDiskRow is per-container storage: the Docker writable-layer size
// and the summed volume/bind sizes.
type ContainerDiskRow struct {
	Time          int64
	ContainerID   string
	WritableLayer uint64
	VolumesTotal  uint64
}

// ContainerDiskSample is collector input for one container.
type ContainerDiskSample struct {
	ContainerID   string
	WritableLayer uint64
	VolumesTotal  uint64
}

// NetworkRow is host network throughput for one cycle, as a rate (bytes/sec).
// It is a gauge, so the mean-based downsampler collapses aged rows correctly.
type NetworkRow struct {
	Time          int64
	RxBytesPerSec float64
	TxBytesPerSec float64
}

// LoadRow is the host load average (1 / 5 / 15 minute).
type LoadRow struct {
	Time   int64
	Load1  float64
	Load5  float64
	Load15 float64
}

// ContainerNetworkRow is one container's network rate for one cycle.
type ContainerNetworkRow struct {
	Time          int64
	ContainerID   string
	RxBytesPerSec float64
	TxBytesPerSec float64
}

// NetworkRow drops the container id.
func (r ContainerNetworkRow) NetworkRow() NetworkRow {
	return NetworkRow{Time: r.Time, RxBytesPerSec: r.RxBytesPerSec, TxBytesPerSec: r.TxBytesPerSec}
}

// ContainerNetworkSample is collector input for one container's network rate.
type ContainerNetworkSample struct {
	ContainerID   string
	RxBytesPerSec float64
	TxBytesPerSec float64
}

// ContainerStatusRow is the latest status of one container: Docker state plus
// health and restart count from inspect. Current-only, keyed on the display
// name.
type ContainerStatusRow struct {
	ContainerID  string
	State        string
	HealthStatus string
	RestartCount uint64
	Time         int64
}

// ContainerStatusSample is collector input for one container's status.
type ContainerStatusSample struct {
	ContainerID  string
	State        string
	HealthStatus string
	RestartCount uint64
}

// HostStatusRow is the singleton host status: current-only uptime and swap.
type HostStatusRow struct {
	UptimeSeconds   uint64
	SwapTotal       uint64
	SwapUsed        uint64
	SwapFree        uint64
	SwapUsedPercent float64
	Time            int64
}

// HostSummaryRows holds the latest host rows for /api/summary. A nil field
// means its table holds no rows; Disk is empty for an empty snapshot.
type HostSummaryRows struct {
	CPU     *CPURow
	Memory  *MemRow
	Disk    []DiskRow
	Network *NetworkRow
	Load    *LoadRow
	Host    *HostStatusRow
}

// UsageStats is the average, peak and count of one host series over a window.
type UsageStats struct {
	Avg     float64
	Max     float64
	Samples uint64
}

// HostUsageWindow is host CPU percent and memory used percent over a window.
// A field is nil when its table has no rows in the window.
type HostUsageWindow struct {
	CPU    *UsageStats
	Memory *UsageStats
}

// ContainerMetrics is one container's latest sample of each metric. A metric
// with no rows for the container is nil; LatestTime is the newest time across
// the metrics that are present (the status time is a last-seen stamp, not a
// sample, so it does not count).
type ContainerMetrics struct {
	ContainerID string
	CPU         *CPURow
	Memory      *MemRow
	Disk        *ContainerDiskRow
	Network     *ContainerNetworkRow
	Status      *ContainerStatusRow
	LatestTime  int64
}

const (
	cpuCols              = "time, percent"
	memCols              = "time, total, available, used, used_percent, free"
	diskCols             = "time, mount, total, used, available, used_percent"
	containerDiskCols    = "time, container_id, writable_layer, volumes_total"
	networkCols          = "time, rx_bytes_per_sec, tx_bytes_per_sec"
	loadCols             = "time, load1, load5, load15"
	containerNetworkCols = "time, container_id, rx_bytes_per_sec, tx_bytes_per_sec"
	hostStatusCols       = "uptime_seconds, swap_total, swap_used, swap_free, swap_used_percent, time"
)

// historySQL is a history query over cols. With bucketMs > 0, rows are
// averaged per epoch-aligned window and time is the window start; mount and
// container_id stay grouping keys. The columns are the same either way, so the
// row scanners are shared.
func historySQL(cols, table, filter, order string, bucketMs int64) string {
	if bucketMs <= 0 {
		return fmt.Sprintf("SELECT %s FROM %s WHERE %s ORDER BY %s", cols, table, filter, order)
	}
	b := bucketMs
	keys := []string{"1"}
	var sel []string
	for _, col := range strings.Split(cols, ", ") {
		switch {
		case col == "time":
			sel = append(sel, fmt.Sprintf("(time / %d) * %d", b, b))
		case col == "mount" || col == "container_id":
			keys = append(keys, col)
			sel = append(sel, col)
		case slices.Contains(realCols, col):
			sel = append(sel, fmt.Sprintf("AVG(%s)", col))
		default:
			// Rounded like downsampling, so both agree on the same window.
			sel = append(sel, fmt.Sprintf("CAST(ROUND(AVG(%s)) AS INTEGER)", col))
		}
	}
	k := strings.Join(keys, ", ")
	return fmt.Sprintf("SELECT %s FROM %s WHERE %s GROUP BY %s ORDER BY %s", strings.Join(sel, ", "), table, filter, k, k)
}

func (s *Store) InsertCPU(time int64, percent float64) error {
	return s.withConn(func(c *sql.Conn) error {
		_, err := exec(c, "INSERT OR REPLACE INTO cpu_usage (time, percent) VALUES (?1, ?2)", time, percent)
		return err
	})
}

func (s *Store) InsertMemory(row MemRow) error {
	return s.withConn(func(c *sql.Conn) error {
		_, err := exec(c, `INSERT OR REPLACE INTO memory_usage
                 (time, total, available, used, used_percent, free)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)`,
			row.Time, int64(row.Total), int64(row.Available), int64(row.Used), row.UsedPercent, int64(row.Free))
		return err
	})
}

// batch runs insert once per row in one transaction on the writer. An empty
// batch does nothing.
func batch[T any](s *Store, rows []T, stmts []string, args func(T) [][]any) error {
	if len(rows) == 0 {
		return nil
	}
	return s.withConn(func(c *sql.Conn) error {
		return inTx(c, func(tx *sql.Tx) error {
			prepared := make([]*sql.Stmt, len(stmts))
			for i, q := range stmts {
				st, err := tx.Prepare(q)
				if err != nil {
					return err
				}
				defer st.Close()
				prepared[i] = st
			}
			for _, r := range rows {
				for i, a := range args(r) {
					if _, err := prepared[i].Exec(a...); err != nil {
						return err
					}
				}
			}
			return nil
		})
	})
}

// InsertContainerBatch writes one cycle's container CPU and memory rows in a
// single transaction.
func (s *Store) InsertContainerBatch(time int64, rows []ContainerSample) error {
	return batch(s, rows, []string{
		`INSERT OR REPLACE INTO container_cpu_usage
                     (time, container_id, percent) VALUES (?1, ?2, ?3)`,
		`INSERT OR REPLACE INTO container_memory_usage
                     (time, container_id, total, available, used, used_percent, free)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)`,
	}, func(r ContainerSample) [][]any {
		return [][]any{
			{time, r.ContainerID, r.CPUPercent},
			{time, r.ContainerID, int64(r.MemTotal), int64(r.MemAvailable), int64(r.MemUsed), r.MemUsedPercent, int64(r.MemFree)},
		}
	})
}

func scanCPU(r scanner) (CPURow, error) {
	var v CPURow
	return v, r.Scan(&v.Time, &v.Percent)
}

func scanMem(r scanner) (MemRow, error) {
	var v MemRow
	var total, available, used, free int64
	err := r.Scan(&v.Time, &total, &available, &used, &v.UsedPercent, &free)
	v.Total, v.Available, v.Used, v.Free = uint64(total), uint64(available), uint64(used), uint64(free)
	return v, err
}

func scanDisk(r scanner) (DiskRow, error) {
	var v DiskRow
	var total, used, available int64
	err := r.Scan(&v.Time, &v.Mount, &total, &used, &available, &v.UsedPercent)
	v.Total, v.Used, v.Available = uint64(total), uint64(used), uint64(available)
	return v, err
}

func scanContainerDisk(r scanner) (ContainerDiskRow, error) {
	var v ContainerDiskRow
	var writable, volumes int64
	err := r.Scan(&v.Time, &v.ContainerID, &writable, &volumes)
	v.WritableLayer, v.VolumesTotal = uint64(writable), uint64(volumes)
	return v, err
}

func scanNetwork(r scanner) (NetworkRow, error) {
	var v NetworkRow
	return v, r.Scan(&v.Time, &v.RxBytesPerSec, &v.TxBytesPerSec)
}

func scanLoad(r scanner) (LoadRow, error) {
	var v LoadRow
	return v, r.Scan(&v.Time, &v.Load1, &v.Load5, &v.Load15)
}

func scanContainerNetwork(r scanner) (ContainerNetworkRow, error) {
	var v ContainerNetworkRow
	return v, r.Scan(&v.Time, &v.ContainerID, &v.RxBytesPerSec, &v.TxBytesPerSec)
}

func scanContainerStatus(r scanner) (ContainerStatusRow, error) {
	var v ContainerStatusRow
	var restarts int64
	err := r.Scan(&v.ContainerID, &v.State, &v.HealthStatus, &restarts, &v.Time)
	v.RestartCount = uint64(restarts)
	return v, err
}

func scanHostStatus(r scanner) (HostStatusRow, error) {
	var v HostStatusRow
	var uptime, total, used, free int64
	err := r.Scan(&uptime, &total, &used, &free, &v.SwapUsedPercent, &v.Time)
	v.UptimeSeconds, v.SwapTotal, v.SwapUsed, v.SwapFree = uint64(uptime), uint64(total), uint64(used), uint64(free)
	return v, err
}

// readAll runs a query on the reader connection and scans every row.
func readAll[T any](s *Store, scan func(scanner) (T, error), query string, args ...any) ([]T, error) {
	var out []T
	err := s.withReader(func(c *sql.Conn) error {
		var err error
		out, err = collect(c, scan, query, args...)
		return err
	})
	return out, err
}

// readOne runs a one-row query on the reader connection.
func readOne[T any](s *Store, f func(querier) (*T, error)) (*T, error) {
	var out *T
	err := s.withReader(func(c *sql.Conn) error {
		var err error
		out, err = f(c)
		return err
	})
	return out, err
}

const (
	hostRange      = "time >= ?1 AND time <= ?2"
	containerRange = "container_id = ?1 AND time >= ?2 AND time <= ?3"
)

// CPUHistory returns host CPU rows with from <= time <= to, oldest first.
// bucketMs > 0 averages them per window of that width; 0 returns raw rows.
func (s *Store) CPUHistory(from, to, bucketMs int64) ([]CPURow, error) {
	return readAll(s, scanCPU, historySQL(cpuCols, "cpu_usage", hostRange, "time ASC", bucketMs), from, to)
}

// MemoryHistory is CPUHistory for host memory.
func (s *Store) MemoryHistory(from, to, bucketMs int64) ([]MemRow, error) {
	return readAll(s, scanMem, historySQL(memCols, "memory_usage", hostRange, "time ASC", bucketMs), from, to)
}

// ContainerCPUHistory is CPUHistory for one container.
func (s *Store) ContainerCPUHistory(id string, from, to, bucketMs int64) ([]CPURow, error) {
	return readAll(s, scanCPU, historySQL(cpuCols, "container_cpu_usage", containerRange, "time ASC", bucketMs), id, from, to)
}

// ContainerMemoryHistory is MemoryHistory for one container.
func (s *Store) ContainerMemoryHistory(id string, from, to, bucketMs int64) ([]MemRow, error) {
	return readAll(s, scanMem, historySQL(memCols, "container_memory_usage", containerRange, "time ASC", bucketMs), id, from, to)
}

// InsertDiskBatch writes one cycle's server-disk rows, one per mountpoint.
func (s *Store) InsertDiskBatch(time int64, rows []DiskSample) error {
	return batch(s, rows, []string{
		`INSERT OR REPLACE INTO disk_usage
                     (time, mount, total, used, available, used_percent)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)`,
	}, func(r DiskSample) [][]any {
		return [][]any{{time, r.Mount, int64(r.Total), int64(r.Used), int64(r.Available), r.UsedPercent}}
	})
}

// InsertContainerDiskBatch writes one cycle's per-container storage rows.
func (s *Store) InsertContainerDiskBatch(time int64, rows []ContainerDiskSample) error {
	return batch(s, rows, []string{
		`INSERT OR REPLACE INTO container_disk_usage
                     (time, container_id, writable_layer, volumes_total)
                     VALUES (?1, ?2, ?3, ?4)`,
	}, func(r ContainerDiskSample) [][]any {
		return [][]any{{time, r.ContainerID, int64(r.WritableLayer), int64(r.VolumesTotal)}}
	})
}

func (s *Store) InsertNetwork(time int64, rxBytesPerSec, txBytesPerSec float64) error {
	return s.withConn(func(c *sql.Conn) error {
		_, err := exec(c, `INSERT OR REPLACE INTO network_usage (time, rx_bytes_per_sec, tx_bytes_per_sec)
                 VALUES (?1, ?2, ?3)`, time, rxBytesPerSec, txBytesPerSec)
		return err
	})
}

func (s *Store) InsertLoad(time int64, load1, load5, load15 float64) error {
	return s.withConn(func(c *sql.Conn) error {
		_, err := exec(c, `INSERT OR REPLACE INTO load_average (time, load1, load5, load15)
                 VALUES (?1, ?2, ?3, ?4)`, time, load1, load5, load15)
		return err
	})
}

// UpsertHostStatus replaces the singleton host status row.
func (s *Store) UpsertHostStatus(row HostStatusRow) error {
	return s.withConn(func(c *sql.Conn) error {
		_, err := exec(c, `INSERT OR REPLACE INTO host_status
                 (id, uptime_seconds, swap_total, swap_used, swap_free, swap_used_percent, time)
                 VALUES (0, ?1, ?2, ?3, ?4, ?5, ?6)`,
			int64(row.UptimeSeconds), int64(row.SwapTotal), int64(row.SwapUsed), int64(row.SwapFree), row.SwapUsedPercent, row.Time)
		return err
	})
}

func (s *Store) InsertContainerNetworkBatch(time int64, rows []ContainerNetworkSample) error {
	return batch(s, rows, []string{
		`INSERT OR REPLACE INTO container_network_usage
                     (time, container_id, rx_bytes_per_sec, tx_bytes_per_sec)
                     VALUES (?1, ?2, ?3, ?4)`,
	}, func(r ContainerNetworkSample) [][]any {
		return [][]any{{time, r.ContainerID, r.RxBytesPerSec, r.TxBytesPerSec}}
	})
}

// UpsertContainerStatusBatch upserts each container's latest status, keyed on
// its display name.
func (s *Store) UpsertContainerStatusBatch(time int64, rows []ContainerStatusSample) error {
	return batch(s, rows, []string{
		`INSERT OR REPLACE INTO container_status
                     (container_id, state, health_status, restart_count, time)
                     VALUES (?1, ?2, ?3, ?4, ?5)`,
	}, func(r ContainerStatusSample) [][]any {
		return [][]any{{r.ContainerID, r.State, r.HealthStatus, int64(r.RestartCount), time}}
	})
}

// PruneContainerStatus deletes the status rows of containers not in live (the
// display names from the current Docker listing) and returns how many it
// deleted.
func (s *Store) PruneContainerStatus(live []string) (uint64, error) {
	var n uint64
	err := s.withConn(func(c *sql.Conn) error {
		return inTx(c, func(tx *sql.Tx) error {
			ids, err := collect(tx, func(r scanner) (string, error) {
				var id string
				return id, r.Scan(&id)
			}, "SELECT container_id FROM container_status")
			if err != nil {
				return err
			}
			for _, id := range ids {
				if slices.Contains(live, id) {
					continue
				}
				if _, err := exec(tx, "DELETE FROM container_status WHERE container_id = ?1", id); err != nil {
					return err
				}
				n++
			}
			return nil
		})
	})
	return n, err
}

// DiskLatest returns every mount of the most recent disk cycle.
func (s *Store) DiskLatest() ([]DiskRow, error) {
	return readAll(s, scanDisk, latestDiskSQL)
}

// NetworkLatest returns the latest host network row, or nil.
func (s *Store) NetworkLatest() (*NetworkRow, error) {
	return readOne(s, latestNetwork)
}

func (s *Store) NetworkHistory(from, to, bucketMs int64) ([]NetworkRow, error) {
	return readAll(s, scanNetwork, historySQL(networkCols, "network_usage", hostRange, "time ASC", bucketMs), from, to)
}

// LoadLatest returns the latest host load-average row, or nil.
func (s *Store) LoadLatest() (*LoadRow, error) {
	return readOne(s, latestLoad)
}

func (s *Store) LoadHistory(from, to, bucketMs int64) ([]LoadRow, error) {
	return readAll(s, scanLoad, historySQL(loadCols, "load_average", hostRange, "time ASC", bucketMs), from, to)
}

func (s *Store) ContainerNetworkHistory(id string, from, to, bucketMs int64) ([]ContainerNetworkRow, error) {
	return readAll(s, scanContainerNetwork,
		historySQL(containerNetworkCols, "container_network_usage", containerRange, "time ASC", bucketMs), id, from, to)
}

// DiskHistory returns disk rows of mounts (exact mount points); no mounts
// means every mount.
func (s *Store) DiskHistory(from, to, bucketMs int64, mounts []string) ([]DiskRow, error) {
	filter := hostRange
	args := []any{from, to}
	if len(mounts) > 0 {
		placeholders := make([]string, len(mounts))
		for i, m := range mounts {
			placeholders[i] = fmt.Sprintf("?%d", i+3)
			args = append(args, m)
		}
		filter += fmt.Sprintf(" AND mount IN (%s)", strings.Join(placeholders, ", "))
	}
	return readAll(s, scanDisk, historySQL(diskCols, "disk_usage", filter, "time ASC, mount ASC", bucketMs), args...)
}

// ContainerDiskLatest returns every container of the most recent
// container-storage cycle.
func (s *Store) ContainerDiskLatest() ([]ContainerDiskRow, error) {
	return readAll(s, scanContainerDisk, fmt.Sprintf(`SELECT %s FROM container_disk_usage
                 WHERE time = (SELECT MAX(time) FROM container_disk_usage)
                 ORDER BY container_id ASC`, containerDiskCols))
}

// ContainerDiskLatestOne returns the latest storage row of one container, or
// nil.
func (s *Store) ContainerDiskLatestOne(id string) (*ContainerDiskRow, error) {
	return readOne(s, func(q querier) (*ContainerDiskRow, error) {
		return optional(q, scanContainerDisk, fmt.Sprintf(`SELECT %s FROM container_disk_usage
                 WHERE container_id = ?1 ORDER BY time DESC LIMIT 1`, containerDiskCols), id)
	})
}

func (s *Store) ContainerDiskHistory(id string, from, to, bucketMs int64) ([]ContainerDiskRow, error) {
	return readAll(s, scanContainerDisk,
		historySQL(containerDiskCols, "container_disk_usage", containerRange, "time ASC", bucketMs), id, from, to)
}

// HostSummary returns the latest host cpu, memory, disk, network, load and
// host-status rows in one hold of the reader lock, which keeps /api/summary
// cheap under concurrency. Each read is an index tail read or a singleton
// lookup.
func (s *Store) HostSummary() (HostSummaryRows, error) {
	var out HostSummaryRows
	err := s.withReader(func(c *sql.Conn) error {
		var err error
		if out.CPU, err = optional(c, scanCPU, fmt.Sprintf("SELECT %s FROM cpu_usage ORDER BY time DESC LIMIT 1", cpuCols)); err != nil {
			return err
		}
		if out.Memory, err = optional(c, scanMem, fmt.Sprintf("SELECT %s FROM memory_usage ORDER BY time DESC LIMIT 1", memCols)); err != nil {
			return err
		}
		if out.Disk, err = collect(c, scanDisk, latestDiskSQL); err != nil {
			return err
		}
		if out.Network, err = latestNetwork(c); err != nil {
			return err
		}
		if out.Load, err = latestLoad(c); err != nil {
			return err
		}
		out.Host, err = optional(c, scanHostStatus, fmt.Sprintf("SELECT %s FROM host_status WHERE id = 0", hostStatusCols))
		return err
	})
	return out, err
}

// HostUsageWindow returns the average, peak and count of host CPU percent and
// memory used percent over rows with time >= since (millis), in one hold of
// the reader lock.
func (s *Store) HostUsageWindow(since int64) (HostUsageWindow, error) {
	var out HostUsageWindow
	err := s.withReader(func(c *sql.Conn) error {
		stats := func(query string) (*UsageStats, error) {
			var avg, max sql.NullFloat64
			var samples int64
			if err := queryRow(c, query, []any{since}, &avg, &max, &samples); err != nil {
				return nil, err
			}
			if !avg.Valid || !max.Valid || samples <= 0 {
				return nil, nil
			}
			return &UsageStats{Avg: avg.Float64, Max: max.Float64, Samples: uint64(samples)}, nil
		}
		var err error
		if out.CPU, err = stats("SELECT AVG(percent), MAX(percent), COUNT(*) FROM cpu_usage WHERE time >= ?1"); err != nil {
			return err
		}
		out.Memory, err = stats("SELECT AVG(used_percent), MAX(used_percent), COUNT(*) FROM memory_usage WHERE time >= ?1")
		return err
	})
	return out, err
}

// LatestContainerMetrics returns the latest cpu, memory, disk, network and
// status of every container that has recorded any of them, sorted by id. One
// hold of the reader lock covers every query.
func (s *Store) LatestContainerMetrics() ([]ContainerMetrics, error) {
	byID := map[string]*ContainerMetrics{}
	entry := func(id string) *ContainerMetrics {
		m, ok := byID[id]
		if !ok {
			m = &ContainerMetrics{ContainerID: id}
			byID[id] = m
		}
		return m
	}
	err := s.withReader(func(c *sql.Conn) error {
		cpu, err := collect(c, func(r scanner) (ContainerMetrics, error) {
			var v CPURow
			var m ContainerMetrics
			m.CPU = &v
			return m, r.Scan(&m.ContainerID, &v.Time, &v.Percent)
		}, latestPerContainerSQL("container_cpu_usage", "container_id, time, percent"))
		if err != nil {
			return err
		}
		mem, err := collect(c, func(r scanner) (ContainerMetrics, error) {
			var m ContainerMetrics
			var v MemRow
			var total, available, used, free int64
			err := r.Scan(&m.ContainerID, &v.Time, &total, &available, &used, &v.UsedPercent, &free)
			v.Total, v.Available, v.Used, v.Free = uint64(total), uint64(available), uint64(used), uint64(free)
			m.Memory = &v
			return m, err
		}, latestPerContainerSQL("container_memory_usage", "container_id, "+memCols))
		if err != nil {
			return err
		}
		disk, err := collect(c, scanContainerDisk, latestPerContainerSQL("container_disk_usage", containerDiskCols))
		if err != nil {
			return err
		}
		net, err := collect(c, scanContainerNetwork, latestPerContainerSQL("container_network_usage", containerNetworkCols))
		if err != nil {
			return err
		}
		status, err := collect(c, scanContainerStatus, `SELECT container_id, state, health_status, restart_count, time
                     FROM container_status`)
		if err != nil {
			return err
		}
		for _, m := range cpu {
			entry(m.ContainerID).CPU = m.CPU
		}
		for _, m := range mem {
			entry(m.ContainerID).Memory = m.Memory
		}
		for i := range disk {
			entry(disk[i].ContainerID).Disk = &disk[i]
		}
		for i := range net {
			entry(net[i].ContainerID).Network = &net[i]
		}
		for i := range status {
			entry(status[i].ContainerID).Status = &status[i]
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	out := make([]ContainerMetrics, 0, len(byID))
	for _, m := range byID {
		times := []int64{}
		if m.CPU != nil {
			times = append(times, m.CPU.Time)
		}
		if m.Memory != nil {
			times = append(times, m.Memory.Time)
		}
		if m.Disk != nil {
			times = append(times, m.Disk.Time)
		}
		if m.Network != nil {
			times = append(times, m.Network.Time)
		}
		if len(times) > 0 {
			m.LatestTime = slices.Max(times)
		}
		out = append(out, *m)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ContainerID < out[j].ContainerID })
	return out, nil
}

// latestPerContainerSQL selects the newest row per container in table. A
// recursive CTE skips from one distinct id to the next through the
// (container_id, time) key and each id seeks its own MAX(time), so the cost
// scales with the container count, not the row count.
func latestPerContainerSQL(table, cols string) string {
	return fmt.Sprintf(`WITH RECURSIVE ids(id) AS (
             SELECT MIN(container_id) FROM %[1]s
             UNION ALL
             SELECT (SELECT MIN(container_id) FROM %[1]s WHERE container_id > ids.id)
             FROM ids WHERE ids.id IS NOT NULL
         )
         SELECT %[2]s FROM ids JOIN %[1]s
           ON container_id = ids.id
          AND time = (SELECT MAX(time) FROM %[1]s WHERE container_id = ids.id)`, table, cols)
}

var latestDiskSQL = fmt.Sprintf(`SELECT %s FROM disk_usage
         WHERE time = (SELECT MAX(time) FROM disk_usage) ORDER BY mount ASC`, diskCols)

func latestNetwork(q querier) (*NetworkRow, error) {
	return optional(q, scanNetwork, fmt.Sprintf("SELECT %s FROM network_usage ORDER BY time DESC LIMIT 1", networkCols))
}

func latestLoad(q querier) (*LoadRow, error) {
	return optional(q, scanLoad, fmt.Sprintf("SELECT %s FROM load_average ORDER BY time DESC LIMIT 1", loadCols))
}
