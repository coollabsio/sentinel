package store

// analytics.sqlite holds the traffic time series, apart from metrics.sqlite
// so the minute flush's WAL churn never contends with the 5s metrics
// collector. Three roll-up tiers (_1m/_1h/_1d) share one shape per table
// family (stats, paths, breakdown). FlushWindow writes only 1m; rolling up
// lives in the traffic package and runs through CompactWindow, which moves one
// bucket up atomically.

import (
	"context"
	"database/sql"
	"fmt"
	"math"
	"strings"
)

// The three tiers are identical bar the suffix, so applyTrafficSchema builds
// the nine tables and indexes by substituting {sfx}.
const statsSchema = `CREATE TABLE IF NOT EXISTS traffic_stats_{sfx} (
    bucket          INTEGER NOT NULL,
    app             TEXT    NOT NULL,
    host            TEXT    NOT NULL,
    requests        INTEGER NOT NULL,
    bytes_in        INTEGER NOT NULL,
    bytes_out       INTEGER NOT NULL,
    s2xx            INTEGER NOT NULL,
    s3xx            INTEGER NOT NULL,
    s4xx            INTEGER NOT NULL,
    s5xx            INTEGER NOT NULL,
    latency_tdigest BLOB    NOT NULL,
    uniques_hll     BLOB    NOT NULL,
    PRIMARY KEY (bucket, app, host)
) STRICT;
CREATE INDEX IF NOT EXISTS idx_ts_{sfx}_app_bucket ON traffic_stats_{sfx} (app, bucket);
`

const pathsSchema = `CREATE TABLE IF NOT EXISTS traffic_paths_{sfx} (
    bucket          INTEGER NOT NULL,
    app             TEXT    NOT NULL,
    path            TEXT    NOT NULL,
    requests        INTEGER NOT NULL,
    bytes_out       INTEGER NOT NULL,
    s4xx            INTEGER NOT NULL,
    s5xx            INTEGER NOT NULL,
    latency_tdigest BLOB    NOT NULL,
    PRIMARY KEY (bucket, app, path)
) STRICT;
CREATE INDEX IF NOT EXISTS idx_tp_{sfx}_app_bucket ON traffic_paths_{sfx} (app, bucket);
`

// A breakdown query reads one dimension of one app over a bucket range, so the
// app index is (app, dimension, bucket). Databases from before this index had
// idx_tb_{sfx}_app_bucket on (app, bucket, dimension), which no query needs:
// it is dropped first so the new index can reuse its pages.
const breakdownSchema = `CREATE TABLE IF NOT EXISTS traffic_breakdown_{sfx} (
    bucket    INTEGER NOT NULL,
    app       TEXT    NOT NULL,
    dimension TEXT    NOT NULL,
    value     TEXT    NOT NULL,
    requests  INTEGER NOT NULL,
    bytes_out INTEGER NOT NULL,
    PRIMARY KEY (bucket, app, dimension, value)
) STRICT;
DROP INDEX IF EXISTS idx_tb_{sfx}_app_bucket;
CREATE INDEX IF NOT EXISTS idx_tb_{sfx}_app_dim_bucket ON traffic_breakdown_{sfx} (app, dimension, bucket);
`

// cityCoordsSchema holds the coordinates of city breakdown values, one row per
// city, not tiered.
const cityCoordsSchema = `CREATE TABLE IF NOT EXISTS traffic_city_coords (
    value TEXT PRIMARY KEY,
    lat   REAL NOT NULL,
    lon   REAL NOT NULL
) STRICT;
`

// Tier is a roll-up tier; it maps to the _1m/_1h/_1d table suffix.
type Tier int

const (
	TierM1 Tier = iota
	TierH1
	TierD1
)

var tiers = [3]Tier{TierM1, TierH1, TierD1}

func (t Tier) suffix() string {
	switch t {
	case TierH1:
		return "1h"
	case TierD1:
		return "1d"
	}
	return "1m"
}

func (t Tier) String() string {
	switch t {
	case TierH1:
		return "H1"
	case TierD1:
		return "D1"
	}
	return "M1"
}

func applyTrafficSchema(q querier) error {
	var ddl strings.Builder
	for _, t := range tiers {
		for _, tmpl := range []string{statsSchema, pathsSchema, breakdownSchema} {
			ddl.WriteString(strings.ReplaceAll(tmpl, "{sfx}", t.suffix()))
		}
	}
	ddl.WriteString(cityCoordsSchema)
	if _, err := exec(q, ddl.String()); err != nil {
		return err
	}
	for _, t := range tiers {
		table := "traffic_paths_" + t.suffix()
		migrated := false
		for _, column := range []string{"s4xx", "s5xx"} {
			var exists bool
			err := queryRow(q, fmt.Sprintf("SELECT EXISTS(SELECT 1 FROM pragma_table_info('%s') WHERE name = ?1)", table),
				[]any{column}, &exists)
			if err != nil {
				return err
			}
			if !exists {
				if _, err := exec(q, fmt.Sprintf("ALTER TABLE %s ADD COLUMN %s INTEGER NOT NULL DEFAULT 0", table, column)); err != nil {
					return err
				}
				migrated = true
			}
		}
		if migrated {
			// Old path rows cannot be backfilled: status and path were
			// aggregated independently. New access-log events rebuild this
			// bounded data instead of reporting false zero rates.
			if _, err := exec(q, "DELETE FROM "+table); err != nil {
				return err
			}
		}
	}
	return nil
}

// AppFilter selects the app keys a per-app query reads. A Coolify resource
// with uuid U writes traffic under U and under every key that starts with
// "U-" (Compose services, previews), so ResourceApp selects all of them and
// the caller merges their sketches into one exact result.
type AppFilter struct {
	key      string
	resource bool
}

// ExactApp selects only the key equal to key.
func ExactApp(key string) AppFilter { return AppFilter{key: key} }

// ResourceApp selects the key equal to uuid and every key that starts with
// "uuid-". A key such as "uuidx" (no dash) is not selected.
func ResourceApp(uuid string) AppFilter { return AppFilter{key: uuid, resource: true} }

func (f AppFilter) String() string {
	if f.resource {
		return fmt.Sprintf("Resource(%q)", f.key)
	}
	return fmt.Sprintf("Exact(%q)", f.key)
}

// predicate is the app predicate over ?1..?3 (key, lower bound, upper bound);
// the caller's own parameters start at ?4. The resource form compares a byte
// range: app >= 'uuid-' AND app < 'uuid.' selects exactly the keys that start
// with "uuid-", because '.' is the byte after '-' and the columns use BINARY
// collation. There is no LIKE pattern, so '%', '_' and '\' are literal.
func (f AppFilter) predicate() string {
	if f.resource {
		return "(app = ?1 OR (app >= ?2 AND app < ?3))"
	}
	return "app = ?1"
}

// indexedBy forces the app-leading index for a resource query. Without
// ANALYZE statistics SQLite prefers the primary key's bucket range for the OR,
// which reads every app's rows in the window. With it the plan is a
// MULTI-INDEX OR. An exact key needs no hint.
func (f AppFilter) indexedBy(index string) string {
	if f.resource {
		return " INDEXED BY " + index
	}
	return ""
}

// params are the values of ?1..?3.
func (f AppFilter) params() []any {
	if f.resource {
		return []any{f.key, f.key + "-", f.key + "."}
	}
	return []any{f.key, "", ""}
}

func statsForSQL(tier Tier, f AppFilter) string {
	sfx := tier.suffix()
	return fmt.Sprintf("SELECT %s FROM traffic_stats_%s%s WHERE %s AND bucket >= ?4 AND bucket < ?5 ORDER BY bucket",
		statsCols, sfx, f.indexedBy("idx_ts_"+sfx+"_app_bucket"), f.predicate())
}

func pathsForSQL(tier Tier, f AppFilter) string {
	sfx := tier.suffix()
	return fmt.Sprintf("SELECT %s FROM traffic_paths_%s%s WHERE %s AND bucket >= ?4 AND bucket < ?5 ORDER BY bucket LIMIT ?6",
		pathsCols, sfx, f.indexedBy("idx_tp_"+sfx+"_app_bucket"), f.predicate())
}

func breakdownForSQL(tier Tier, f AppFilter) string {
	sfx := tier.suffix()
	return fmt.Sprintf("SELECT %s FROM traffic_breakdown_%s%s WHERE %s AND bucket >= ?4 AND bucket < ?5 AND dimension = ?6 ORDER BY requests DESC LIMIT ?7",
		breakdownCols, sfx, f.indexedBy("idx_tb_"+sfx+"_app_dim_bucket"), f.predicate())
}

// breakdownTotalsSQL reads several breakdown dimensions over a bucket range
// for the server (f == nil), one key or one resource. The dimensions are
// ?6.. The rows are not sorted, so the plan has no temp B-tree.
func breakdownTotalsSQL(tier Tier, f *AppFilter, dims int) string {
	sfx := tier.suffix()
	indexedBy, app := "", ""
	if f != nil {
		indexedBy = f.indexedBy("idx_tb_" + sfx + "_app_dim_bucket")
		app = f.predicate() + " AND "
	}
	ps := make([]string, dims)
	for i := range ps {
		ps[i] = fmt.Sprintf("?%d", i+6)
	}
	return fmt.Sprintf("SELECT dimension, value, requests, bytes_out FROM traffic_breakdown_%s%s WHERE %sbucket >= ?4 AND bucket < ?5 AND dimension IN (%s)",
		sfx, indexedBy, app, strings.Join(ps, ", "))
}

type StatsRow struct {
	Bucket         int64
	App            string
	Host           string
	Requests       int64
	BytesIn        int64
	BytesOut       int64
	S2xx           int64
	S3xx           int64
	S4xx           int64
	S5xx           int64
	LatencyTDigest []byte
	UniquesHLL     []byte
}

type PathRow struct {
	Bucket         int64
	App            string
	Path           string
	Requests       int64
	BytesOut       int64
	S4xx           int64
	S5xx           int64
	LatencyTDigest []byte
}

type BreakdownRow struct {
	Bucket    int64
	App       string
	Dimension string
	Value     string
	Requests  int64
	BytesOut  int64
}

// BreakdownTotal is the requests and bytes of one breakdown value, summed
// over its rows.
type BreakdownTotal struct {
	Value    string
	Requests int64
	BytesOut int64
}

// CityCoordRow is the coordinates of one city breakdown value.
type CityCoordRow struct {
	Value string
	Lat   float64
	Lon   float64
}

// LatLon is a pair of coordinates.
type LatLon struct {
	Lat float64
	Lon float64
}

// TierRows is one bucket window's rows across the three tables of one tier.
type TierRows struct {
	Stats     []StatsRow
	Paths     []PathRow
	Breakdown []BreakdownRow
}

// Len is the total row count across the three tables.
func (r TierRows) Len() int { return len(r.Stats) + len(r.Paths) + len(r.Breakdown) }

func (r TierRows) IsEmpty() bool { return r.Len() == 0 }

// AnalyticsStore holds the traffic database: one read-write connection that
// serializes the minute flush, compaction and retention, and one read-only
// connection for range queries (the writer itself for an in-memory store).
type AnalyticsStore struct {
	writer *conn
	reader *conn
}

// OpenAnalytics opens (creating and migrating as needed) the traffic database
// at path. A file that cannot be opened is moved aside and replaced with a
// fresh database.
func OpenAnalytics(path string) (*AnalyticsStore, error) {
	return openRecovering(path, "analytics", func(path string) (*AnalyticsStore, error) {
		w, err := openConn(fileDSN(path, ""))
		if err != nil {
			return nil, fmt.Errorf("sqlite: %w", err)
		}
		return newAnalyticsStore(w, path)
	})
}

// OpenAnalyticsInMemory opens an empty in-memory traffic database.
func OpenAnalyticsInMemory() (*AnalyticsStore, error) {
	w, err := openConn(":memory:")
	if err != nil {
		return nil, fmt.Errorf("sqlite: %w", err)
	}
	return newAnalyticsStore(w, "")
}

func newAnalyticsStore(w *conn, path string) (*AnalyticsStore, error) {
	err := pragmas(w.c,
		// A brief checkpoint can hold the writer lock; wait rather than error.
		fmt.Sprintf("busy_timeout = %d", busyTimeoutMs),
		"journal_mode = WAL",
		"synchronous = NORMAL",
		fmt.Sprintf("cache_size = %d", cacheSizeKiB),
		"foreign_keys = ON",
		// The automatic checkpoint stays on: without it each minute flush
		// appends fresh copies of the same pages to the WAL for a whole hour.
		// auto_vacuum must be set before any table exists.
		"auto_vacuum = INCREMENTAL",
	)
	if err == nil {
		err = applyTrafficSchema(w.c)
	}
	if err != nil {
		w.close()
		return nil, fmt.Errorf("sqlite: %w", err)
	}
	s := &AnalyticsStore{writer: w, reader: w}
	if path != "" {
		r, err := openReader(path)
		if err != nil {
			w.close()
			return nil, fmt.Errorf("sqlite: %w", err)
		}
		s.reader = r
	}
	return s, nil
}

// Close closes both connections.
func (s *AnalyticsStore) Close() error { return closeBoth(s.writer, s.reader) }

func (s *AnalyticsStore) withConn(f func(*sql.Conn) error) error   { return s.writer.with(f) }
func (s *AnalyticsStore) withReader(f func(*sql.Conn) error) error { return s.reader.with(f) }

// Checkpoint runs wal_checkpoint(TRUNCATE): it copies the WAL into the
// database file and truncates the -wal file to zero. A concurrent reader can
// make it fall back to a partial checkpoint; the next tick truncates.
func (s *AnalyticsStore) Checkpoint() error {
	return s.withConn(func(c *sql.Conn) error { return checkpointTruncate(c) })
}

// FlushWindow writes one minute window's aggregated rows to the 1m tier.
func (s *AnalyticsStore) FlushWindow(stats []StatsRow, paths []PathRow, breakdown []BreakdownRow) error {
	return s.WriteRows(TierM1, stats, paths, breakdown)
}

// FlushWindowWithCoords is FlushWindow plus the window's city coordinates in
// the same transaction, so a reader never sees a city row before its
// coordinates.
func (s *AnalyticsStore) FlushWindowWithCoords(stats []StatsRow, paths []PathRow, breakdown []BreakdownRow, cityCoords []CityCoordRow) error {
	return s.withConn(func(c *sql.Conn) error {
		return inTx(c, func(tx *sql.Tx) error {
			if err := insertRows(tx, TierM1, stats, paths, breakdown); err != nil {
				return err
			}
			return insertCityCoords(tx, cityCoords)
		})
	})
}

// WriteRows upserts a batch into tier's three tables in one transaction. On
// conflict the counters sum and the sketch blobs are replaced (callers pass
// fully merged sketches).
func (s *AnalyticsStore) WriteRows(tier Tier, stats []StatsRow, paths []PathRow, breakdown []BreakdownRow) error {
	return s.withConn(func(c *sql.Conn) error {
		return inTx(c, func(tx *sql.Tx) error { return insertRows(tx, tier, stats, paths, breakdown) })
	})
}

// RecordCityCoords stores the coordinates of city values; the latest
// coordinates of a value replace older ones.
func (s *AnalyticsStore) RecordCityCoords(rows []CityCoordRow) error {
	if len(rows) == 0 {
		return nil
	}
	return s.withConn(func(c *sql.Conn) error {
		return inTx(c, func(tx *sql.Tx) error { return insertCityCoords(tx, rows) })
	})
}

// cityCoordsChunk is the values per CityCoords query, far below SQLite's
// bound-variable limit.
const cityCoordsChunk = 500

// CityCoords returns the coordinates of each of values that has some.
// "__other__" never has coordinates.
func (s *AnalyticsStore) CityCoords(values []string) (map[string]LatLon, error) {
	var wanted []any
	for _, v := range values {
		if v != "__other__" {
			wanted = append(wanted, v)
		}
	}
	out := make(map[string]LatLon, len(wanted))
	err := s.withReader(func(c *sql.Conn) error {
		for start := 0; start < len(wanted); start += cityCoordsChunk {
			chunk := wanted[start:min(start+cityCoordsChunk, len(wanted))]
			placeholders := strings.TrimSuffix(strings.Repeat("?,", len(chunk)), ",")
			rows, err := collect(c, func(r scanner) (CityCoordRow, error) {
				var v CityCoordRow
				return v, r.Scan(&v.Value, &v.Lat, &v.Lon)
			}, "SELECT value, lat, lon FROM traffic_city_coords WHERE value IN ("+placeholders+")", chunk...)
			if err != nil {
				return err
			}
			for _, r := range rows {
				out[r.Value] = LatLon{Lat: r.Lat, Lon: r.Lon}
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// CompactWindow rolls one coarse bucket [fromBucket, toBucket) up from
// fromTier to toTier in one transaction. merge(finer, coarse) gets the finer
// rows and whatever a previous pass wrote to the coarse bucket, and returns
// the full recomputed coarse rows. The destination window is cleared, the
// merged rows written and the consumed finer rows deleted; a failure rolls
// all of it back, so a retry cannot double-count. An empty finer window does
// nothing and does not call merge. It returns the number of rows written.
func (s *AnalyticsStore) CompactWindow(fromTier, toTier Tier, fromBucket, toBucket int64, merge func(finer, coarse TierRows) TierRows) (int, error) {
	written := 0
	err := s.withConn(func(c *sql.Conn) error {
		return inTx(c, func(tx *sql.Tx) error {
			finer, err := selectTierRows(tx, fromTier, fromBucket, toBucket)
			if err != nil || finer.IsEmpty() {
				return err
			}
			coarse, err := selectTierRows(tx, toTier, fromBucket, toBucket)
			if err != nil {
				return err
			}
			merged := merge(finer, coarse)
			for _, table := range trafficTables {
				if err := deleteRange(tx, table, toTier, fromBucket, toBucket); err != nil {
					return err
				}
			}
			if err := insertRows(tx, toTier, merged.Stats, merged.Paths, merged.Breakdown); err != nil {
				return err
			}
			for _, table := range trafficTables {
				if err := deleteRange(tx, table, fromTier, fromBucket, toBucket); err != nil {
					return err
				}
			}
			written = merged.Len()
			return nil
		})
	})
	return written, err
}

var trafficTables = [3]string{"traffic_stats", "traffic_paths", "traffic_breakdown"}

func selectTierRows(q querier, tier Tier, from, to int64) (TierRows, error) {
	var r TierRows
	var err error
	if r.Stats, err = selectStats(q, tier, from, to); err != nil {
		return r, err
	}
	if r.Paths, err = selectPaths(q, tier, from, to); err != nil {
		return r, err
	}
	r.Breakdown, err = selectBreakdown(q, tier, from, to)
	return r, err
}

// DistinctBucketsBefore returns every distinct bucket of tier (stats, paths
// and breakdown) before cutoff, ascending.
func (s *AnalyticsStore) DistinctBucketsBefore(tier Tier, cutoff int64) ([]int64, error) {
	sfx := tier.suffix()
	return analyticsRead(s, func(r scanner) (int64, error) {
		var b int64
		return b, r.Scan(&b)
	}, fmt.Sprintf(`SELECT bucket FROM traffic_stats_%[1]s     WHERE bucket < ?1
                 UNION
                 SELECT bucket FROM traffic_paths_%[1]s     WHERE bucket < ?1
                 UNION
                 SELECT bucket FROM traffic_breakdown_%[1]s WHERE bucket < ?1
                 ORDER BY 1`, sfx), cutoff)
}

func analyticsRead[T any](s *AnalyticsStore, scan func(scanner) (T, error), query string, args ...any) ([]T, error) {
	var out []T
	err := s.withReader(func(c *sql.Conn) error {
		var err error
		out, err = collect(c, scan, query, args...)
		return err
	})
	return out, err
}

// StatsRange returns the stats rows of exactly one app key.
func (s *AnalyticsStore) StatsRange(tier Tier, app string, from, to int64) ([]StatsRow, error) {
	return s.StatsFor(tier, ExactApp(app), from, to)
}

// PathsRange returns the path rows of exactly one app key.
func (s *AnalyticsStore) PathsRange(tier Tier, app string, from, to int64, limit int) ([]PathRow, error) {
	return s.PathsFor(tier, ExactApp(app), from, to, limit)
}

// BreakdownRange returns the breakdown rows of exactly one app key.
func (s *AnalyticsStore) BreakdownRange(tier Tier, app, dim string, from, to int64, limit int) ([]BreakdownRow, error) {
	return s.BreakdownFor(tier, ExactApp(app), dim, from, to, limit)
}

// StatsFor returns tier's stats rows in [from, to) of every app key f
// selects, ordered by bucket. Rows keep their real app key.
func (s *AnalyticsStore) StatsFor(tier Tier, f AppFilter, from, to int64) ([]StatsRow, error) {
	return analyticsRead(s, scanStats, statsForSQL(tier, f), append(f.params(), from, to)...)
}

// PathsFor returns tier's path rows in [from, to) of every app key f selects,
// ordered by bucket, at most limit rows.
func (s *AnalyticsStore) PathsFor(tier Tier, f AppFilter, from, to int64, limit int) ([]PathRow, error) {
	return analyticsRead(s, scanPath, pathsForSQL(tier, f), append(f.params(), from, to, int64(limit))...)
}

// BreakdownFor returns tier's breakdown rows of dim in [from, to) of every
// app key f selects, busiest first, at most limit rows.
func (s *AnalyticsStore) BreakdownFor(tier Tier, f AppFilter, dim string, from, to int64, limit int) ([]BreakdownRow, error) {
	return analyticsRead(s, scanBreakdown, breakdownForSQL(tier, f), append(f.params(), from, to, dim, int64(limit))...)
}

// BreakdownTotals sums each value of each of dims in tier over [from, to),
// keyed by dimension, for the app keys f selects (nil: every app), in one
// read. limit caps the distinct values of each dimension separately: at the
// cap, rows of a new value are dropped, while the values already kept are
// still summed over all their rows. Sums saturate.
func (s *AnalyticsStore) BreakdownTotals(tier Tier, f *AppFilter, dims []string, from, to int64, limit int) (map[string][]BreakdownTotal, error) {
	args := []any{"", "", ""}
	if f != nil {
		args = f.params()
	}
	args = append(args, from, to)
	for _, d := range dims {
		args = append(args, d)
	}
	type acc struct{ requests, bytesOut int64 }
	groups := map[string]map[string]*acc{}
	err := s.withReader(func(c *sql.Conn) error {
		rows, err := c.QueryContext(context.Background(), breakdownTotalsSQL(tier, f, len(dims)), args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var dim, value string
			var requests, bytesOut int64
			if err := rows.Scan(&dim, &value, &requests, &bytesOut); err != nil {
				return err
			}
			group := groups[dim]
			if group == nil {
				group = map[string]*acc{}
				groups[dim] = group
			}
			if a := group[value]; a != nil {
				a.requests = saturatingAdd(a.requests, requests)
				a.bytesOut = saturatingAdd(a.bytesOut, bytesOut)
			} else if len(group) < limit {
				group[value] = &acc{requests, bytesOut}
			}
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	out := make(map[string][]BreakdownTotal, len(groups))
	for dim, values := range groups {
		totals := make([]BreakdownTotal, 0, len(values))
		for value, a := range values {
			totals = append(totals, BreakdownTotal{Value: value, Requests: a.requests, BytesOut: a.bytesOut})
		}
		out[dim] = totals
	}
	return out, nil
}

// StatsRowsBetween returns every tier stats row in [from, to), across all
// apps.
func (s *AnalyticsStore) StatsRowsBetween(tier Tier, from, to int64) ([]StatsRow, error) {
	var out []StatsRow
	err := s.withReader(func(c *sql.Conn) error {
		var err error
		out, err = selectStats(c, tier, from, to)
		return err
	})
	return out, err
}

// PathsRowsBetween returns every tier path row in [from, to), across all apps.
func (s *AnalyticsStore) PathsRowsBetween(tier Tier, from, to int64) ([]PathRow, error) {
	var out []PathRow
	err := s.withReader(func(c *sql.Conn) error {
		var err error
		out, err = selectPaths(c, tier, from, to)
		return err
	})
	return out, err
}

// BreakdownRowsBetween returns every tier breakdown row in [from, to), across
// all apps and dimensions.
func (s *AnalyticsStore) BreakdownRowsBetween(tier Tier, from, to int64) ([]BreakdownRow, error) {
	var out []BreakdownRow
	err := s.withReader(func(c *sql.Conn) error {
		var err error
		out, err = selectBreakdown(c, tier, from, to)
		return err
	})
	return out, err
}

// BreakdownDimRowsBetween returns tier's breakdown rows of dim in [from, to)
// across all apps, busiest first, at most limit rows.
func (s *AnalyticsStore) BreakdownDimRowsBetween(tier Tier, dim string, from, to int64, limit int) ([]BreakdownRow, error) {
	return analyticsRead(s, scanBreakdown, fmt.Sprintf(
		"SELECT %s FROM traffic_breakdown_%s WHERE bucket >= ?1 AND bucket < ?2 AND dimension = ?3 ORDER BY requests DESC LIMIT ?4",
		breakdownCols, tier.suffix()), from, to, dim, int64(limit))
}

// DeleteBefore deletes every tier row (stats, paths, breakdown) older than
// cutoff and returns the number of rows deleted.
func (s *AnalyticsStore) DeleteBefore(tier Tier, cutoff int64) (int, error) {
	total := 0
	for _, table := range trafficTables {
		var n int64
		err := s.withConn(func(c *sql.Conn) error {
			var err error
			n, err = exec(c, fmt.Sprintf("DELETE FROM %s_%s WHERE bucket < ?1", table, tier.suffix()), cutoff)
			return err
		})
		if err != nil {
			return total, err
		}
		total += int(n)
	}
	return total, nil
}

// DeleteBreakdownValues deletes, in every tier and in one transaction, each
// dimension row whose value keep rejects, and returns the number deleted.
func (s *AnalyticsStore) DeleteBreakdownValues(dimension string, keep func(string) bool) (int, error) {
	total := 0
	err := s.withConn(func(c *sql.Conn) error {
		return inTx(c, func(tx *sql.Tx) error {
			for _, t := range tiers {
				table := "traffic_breakdown_" + t.suffix()
				values, err := collect(tx, func(r scanner) (string, error) {
					var v string
					return v, r.Scan(&v)
				}, fmt.Sprintf("SELECT DISTINCT value FROM %s WHERE dimension = ?1", table), dimension)
				if err != nil {
					return err
				}
				for _, v := range values {
					if keep(v) {
						continue
					}
					n, err := exec(tx, fmt.Sprintf("DELETE FROM %s WHERE dimension = ?1 AND value = ?2", table), dimension, v)
					if err != nil {
						return err
					}
					total += int(n)
				}
			}
			return nil
		})
	})
	return total, err
}

// Retention applies the per-tier retention windows, deleting everything older
// than now minus the window in each tier, then the city coordinates no city
// row in any tier uses. It returns the number of rows deleted. The cutoffs
// saturate, so a huge window deletes nothing instead of wrapping around.
func (s *AnalyticsStore) Retention(now int64, m1Hours, h1Days, d1Days uint32) (int, error) {
	const hourMs = 3_600_000
	total := 0
	for _, w := range []struct {
		tier   Tier
		window int64
	}{
		{TierM1, int64(m1Hours) * hourMs},
		{TierH1, int64(h1Days) * dayMs},
		{TierD1, int64(d1Days) * dayMs},
	} {
		n, err := s.DeleteBefore(w.tier, saturatingSub(now, w.window))
		if err != nil {
			return total, err
		}
		total += n
	}
	var pruned int64
	err := s.withConn(func(c *sql.Conn) error {
		var err error
		pruned, err = exec(c, `DELETE FROM traffic_city_coords WHERE value NOT IN (
                     SELECT value FROM traffic_breakdown_1m WHERE dimension = 'city'
                     UNION SELECT value FROM traffic_breakdown_1h WHERE dimension = 'city'
                     UNION SELECT value FROM traffic_breakdown_1d WHERE dimension = 'city'
                 )`)
		return err
	})
	return total + int(pruned), err
}

// Apps returns the distinct app keys with traffic in any tier, sorted.
// Compaction deletes the 1m rows it consumes, so 1m alone would hide an app
// idle for longer than an hour.
func (s *AnalyticsStore) Apps() ([]string, error) {
	return analyticsRead(s, func(r scanner) (string, error) {
		var v string
		return v, r.Scan(&v)
	}, `SELECT DISTINCT app FROM traffic_stats_1m
                 UNION SELECT DISTINCT app FROM traffic_stats_1h
                 UNION SELECT DISTINCT app FROM traffic_stats_1d
                 ORDER BY app`)
}

func insertCityCoords(tx *sql.Tx, rows []CityCoordRow) error {
	if len(rows) == 0 {
		return nil
	}
	st, err := tx.Prepare(`INSERT INTO traffic_city_coords (value, lat, lon) VALUES (?1, ?2, ?3)
         ON CONFLICT(value) DO UPDATE SET lat = excluded.lat, lon = excluded.lon`)
	if err != nil {
		return err
	}
	defer st.Close()
	for _, r := range rows {
		if _, err := st.Exec(r.Value, r.Lat, r.Lon); err != nil {
			return err
		}
	}
	return nil
}

// execEach runs query once per row with the row's arguments.
func execEach[T any](tx *sql.Tx, query string, rows []T, args func(T) []any) error {
	if len(rows) == 0 {
		return nil
	}
	st, err := tx.Prepare(query)
	if err != nil {
		return err
	}
	defer st.Close()
	for _, r := range rows {
		if _, err := st.Exec(args(r)...); err != nil {
			return err
		}
	}
	return nil
}

// insertRows upserts a batch into tier's three tables: on conflict the
// counters sum and the sketch blobs are replaced. Shared by WriteRows and
// CompactWindow so the two cannot drift.
func insertRows(tx *sql.Tx, tier Tier, stats []StatsRow, paths []PathRow, breakdown []BreakdownRow) error {
	sfx := tier.suffix()
	err := execEach(tx, fmt.Sprintf(`INSERT INTO traffic_stats_%s
                (bucket, app, host, requests, bytes_in, bytes_out, s2xx, s3xx, s4xx, s5xx, latency_tdigest, uniques_hll)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
             ON CONFLICT(bucket, app, host) DO UPDATE SET
                requests = requests + excluded.requests,
                bytes_in = bytes_in + excluded.bytes_in,
                bytes_out = bytes_out + excluded.bytes_out,
                s2xx = s2xx + excluded.s2xx,
                s3xx = s3xx + excluded.s3xx,
                s4xx = s4xx + excluded.s4xx,
                s5xx = s5xx + excluded.s5xx,
                latency_tdigest = excluded.latency_tdigest,
                uniques_hll = excluded.uniques_hll`, sfx), stats, func(r StatsRow) []any {
		return []any{r.Bucket, r.App, r.Host, r.Requests, r.BytesIn, r.BytesOut, r.S2xx, r.S3xx, r.S4xx, r.S5xx,
			blob(r.LatencyTDigest), blob(r.UniquesHLL)}
	})
	if err != nil {
		return err
	}
	err = execEach(tx, fmt.Sprintf(`INSERT INTO traffic_paths_%s
                (bucket, app, path, requests, bytes_out, s4xx, s5xx, latency_tdigest)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(bucket, app, path) DO UPDATE SET
                requests = requests + excluded.requests,
                bytes_out = bytes_out + excluded.bytes_out,
                s4xx = s4xx + excluded.s4xx,
                s5xx = s5xx + excluded.s5xx,
                latency_tdigest = excluded.latency_tdigest`, sfx), paths, func(r PathRow) []any {
		return []any{r.Bucket, r.App, r.Path, r.Requests, r.BytesOut, r.S4xx, r.S5xx, blob(r.LatencyTDigest)}
	})
	if err != nil {
		return err
	}
	return execEach(tx, fmt.Sprintf(`INSERT INTO traffic_breakdown_%s
                (bucket, app, dimension, value, requests, bytes_out)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(bucket, app, dimension, value) DO UPDATE SET
                requests = requests + excluded.requests,
                bytes_out = bytes_out + excluded.bytes_out`, sfx), breakdown, func(r BreakdownRow) []any {
		return []any{r.Bucket, r.App, r.Dimension, r.Value, r.Requests, r.BytesOut}
	})
}

const (
	statsCols     = "bucket, app, host, requests, bytes_in, bytes_out, s2xx, s3xx, s4xx, s5xx, latency_tdigest, uniques_hll"
	pathsCols     = "bucket, app, path, requests, bytes_out, s4xx, s5xx, latency_tdigest"
	breakdownCols = "bucket, app, dimension, value, requests, bytes_out"
)

func scanStats(r scanner) (StatsRow, error) {
	var v StatsRow
	return v, r.Scan(&v.Bucket, &v.App, &v.Host, &v.Requests, &v.BytesIn, &v.BytesOut,
		&v.S2xx, &v.S3xx, &v.S4xx, &v.S5xx, &v.LatencyTDigest, &v.UniquesHLL)
}

func scanPath(r scanner) (PathRow, error) {
	var v PathRow
	return v, r.Scan(&v.Bucket, &v.App, &v.Path, &v.Requests, &v.BytesOut, &v.S4xx, &v.S5xx, &v.LatencyTDigest)
}

func scanBreakdown(r scanner) (BreakdownRow, error) {
	var v BreakdownRow
	return v, r.Scan(&v.Bucket, &v.App, &v.Dimension, &v.Value, &v.Requests, &v.BytesOut)
}

func selectStats(q querier, tier Tier, from, to int64) ([]StatsRow, error) {
	return collect(q, scanStats, fmt.Sprintf("SELECT %s FROM traffic_stats_%s WHERE bucket >= ?1 AND bucket < ?2 ORDER BY bucket",
		statsCols, tier.suffix()), from, to)
}

func selectPaths(q querier, tier Tier, from, to int64) ([]PathRow, error) {
	return collect(q, scanPath, fmt.Sprintf("SELECT %s FROM traffic_paths_%s WHERE bucket >= ?1 AND bucket < ?2 ORDER BY bucket",
		pathsCols, tier.suffix()), from, to)
}

func selectBreakdown(q querier, tier Tier, from, to int64) ([]BreakdownRow, error) {
	return collect(q, scanBreakdown, fmt.Sprintf("SELECT %s FROM traffic_breakdown_%s WHERE bucket >= ?1 AND bucket < ?2 ORDER BY bucket",
		breakdownCols, tier.suffix()), from, to)
}

// deleteRange deletes tier's rows of table in [from, to). CompactWindow must
// delete exactly the rows it consumed: a bucket still queued for a later pass
// would otherwise be dropped un-compacted.
func deleteRange(tx *sql.Tx, table string, tier Tier, from, to int64) error {
	_, err := exec(tx, fmt.Sprintf("DELETE FROM %s_%s WHERE bucket >= ?1 AND bucket < ?2", table, tier.suffix()), from, to)
	return err
}

func saturatingAdd(a, b int64) int64 {
	s := a + b
	if (b > 0 && s < a) || (b < 0 && s > a) {
		if b > 0 {
			return math.MaxInt64
		}
		return math.MinInt64
	}
	return s
}
