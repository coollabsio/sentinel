package store

import (
	"database/sql"
	"fmt"
	"slices"
	"strings"
)

// DownsampleAfterMs is the age after which samples are collapsed to
// one-minute averages.
const DownsampleAfterMs int64 = 24 * 60 * 60 * 1_000

// BucketMs is the downsampling bucket width.
const BucketMs int64 = 60_000

// timeIndexedTables have an index that starts with time.
var timeIndexedTables = []string{
	"cpu_usage",
	"memory_usage",
	"disk_usage",
	"container_disk_usage",
	"network_usage",
	"load_average",
}

// perContainerTables are clustered on (container_id, time) with no time index.
var perContainerTables = []string{
	"container_cpu_usage",
	"container_memory_usage",
	"container_network_usage",
}

// realCols are the metric columns stored as REAL. Every other averaged column
// is a byte or count value, rounded back to an integer for STRICT typing.
var realCols = []string{
	"percent",
	"used_percent",
	"rx_bytes_per_sec",
	"tx_bytes_per_sec",
	"load1",
	"load5",
	"load15",
}

// Cleanup deletes rows older than retentionDays, always keeping the 10 most
// recent times of each table, and the status rows of containers not seen since
// the cutoff. It returns the number of rows deleted.
func (s *Store) Cleanup(retentionDays uint32, nowMs int64) (uint64, error) {
	cutoff := nowMs - int64(retentionDays)*86_400_000
	var deleted uint64
	err := s.withConn(func(c *conn) error {
		for _, table := range timeIndexedTables {
			n, err := exec(c, fmt.Sprintf(`DELETE FROM %[1]s WHERE time < ?1 AND time NOT IN
                     (SELECT DISTINCT time FROM %[1]s ORDER BY time DESC LIMIT 10)`, table), cutoff)
			if err != nil {
				return err
			}
			deleted += uint64(n)
		}
		for _, table := range perContainerTables {
			// Fewer than 10 distinct times: every row is protected.
			tenth, err := tenthNewestTime(c, table)
			if err != nil {
				return err
			}
			if tenth == nil {
				continue
			}
			n, err := exec(c, fmt.Sprintf("DELETE FROM %s WHERE %s AND time < ?1", table, inContainerIDs(table)), min(cutoff, *tenth))
			if err != nil {
				return err
			}
			deleted += uint64(n)
		}
		// container_status holds one last-seen row per container; a container
		// not seen since the cutoff is gone.
		n, err := exec(c, "DELETE FROM container_status WHERE time < ?1", cutoff)
		deleted += uint64(n)
		return err
	})
	return deleted, err
}

// ReleaseFreePages gives the pages freed by Cleanup and Downsample back to
// the file system and returns how many it released.
func (s *Store) ReleaseFreePages() (uint64, error) {
	var free int64
	err := s.withConn(func(c *conn) error {
		if err := queryRow(c, "PRAGMA freelist_count", nil, &free); err != nil {
			return err
		}
		// Each step frees one page, so step until done. The file shrinks at
		// the checkpoint.
		if _, err := collect(c, func(r scanner) (struct{}, error) { return struct{}{}, nil }, "PRAGMA incremental_vacuum"); err != nil {
			return err
		}
		return checkpointTruncate(c)
	})
	return uint64(free), err
}

// Downsample collapses samples older than DownsampleAfterMs into one-minute
// averages and returns the number of raw rows it collapsed.
func (s *Store) Downsample(nowMs int64) (uint64, error) {
	// Snap the cutoff down to a bucket boundary so no bucket straddles it: a
	// later pass would otherwise collapse the rest of that bucket to the same
	// key and INSERT OR REPLACE over the first half.
	cutoff := nowMs - DownsampleAfterMs
	cutoff -= remEuclid(cutoff, BucketMs)
	var collapsed uint64
	err := s.withConn(func(c *conn) error {
		return c.tx(func(tx *conn) error {
			var lower sql.NullInt64
			err := queryRow(tx, "SELECT value FROM sentinel_meta WHERE key = 'downsample_cutoff'", nil, &lower)
			if err != nil && err != sql.ErrNoRows {
				return err
			}
			lowerPredicate := "1 = 1"
			if lower.Valid {
				lowerPredicate = fmt.Sprintf("time >= %d", lower.Int64)
			}
			for _, b := range []struct {
				table, entity string
				cols          []string
			}{
				{"cpu_usage", "", []string{"percent"}},
				{"memory_usage", "", []string{"total", "available", "used", "used_percent", "free"}},
				{"container_cpu_usage", "container_id", []string{"percent"}},
				{"container_memory_usage", "container_id", []string{"total", "available", "used", "used_percent", "free"}},
				{"disk_usage", "mount", []string{"total", "used", "available", "used_percent"}},
				{"container_disk_usage", "container_id", []string{"writable_layer", "volumes_total"}},
				// Network is a rate, so a per-minute mean is the right aged value.
				{"network_usage", "", []string{"rx_bytes_per_sec", "tx_bytes_per_sec"}},
				{"load_average", "", []string{"load1", "load5", "load15"}},
				{"container_network_usage", "container_id", []string{"rx_bytes_per_sec", "tx_bytes_per_sec"}},
			} {
				n, err := bucketTable(tx, b.table, b.entity, b.cols, lowerPredicate, cutoff)
				if err != nil {
					return err
				}
				collapsed += uint64(n)
			}
			_, err = exec(tx, `INSERT INTO sentinel_meta (key, value) VALUES ('downsample_cutoff', ?1)
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value`, cutoff)
			return err
		})
	})
	return collapsed, err
}

func remEuclid(a, b int64) int64 {
	r := a % b
	if r < 0 {
		r += b
	}
	return r
}

// tenthNewestTime returns the 10th-newest distinct time in a per-container
// table, or nil when it has fewer. Each of the 10 newest times is in some
// container's 10 newest rows, which the primary key reads directly.
func tenthNewestTime(q querier, table string) (*int64, error) {
	return optional(q, func(r scanner) (int64, error) {
		var t int64
		return t, r.Scan(&t)
	}, fmt.Sprintf(`WITH RECURSIVE ids(id) AS (
             SELECT MIN(container_id) FROM %[1]s
             UNION ALL
             SELECT (SELECT MIN(container_id) FROM %[1]s WHERE container_id > ids.id)
             FROM ids WHERE ids.id IS NOT NULL
         ),
         recent(id, since) AS MATERIALIZED (
             SELECT id, (SELECT MIN(time) FROM (SELECT time FROM %[1]s
                         WHERE container_id = ids.id ORDER BY time DESC LIMIT 10))
             FROM ids WHERE id IS NOT NULL
         )
         SELECT DISTINCT time FROM recent JOIN %[1]s
             ON container_id = recent.id AND time >= recent.since
         ORDER BY time DESC LIMIT 1 OFFSET 9`, table))
}

// inContainerIDs limits a per-container table to its container ids, so a
// time range uses the (container_id, time) primary key once per container.
// A bare time range on these tables, which have no time index, reads the
// whole table. The ids come from the primary key, one seek per container.
func inContainerIDs(table string) string {
	return fmt.Sprintf(`container_id IN (WITH RECURSIVE ids(id) AS (
             SELECT MIN(container_id) FROM %[1]s
             UNION ALL
             SELECT (SELECT MIN(container_id) FROM %[1]s WHERE container_id > ids.id)
             FROM ids WHERE ids.id IS NOT NULL
         ) SELECT id FROM ids WHERE id IS NOT NULL)`, table)
}

// bucketTable rewrites every row of table older than cutoff (and at or after
// the previous cutoff) as one row per minute bucket, keyed on (bucket, entity)
// when entity is set, each column replaced by its bucket mean. It returns the
// number of raw rows it replaced.
func bucketTable(tx querier, table, entity string, cols []string, lowerPredicate string, cutoff int64) (int64, error) {
	colList := strings.Join(cols, ", ")
	if slices.Contains(perContainerTables, table) {
		lowerPredicate = inContainerIDs(table) + " AND " + lowerPredicate
	}
	var create, insert string
	if entity == "" {
		create = fmt.Sprintf(`CREATE TEMP TABLE _ds AS
         SELECT (time / %[1]d) * %[1]d AS time, %[2]s
         FROM %[3]s WHERE %[4]s AND time < %[5]d
         GROUP BY time / %[1]d`, BucketMs, avgList(cols), table, lowerPredicate, cutoff)
		insert = fmt.Sprintf(`INSERT OR REPLACE INTO %[1]s (time, %[2]s) SELECT time, %[2]s FROM _ds;
         DROP TABLE _ds;`, table, colList)
	} else {
		// Entity first: the rows come out in the container tables' primary
		// key order, so the insert appends instead of seeking.
		create = fmt.Sprintf(`CREATE TEMP TABLE _ds AS
         SELECT (time / %[1]d) * %[1]d AS time, %[6]s, %[2]s
         FROM %[3]s WHERE %[4]s AND time < %[5]d
         GROUP BY %[6]s, time / %[1]d`, BucketMs, avgList(cols), table, lowerPredicate, cutoff, entity)
		insert = fmt.Sprintf(`INSERT OR REPLACE INTO %[1]s (time, %[3]s, %[2]s)
         SELECT time, %[3]s, %[2]s FROM _ds;
         DROP TABLE _ds;`, table, colList, entity)
	}
	if _, err := exec(tx, create); err != nil {
		return 0, err
	}
	raw, err := exec(tx, fmt.Sprintf("DELETE FROM %s WHERE %s AND time < %d", table, lowerPredicate, cutoff))
	if err != nil {
		return 0, err
	}
	if _, err := exec(tx, insert); err != nil {
		return 0, err
	}
	return raw, nil
}

// avgList averages each column; REAL columns keep two decimals, the others
// are rounded to integers.
func avgList(cols []string) string {
	out := make([]string, len(cols))
	for i, c := range cols {
		if slices.Contains(realCols, c) {
			out[i] = fmt.Sprintf("ROUND(AVG(%[1]s), 2) AS %[1]s", c)
		} else {
			out[i] = fmt.Sprintf("CAST(ROUND(AVG(%[1]s)) AS INTEGER) AS %[1]s", c)
		}
	}
	return strings.Join(out, ", ")
}
