package store

import (
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strconv"
	"strings"
	"time"
)

// metricsDDL is the typed, STRICT schema. container_logs is absent: the Go
// implementation before the Rust one created and indexed it but never read or
// wrote it.
const metricsDDL = `
CREATE TABLE IF NOT EXISTS cpu_usage (
    time    INTEGER PRIMARY KEY,
    percent REAL NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS memory_usage (
    time         INTEGER PRIMARY KEY,
    total        INTEGER NOT NULL,
    available    INTEGER NOT NULL,
    used         INTEGER NOT NULL,
    used_percent REAL    NOT NULL,
    free         INTEGER NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS disk_usage (
    time         INTEGER NOT NULL,
    mount        TEXT    NOT NULL,
    total        INTEGER NOT NULL,
    used         INTEGER NOT NULL,
    available    INTEGER NOT NULL,
    used_percent REAL    NOT NULL,
    PRIMARY KEY (time, mount)
) STRICT;

CREATE TABLE IF NOT EXISTS network_usage (
    time             INTEGER PRIMARY KEY,
    rx_bytes_per_sec REAL NOT NULL,
    tx_bytes_per_sec REAL NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS load_average (
    time   INTEGER PRIMARY KEY,
    load1  REAL NOT NULL,
    load5  REAL NOT NULL,
    load15 REAL NOT NULL
) STRICT;

-- Current status only (latest snapshot per container), keyed on the display
-- name like every other container series; not a time-series, so no history.
CREATE TABLE IF NOT EXISTS container_status (
    container_id  TEXT PRIMARY KEY,
    state         TEXT    NOT NULL,
    health_status TEXT    NOT NULL,
    restart_count INTEGER NOT NULL,
    time          INTEGER NOT NULL
) STRICT;

-- Singleton host status (id fixed at 0): current-only uptime + swap.
CREATE TABLE IF NOT EXISTS host_status (
    id                INTEGER PRIMARY KEY CHECK (id = 0),
    uptime_seconds    INTEGER NOT NULL,
    swap_total        INTEGER NOT NULL,
    swap_used         INTEGER NOT NULL,
    swap_free         INTEGER NOT NULL,
    swap_used_percent REAL    NOT NULL,
    time              INTEGER NOT NULL
) STRICT;

CREATE INDEX IF NOT EXISTS idx_du_mount_time
    ON disk_usage (mount, time);

CREATE TABLE IF NOT EXISTS sentinel_meta (
    key   TEXT PRIMARY KEY,
    value INTEGER NOT NULL
) STRICT;
`

// containerTable is one per-container time series. It is clustered on
// (container_id, time) (WITHOUT ROWID), so one container's history is a single
// range scan. Only the disk table gets a time index, for its "latest cycle"
// read.
type containerTable struct {
	name    string
	columns string
	ddl     string
	index   string
}

var containerTables = [4]containerTable{
	{
		name:    "container_cpu_usage",
		columns: "time, container_id, percent",
		ddl: `
CREATE TABLE IF NOT EXISTS container_cpu_usage (
    time         INTEGER NOT NULL,
    container_id TEXT    NOT NULL,
    percent      REAL    NOT NULL,
    PRIMARY KEY (container_id, time)
) STRICT, WITHOUT ROWID;
`,
	},
	{
		name:    "container_memory_usage",
		columns: "time, container_id, total, available, used, used_percent, free",
		ddl: `
CREATE TABLE IF NOT EXISTS container_memory_usage (
    time         INTEGER NOT NULL,
    container_id TEXT    NOT NULL,
    total        INTEGER NOT NULL,
    available    INTEGER NOT NULL,
    used         INTEGER NOT NULL,
    used_percent REAL    NOT NULL,
    free         INTEGER NOT NULL,
    PRIMARY KEY (container_id, time)
) STRICT, WITHOUT ROWID;
`,
	},
	{
		name:    "container_disk_usage",
		columns: "time, container_id, writable_layer, volumes_total",
		ddl: `
CREATE TABLE IF NOT EXISTS container_disk_usage (
    time           INTEGER NOT NULL,
    container_id   TEXT    NOT NULL,
    writable_layer INTEGER NOT NULL,
    volumes_total  INTEGER NOT NULL,
    PRIMARY KEY (container_id, time)
) STRICT, WITHOUT ROWID;
`,
		index: "CREATE INDEX IF NOT EXISTS idx_cdu_time ON container_disk_usage (time)",
	},
	{
		name:    "container_network_usage",
		columns: "time, container_id, rx_bytes_per_sec, tx_bytes_per_sec",
		ddl: `
CREATE TABLE IF NOT EXISTS container_network_usage (
    time             INTEGER NOT NULL,
    container_id     TEXT    NOT NULL,
    rx_bytes_per_sec REAL    NOT NULL,
    tx_bytes_per_sec REAL    NOT NULL,
    PRIMARY KEY (container_id, time)
) STRICT, WITHOUT ROWID;
`,
	},
}

func applySchema(q querier) error {
	if _, err := exec(q, metricsDDL); err != nil {
		return err
	}
	for _, t := range containerTables {
		if _, err := exec(q, t.ddl); err != nil {
			return err
		}
		if t.index == "" {
			continue
		}
		// A table left in the old layout by a failed rebuild already has a
		// (time, container_id) key, so a time index would only cost disk.
		wr, err := isWithoutRowid(q, t.name)
		if err != nil {
			return err
		}
		if wr {
			if _, err := exec(q, t.index); err != nil {
				return err
			}
		}
	}
	return nil
}

// clusterContainerTables rebuilds container tables still in the old layout
// (rowid tables keyed on (time, container_id)) in the clustered one. One
// transaction and one WAL checkpoint per table, so the extra disk is about one
// table. An interrupted rebuild rolls back and runs again on the next start.
// It reports whether any table was rebuilt.
func clusterContainerTables(c *sql.Conn) (bool, error) {
	rebuilt := false
	for _, t := range containerTables {
		name := t.name
		exists, err := tableExists(c, name)
		if err != nil {
			return rebuilt, err
		}
		if !exists {
			continue
		}
		wr, err := isWithoutRowid(c, name)
		if err != nil {
			return rebuilt, err
		}
		if wr {
			continue
		}
		start := time.Now()
		err = inTx(c, func(tx *sql.Tx) error {
			if _, err := exec(tx, fmt.Sprintf("ALTER TABLE %s RENAME TO %s_old", name, name)); err != nil {
				return err
			}
			if _, err := exec(tx, t.ddl); err != nil {
				return err
			}
			// No ORDER BY: rowid (insert) order is a sequential read. The
			// time index is built after the copy.
			cols := t.columns
			_, err := exec(tx, fmt.Sprintf(
				"INSERT INTO %s (%s) SELECT %s FROM %s_old;\n             DROP TABLE %s_old;",
				name, cols, cols, name, name))
			if err != nil {
				return err
			}
			if t.index != "" {
				_, err = exec(tx, t.index)
			}
			return err
		})
		if err != nil {
			return rebuilt, err
		}
		if err := checkpointTruncate(c); err != nil {
			return rebuilt, err
		}
		slog.Info("container table clustered on (container_id, time)", "table", name, "elapsed_ms", sinceMs(start))
		rebuilt = true
	}
	return rebuilt, nil
}

func checkpointTruncate(q querier) error {
	var busy, log, checkpointed int64
	return queryRow(q, "PRAGMA wal_checkpoint(TRUNCATE)", nil, &busy, &log, &checkpointed)
}

// enableIncrementalVacuum switches a database created without
// auto_vacuum=INCREMENTAL with one full VACUUM, which also gives back the
// pages freed by the legacy migration and the container table rebuild. It
// reports whether it ran.
func enableIncrementalVacuum(c *sql.Conn) (bool, error) {
	var mode int64
	if err := queryRow(c, "PRAGMA auto_vacuum", nil, &mode); err != nil {
		return false, err
	}
	if mode == 2 {
		return false, nil
	}
	start := time.Now()
	if _, err := exec(c, "PRAGMA auto_vacuum = INCREMENTAL; VACUUM;"); err != nil {
		return false, err
	}
	if err := checkpointTruncate(c); err != nil {
		return false, err
	}
	slog.Info("metrics database compacted, auto_vacuum is now incremental", "elapsed_ms", sinceMs(start))
	return true, nil
}

func isWithoutRowid(q querier, table string) (bool, error) {
	var wr bool
	err := queryRow(q, "SELECT wr FROM pragma_table_list WHERE schema = 'main' AND name = ?1", []any{table}, &wr)
	return wr, err
}

func tableExists(q querier, table string) (bool, error) {
	var exists bool
	err := queryRow(q, "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1)", []any{table}, &exists)
	return exists, err
}

var legacyTables = []string{"cpu_usage", "memory_usage", "container_cpu_usage", "container_memory_usage"}

// legacyColumn is how one column of a legacy (all-VARCHAR) table is parsed.
type legacyColumn int

const (
	legacyInt legacyColumn = iota
	legacyReal
	legacyText // non-empty text
)

// legacyMigration copies one legacy table into its typed table.
type legacyMigration struct {
	table  string
	query  string
	insert string
	kinds  []legacyColumn
}

var legacyMigrations = []legacyMigration{
	{
		table:  "cpu_usage",
		query:  "SELECT time, percent FROM cpu_usage_old",
		insert: "INSERT OR REPLACE INTO cpu_usage (time, percent) VALUES (?1, ?2)",
		kinds:  []legacyColumn{legacyInt, legacyReal},
	},
	{
		table:  "memory_usage",
		query:  "SELECT time, total, available, used, usedPercent, free FROM memory_usage_old",
		insert: "INSERT OR REPLACE INTO memory_usage (time, total, available, used, used_percent, free)\n         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
		kinds:  []legacyColumn{legacyInt, legacyInt, legacyInt, legacyInt, legacyReal, legacyInt},
	},
	{
		table:  "container_cpu_usage",
		query:  "SELECT time, container_id, percent FROM container_cpu_usage_old",
		insert: "INSERT OR REPLACE INTO container_cpu_usage (time, container_id, percent)\n         VALUES (?1, ?2, ?3)",
		kinds:  []legacyColumn{legacyInt, legacyText, legacyReal},
	},
	{
		table:  "container_memory_usage",
		query:  "SELECT time, container_id, total, available, used, usedPercent, free\n         FROM container_memory_usage_old",
		insert: "INSERT OR REPLACE INTO container_memory_usage\n            (time, container_id, total, available, used, used_percent, free)\n         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
		kinds:  []legacyColumn{legacyInt, legacyText, legacyInt, legacyInt, legacyInt, legacyReal, legacyInt},
	},
}

// migrateLegacy migrates a legacy (all-VARCHAR) schema to the typed one and
// reports whether it found one.
//
// Values are parsed in Go, not with SQL CAST: CAST never yields NULL for
// non-NULL text, it takes a leading numeric prefix or 0, so it would turn
// garbage into a fabricated reading. A row with a NULL or unparseable value
// is skipped.
func migrateLegacy(c *sql.Conn) (bool, error) {
	legacy, err := isLegacy(c)
	if err != nil || !legacy {
		return false, err
	}
	slog.Info("legacy metrics schema detected, migrating to typed schema")
	start := time.Now()
	err = inTx(c, func(tx *sql.Tx) error {
		var present []string
		for _, table := range legacyTables {
			exists, err := tableExists(tx, table)
			if err != nil {
				return err
			}
			if exists {
				if _, err := exec(tx, fmt.Sprintf("ALTER TABLE %s RENAME TO %s_old", table, table)); err != nil {
					return err
				}
				present = append(present, table)
			}
		}
		if err := applySchema(tx); err != nil {
			return err
		}
		for _, m := range legacyMigrations {
			if slices.Contains(present, m.table) {
				if err := m.run(tx); err != nil {
					return err
				}
			}
		}
		for _, table := range present {
			if _, err := exec(tx, fmt.Sprintf("DROP TABLE %s_old", table)); err != nil {
				return err
			}
		}
		_, err := exec(tx, "DROP TABLE IF EXISTS container_logs")
		return err
	})
	if err != nil {
		return false, err
	}
	slog.Info("legacy schema migration complete", "elapsed_ms", sinceMs(start))
	return true, nil
}

// run streams the legacy rows and inserts each parseable one. The select and
// the insert touch different tables, so one cursor does not see the other's
// writes.
func (m legacyMigration) run(tx *sql.Tx) error {
	ins, err := tx.Prepare(m.insert)
	if err != nil {
		return err
	}
	defer ins.Close()
	rows, err := tx.Query(m.query)
	if err != nil {
		return err
	}
	defer rows.Close()
	raw := make([]sql.NullString, len(m.kinds))
	dest := make([]any, len(m.kinds))
	for i := range raw {
		dest[i] = &raw[i]
	}
	vals := make([]any, len(m.kinds))
	for rows.Next() {
		if err := rows.Scan(dest...); err != nil {
			return err
		}
		if !parseLegacyRow(m.kinds, raw, vals) {
			continue
		}
		if _, err := ins.Exec(vals...); err != nil {
			return err
		}
	}
	return rows.Err()
}

// parseLegacyRow fills vals from raw and reports whether every value parsed,
// with the rules of Rust's str::trim + str::parse.
func parseLegacyRow(kinds []legacyColumn, raw []sql.NullString, vals []any) bool {
	for i, kind := range kinds {
		if !raw[i].Valid {
			return false
		}
		switch kind {
		case legacyInt:
			v, ok := parseRustInt(strings.TrimSpace(raw[i].String))
			if !ok {
				return false
			}
			vals[i] = v
		case legacyReal:
			v, ok := parseRustFloat(strings.TrimSpace(raw[i].String))
			if !ok {
				return false
			}
			vals[i] = v
		case legacyText:
			if raw[i].String == "" {
				return false
			}
			vals[i] = raw[i].String
		}
	}
	return true
}

// parseRustInt is i64::from_str: an optional sign and decimal digits only.
func parseRustInt(s string) (int64, bool) {
	v, err := strconv.ParseInt(s, 10, 64)
	return v, err == nil
}

// parseRustFloat is f64::from_str: decimal or exponent notation, "inf",
// "infinity" and "nan" in any case, with an optional sign. Go's ParseFloat
// also takes hex floats and '_' separators, which Rust rejects.
func parseRustFloat(s string) (float64, bool) {
	if strings.ContainsAny(s, "_xXpP") {
		return 0, false
	}
	v, err := strconv.ParseFloat(s, 64)
	if err != nil {
		// Rust gives ±inf for an out-of-range literal; Go returns ±Inf with
		// ErrRange, which is the same value.
		var numErr *strconv.NumError
		if errors.As(err, &numErr) && numErr.Err == strconv.ErrRange {
			return v, true
		}
		return 0, false
	}
	return v, true
}

func isLegacy(c *sql.Conn) (bool, error) {
	for _, table := range legacyTables {
		exists, err := tableExists(c, table)
		if err != nil {
			return false, err
		}
		if !exists {
			continue
		}
		// table_info reports the declared type; the legacy schema declares VARCHAR.
		type col struct{ name, ty string }
		cols, err := collect(c, func(r scanner) (col, error) {
			var v col
			return v, r.Scan(&v.name, &v.ty)
		}, fmt.Sprintf("SELECT name, type FROM pragma_table_info('%s')", table))
		if err != nil {
			return false, err
		}
		for _, v := range cols {
			if v.name == "time" && !strings.EqualFold(v.ty, "INTEGER") {
				return true, nil
			}
		}
	}
	return false, nil
}
