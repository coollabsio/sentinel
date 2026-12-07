package store

import (
	"database/sql"
	"fmt"
)

type TableStat struct {
	TableName string
	RowCount  int64
	SizeBytes int64
}

type DBStats struct {
	RowCount     int64
	StorageBytes int64
	Tables       []TableStat
}

// tableSizes pairs each reported table with an expression that sums the byte
// length of every column in a row.
var tableSizes = [6][2]string{
	{"cpu_usage", "LENGTH(CAST(time AS TEXT)) + LENGTH(CAST(percent AS TEXT))"},
	{"memory_usage", "LENGTH(CAST(time AS TEXT)) + LENGTH(CAST(total AS TEXT)) + " +
		"LENGTH(CAST(available AS TEXT)) + LENGTH(CAST(used AS TEXT)) + " +
		"LENGTH(CAST(used_percent AS TEXT)) + LENGTH(CAST(free AS TEXT))"},
	{"container_cpu_usage", "LENGTH(CAST(time AS TEXT)) + LENGTH(container_id) + LENGTH(CAST(percent AS TEXT))"},
	{"container_memory_usage", "LENGTH(CAST(time AS TEXT)) + LENGTH(container_id) + LENGTH(CAST(total AS TEXT)) + " +
		"LENGTH(CAST(available AS TEXT)) + LENGTH(CAST(used AS TEXT)) + " +
		"LENGTH(CAST(used_percent AS TEXT)) + LENGTH(CAST(free AS TEXT))"},
	{"disk_usage", "LENGTH(CAST(time AS TEXT)) + LENGTH(mount) + LENGTH(CAST(total AS TEXT)) + " +
		"LENGTH(CAST(used AS TEXT)) + LENGTH(CAST(available AS TEXT)) + " +
		"LENGTH(CAST(used_percent AS TEXT))"},
	{"container_disk_usage", "LENGTH(CAST(time AS TEXT)) + LENGTH(container_id) + " +
		"LENGTH(CAST(writable_layer AS TEXT)) + LENGTH(CAST(volumes_total AS TEXT))"},
}

// DBStats returns the row count and column bytes of each metrics table and
// the database file size.
func (s *Store) DBStats() (DBStats, error) {
	var out DBStats
	err := s.withReader(func(c *sql.Conn) error {
		var pageCount, pageSize int64
		if err := queryRow(c, "PRAGMA page_count", nil, &pageCount); err != nil {
			return err
		}
		if err := queryRow(c, "PRAGMA page_size", nil, &pageSize); err != nil {
			return err
		}
		out = DBStats{StorageBytes: pageCount * pageSize, Tables: make([]TableStat, 0, len(tableSizes))}
		for _, t := range tableSizes {
			st := TableStat{TableName: t[0]}
			if err := queryRow(c, fmt.Sprintf("SELECT COUNT(*) FROM %s", t[0]), nil, &st.RowCount); err != nil {
				return err
			}
			if err := queryRow(c, fmt.Sprintf("SELECT COALESCE(SUM(%s), 0) FROM %s", t[1], t[0]), nil, &st.SizeBytes); err != nil {
				return err
			}
			out.RowCount += st.RowCount
			out.Tables = append(out.Tables, st)
		}
		return nil
	})
	return out, err
}
