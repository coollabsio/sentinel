package store

import (
	"database/sql"
	"math"
	"path/filepath"
	"testing"
)

const maxI64 = int64(math.MaxInt64)
const minI64 = int64(math.MinInt64)

// must returns v, or panics (failing the test) on err.
func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func ok(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func memStore(t *testing.T) *Store {
	t.Helper()
	s := must(OpenInMemory())
	t.Cleanup(func() { s.Close() })
	return s
}

// rawDB opens path with a plain connection, as the Rust tests do with
// rusqlite::Connection::open.
func rawDB(t *testing.T, path string) *sql.DB {
	t.Helper()
	db := must(sql.Open("sqlite", path))
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { db.Close() })
	return db
}

func rawExec(t *testing.T, path, query string, args ...any) {
	t.Helper()
	db := must(sql.Open("sqlite", path))
	defer db.Close()
	if _, err := db.Exec(query, args...); err != nil {
		t.Fatal(err)
	}
}

func tmpPath(t testing.TB, name string) string {
	return filepath.Join(t.TempDir(), name)
}

func approx(a, b, eps float64) bool { return math.Abs(a-b) < eps }
