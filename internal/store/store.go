// Package store is the SQLite storage of Sentinel: host and container metrics
// (Store, metrics.sqlite), traffic analytics (AnalyticsStore, analytics.sqlite)
// and the control command journal (CommandJournal).
package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite"
)

// cacheSizeKiB is the SQLite page cache of each connection, in KiB (negative
// cache_size). It is heap memory that never shrinks, and each store has two
// connections. A miss reads from the kernel page cache, so a small value costs
// little speed.
const cacheSizeKiB = -2000

// busyTimeoutMs is the busy timeout rusqlite sets on every connection it opens.
const busyTimeoutMs = 5000

// conn is one SQLite connection with the lock that serializes its users, the
// Go form of the Rust Arc<Mutex<rusqlite::Connection>>. Go mutexes are not
// poisoned by a panic, so the Rust Poisoned error has no counterpart.
type conn struct {
	mu sync.Mutex
	db *sql.DB
	c  *sql.Conn
}

func openConn(dsn string) (*conn, error) {
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	c, err := db.Conn(context.Background())
	if err != nil {
		db.Close()
		return nil, err
	}
	return &conn{db: db, c: c}, nil
}

func (c *conn) close() error {
	return errors.Join(c.c.Close(), c.db.Close())
}

// with runs f while holding the connection's lock. SQLite errors get the
// "sqlite: " prefix of the Rust StoreError::Sqlite.
func (c *conn) with(f func(*sql.Conn) error) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := f(c.c); err != nil {
		return fmt.Errorf("sqlite: %w", err)
	}
	return nil
}

// querier is what *sql.Conn and *sql.Tx share, so a helper runs on either.
type querier interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

func exec(q querier, query string, args ...any) (int64, error) {
	res, err := q.ExecContext(context.Background(), query, args...)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

func queryRow(q querier, query string, args []any, dest ...any) error {
	return q.QueryRowContext(context.Background(), query, args...).Scan(dest...)
}

type scanner interface{ Scan(dest ...any) error }

// collect runs query and scans every row with scan.
func collect[T any](q querier, scan func(scanner) (T, error), query string, args ...any) ([]T, error) {
	rows, err := q.QueryContext(context.Background(), query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []T
	for rows.Next() {
		v, err := scan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// optional runs a one-row query; a query with no row gives nil.
func optional[T any](q querier, scan func(scanner) (T, error), query string, args ...any) (*T, error) {
	v, err := scan(q.QueryRowContext(context.Background(), query, args...))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &v, nil
}

// inTx runs f in a deferred transaction on c and commits it, or rolls it back
// when f fails or panics. A panic (e.g. in a CompactWindow merge callback)
// propagates after the rollback, so the connection stays usable where Rust
// would poison the store.
func inTx(c *sql.Conn, f func(*sql.Tx) error) error {
	tx, err := c.BeginTx(context.Background(), nil)
	if err != nil {
		return err
	}
	defer func() {
		if p := recover(); p != nil {
			tx.Rollback()
			panic(p)
		}
	}()
	if err := f(tx); err != nil {
		return errors.Join(err, ignoreDone(tx.Rollback()))
	}
	return tx.Commit()
}

func ignoreDone(err error) error {
	if errors.Is(err, sql.ErrTxDone) {
		return nil
	}
	return err
}

// blob binds b as a BLOB. The driver binds a nil slice as NULL, rusqlite binds
// an empty Vec as an empty BLOB.
func blob(b []byte) []byte {
	if b == nil {
		return []byte{}
	}
	return b
}

func pragmas(c *sql.Conn, stmts ...string) error {
	for _, s := range stmts {
		if _, err := c.ExecContext(context.Background(), "PRAGMA "+s); err != nil {
			return err
		}
	}
	return nil
}

// fileDSN is a SQLite URI for path, so a '?' or '#' in the path stays part of
// the file name.
func fileDSN(path, query string) string {
	r := strings.NewReplacer("%", "%25", "?", "%3f", "#", "%23")
	dsn := "file:" + r.Replace(path)
	if query != "" {
		dsn += "?" + query
	}
	return dsn
}

// openReader opens the read-only connection of a file-backed store.
func openReader(path string) (*conn, error) {
	ro, err := openConn(fileDSN(path, "mode=ro"))
	if err != nil {
		return nil, err
	}
	// A brief checkpoint can hold the DB; wait rather than error.
	err = pragmas(ro.c, fmt.Sprintf("busy_timeout = %d", busyTimeoutMs), fmt.Sprintf("cache_size = %d", cacheSizeKiB))
	if err != nil {
		ro.close()
		return nil, err
	}
	return ro, nil
}

// prepareDir creates the parent directory of path with mode 0750. A bare
// file name has no directory to create.
func prepareDir(path string, chmod bool) error {
	if !strings.Contains(path, string(filepath.Separator)) {
		return nil
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o777); err != nil {
		return err
	}
	if chmod {
		return os.Chmod(dir, 0o750)
	}
	return nil
}

// withExtension is Rust's Path::with_extension.
func withExtension(path, ext string) string {
	dir, base := filepath.Split(path)
	if i := strings.LastIndexByte(base, '.'); i > 0 {
		base = base[:i]
	}
	return dir + base + "." + ext
}

// openRecovering opens a file-backed store with open. When that fails, it
// moves the file (and its WAL) aside to <stem>.legacy-backup.sqlite and opens
// a fresh database: the history is regenerable, a crash loop on the same file
// is not acceptable.
func openRecovering[T any](path, what string, open func(string) (T, error)) (T, error) {
	var zero T
	if err := prepareDir(path, true); err != nil {
		return zero, fmt.Errorf("io: %w", err)
	}
	s, err := open(path)
	if err == nil {
		return s, nil
	}
	slog.Error("failed to open or migrate "+what+" database, starting fresh", "error", err, "path", path)
	if _, statErr := os.Stat(path); statErr == nil {
		backup := withExtension(path, "legacy-backup.sqlite")
		_ = os.Remove(backup)
		_ = os.Remove(backup + "-wal")
		if err := os.Rename(path, backup); err != nil {
			return zero, fmt.Errorf("io: %w", err)
		}
		if _, err := os.Stat(path + "-wal"); err == nil {
			if err := os.Rename(path+"-wal", backup+"-wal"); err != nil {
				return zero, fmt.Errorf("io: %w", err)
			}
		}
		_ = os.Remove(path + "-shm")
	}
	return open(path)
}

// Store holds the metrics database. It has a single read-write connection,
// which serializes all writes (collector inserts, retention, migration), and a
// read-only connection for the API's queries. In WAL mode a reader sees the
// latest committed snapshot without blocking the writer. For an in-memory
// store a second ":memory:" connection would be a distinct empty database, so
// the reader is the writer there.
type Store struct {
	writer *conn
	reader *conn
}

// Open opens (creating, migrating and compacting as needed) the metrics
// database at path. A file that cannot be opened or migrated is moved aside
// and replaced with a fresh database.
func Open(path string) (*Store, error) {
	return openRecovering(path, "metrics", func(path string) (*Store, error) {
		w, err := openConn(fileDSN(path, ""))
		if err != nil {
			return nil, fmt.Errorf("sqlite: %w", err)
		}
		return newStore(w, path)
	})
}

// OpenInMemory opens an empty in-memory metrics database.
func OpenInMemory() (*Store, error) {
	w, err := openConn(":memory:")
	if err != nil {
		return nil, fmt.Errorf("sqlite: %w", err)
	}
	return newStore(w, "")
}

// newStore migrates the writer, then (for a file-backed store, path != "")
// opens the read-only connection. It closes w on failure.
func newStore(w *conn, path string) (*Store, error) {
	if err := initMetricsConn(w.c); err != nil {
		w.close()
		return nil, fmt.Errorf("sqlite: %w", err)
	}
	s := &Store{writer: w, reader: w}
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

func initMetricsConn(c *sql.Conn) error {
	err := pragmas(c,
		fmt.Sprintf("busy_timeout = %d", busyTimeoutMs),
		"journal_mode = WAL",
		"synchronous = NORMAL",
		fmt.Sprintf("cache_size = %d", cacheSizeKiB),
		"foreign_keys = ON",
		// Takes effect only before the first table exists. Older databases
		// switch through the VACUUM in enableIncrementalVacuum.
		"auto_vacuum = INCREMENTAL",
	)
	if err != nil {
		return err
	}
	if _, err := migrateLegacy(c); err != nil {
		return err
	}
	// A failed rebuild (e.g. disk full) rolls back. The old layout still
	// works, so keep the history and retry on the next start instead of
	// failing the open, which would move the whole database aside.
	if _, err := clusterContainerTables(c); err != nil {
		slog.Warn("container table rebuild failed, keeping the old layout", "error", err)
	}
	if err := applySchema(c); err != nil {
		return err
	}
	// A failed VACUUM (e.g. no disk for the copy) leaves a valid database
	// that is not compacted; the next start tries again.
	if _, err := enableIncrementalVacuum(c); err != nil {
		slog.Warn("metrics database compaction failed", "error", err)
	}
	return nil
}

// Close closes both connections.
func (s *Store) Close() error {
	return closeBoth(s.writer, s.reader)
}

func closeBoth(writer, reader *conn) error {
	err := writer.close()
	if reader != writer {
		err = errors.Join(err, reader.close())
	}
	return err
}

func (s *Store) withConn(f func(*sql.Conn) error) error   { return s.writer.with(f) }
func (s *Store) withReader(f func(*sql.Conn) error) error { return s.reader.with(f) }

func sinceMs(start time.Time) int64 { return time.Since(start).Milliseconds() }
