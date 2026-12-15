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
	"slices"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite"
)

// cacheSizeKiB is the SQLite page cache of each connection, in KiB (negative
// cache_size). It is memory that never shrinks, and a file-backed store has
// 1 + readerConns connections. A miss reads from the kernel page cache, so a
// small value costs little speed: with a 77 MB metrics database, 500 KiB
// instead of 2000 KiB used 8-18 MB less at the same API throughput.
const cacheSizeKiB = -500

// busyTimeoutMs is the busy timeout rusqlite sets on every connection it opens.
const busyTimeoutMs = 5000

// stmtCacheCap is how many prepared statements a connection keeps, the
// rusqlite default (STATEMENT_CACHE_DEFAULT_CAPACITY). History queries carry
// bucket_ms in their text, so the cache must be bounded.
const stmtCacheCap = 16

type cachedStmt struct {
	query string
	stmt  *sql.Stmt
}

// conn is one SQLite connection with the lock that serializes its users, the
// Go form of the Rust Arc<Mutex<rusqlite::Connection>>. Go mutexes are not
// poisoned by a panic, so the Rust Poisoned error has no counterpart.
//
// As a querier it runs each query as a prepared statement that it keeps for
// the next call with the same text, like rusqlite's prepare_cached: SQLite
// parses and plans a query once per connection, not once per call. SQLite
// prepares a kept statement again by itself after a schema change. Only the
// callbacks of with and tx may use it as a querier, because they hold the lock.
type conn struct {
	mu sync.Mutex
	db *sql.DB
	c  *sql.Conn
	// stmts holds at most stmtCacheCap statements, most recently used first.
	stmts []cachedStmt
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

// close waits for the connection's current user, then closes its statements
// and the connection.
func (c *conn) close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, e := range c.stmts {
		_ = e.stmt.Close()
	}
	c.stmts = nil
	return errors.Join(c.c.Close(), c.db.Close())
}

// with runs f while holding the connection's lock. SQLite errors get the
// "sqlite: " prefix of the Rust StoreError::Sqlite.
func (c *conn) with(f func(*conn) error) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := f(c); err != nil {
		return fmt.Errorf("sqlite: %w", err)
	}
	return nil
}

// tx runs f in a transaction (see inTx). f runs its statements on c: they are
// in the transaction because it is open on c's one connection. A sql.Tx would
// prepare each kept statement again (Tx.StmtContext reuses only a statement of
// the DB pool, not one of a Conn).
func (c *conn) tx(f func(tx *conn) error) error {
	return inTx(c.c, func(*sql.Tx) error { return f(c) })
}

// prepared returns the kept statement of query, preparing it on first use. A
// full cache closes its least recently used statement, so the rows of a query
// must be closed before the connection runs the next one.
func (c *conn) prepared(ctx context.Context, query string) (*sql.Stmt, error) {
	for i, e := range c.stmts {
		if e.query == query {
			copy(c.stmts[1:i+1], c.stmts[:i])
			c.stmts[0] = e
			return e.stmt, nil
		}
	}
	stmt, err := c.c.PrepareContext(ctx, query)
	if err != nil {
		return nil, err
	}
	if last := len(c.stmts) - 1; last == stmtCacheCap-1 {
		_ = c.stmts[last].stmt.Close()
		c.stmts = c.stmts[:last]
	}
	c.stmts = slices.Insert(c.stmts, 0, cachedStmt{query, stmt})
	return stmt, nil
}

func (c *conn) ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error) {
	stmt, err := c.prepared(ctx, query)
	if err != nil {
		return nil, err
	}
	return stmt.ExecContext(ctx, args...)
}

func (c *conn) QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error) {
	stmt, err := c.prepared(ctx, query)
	if err != nil {
		return nil, err
	}
	return stmt.QueryContext(ctx, args...)
}

func (c *conn) QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row {
	stmt, err := c.prepared(ctx, query)
	if err != nil {
		// Only database/sql can put an error in a Row. The unprepared query
		// fails with the same error.
		return c.c.QueryRowContext(ctx, query, args...)
	}
	return stmt.QueryRowContext(ctx, args...)
}

// querier is what *sql.Conn, *sql.Tx and *conn share, so a helper runs on any
// of them.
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

// readerConns is the number of read-only connections of a file-backed store.
// Each connection costs about 1 MB of SQLite memory that never shrinks. One
// reader serializes the API reads: with a 2-day database, a history query
// takes the same time, but 10 concurrent callers get 125 instead of 300
// history responses per second, which is far more than Coolify asks for.
const readerConns = 1

// readers lends read-only connections, one per caller at a time.
type readers chan *conn

func (r readers) with(f func(*conn) error) error {
	c := <-r
	defer func() { r <- c }()
	return c.with(f)
}

// openReaders opens the readers of a file-backed store, or lends the writer
// itself for an in-memory store (path == ""). It closes w and every opened
// reader on failure.
func openReaders(w *conn, path string) (readers, error) {
	if path == "" {
		r := make(readers, 1)
		r <- w
		return r, nil
	}
	r := make(readers, readerConns)
	for range readerConns {
		c, err := openReader(path)
		if err != nil {
			for len(r) > 0 {
				(<-r).close()
			}
			w.close()
			return nil, fmt.Errorf("sqlite: %w", err)
		}
		r <- c
	}
	return r, nil
}

// openReader opens one read-only connection of a file-backed store.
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
// which serializes all writes (collector inserts, retention, migration), and
// readerConns read-only connections for the API's queries. In WAL mode a
// reader sees the latest committed snapshot without blocking the writer or
// the other readers. For an in-memory store a second ":memory:" connection
// would be a distinct empty database, so the writer is the only reader there.
type Store struct {
	writer  *conn
	readers readers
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
	r, err := openReaders(w, path)
	if err != nil {
		return nil, err
	}
	return &Store{writer: w, readers: r}, nil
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
	return closeAll(s.writer, s.readers)
}

func closeAll(writer *conn, r readers) error {
	err := writer.close()
	for range cap(r) {
		if c := <-r; c != writer {
			err = errors.Join(err, c.close())
		}
	}
	return err
}

func (s *Store) withConn(f func(*conn) error) error   { return s.writer.with(f) }
func (s *Store) withReader(f func(*conn) error) error { return s.readers.with(f) }

func sinceMs(start time.Time) int64 { return time.Since(start).Milliseconds() }
