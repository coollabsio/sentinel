package store

import (
	"context"
	"errors"
	"fmt"
	"testing"
)

func TestStmtCacheKeepsAtMostCapStatements(t *testing.T) {
	c := memStore(t).writer
	ctx := context.Background()
	query := func(i int) string { return fmt.Sprintf("SELECT %d", i) }
	ok(t, c.with(func(c *conn) error {
		first, err := c.prepared(ctx, query(0))
		if err != nil {
			return err
		}
		for i := range 3 * stmtCacheCap {
			var got int
			if err := queryRow(c, query(i), nil, &got); err != nil {
				return err
			}
			if got != i {
				t.Fatalf("%s returned %d", query(i), got)
			}
			if len(c.stmts) > stmtCacheCap {
				t.Fatalf("%d statements kept after %d queries, the bound is %d", len(c.stmts), i+1, stmtCacheCap)
			}
		}
		if len(c.stmts) != stmtCacheCap {
			t.Fatalf("%d statements kept, want %d", len(c.stmts), stmtCacheCap)
		}
		if _, err := first.ExecContext(ctx); err == nil {
			t.Fatal("the evicted statement is still open")
		}
		return nil
	}))
}

func TestStmtCacheEvictsLeastRecentlyUsed(t *testing.T) {
	c := memStore(t).writer
	ctx := context.Background()
	ok(t, c.with(func(c *conn) error {
		hot, err := c.prepared(ctx, "SELECT 'hot'")
		if err != nil {
			return err
		}
		for i := range 3 * stmtCacheCap {
			if _, err := exec(c, fmt.Sprintf("SELECT %d", i)); err != nil {
				return err
			}
			again, err := c.prepared(ctx, "SELECT 'hot'")
			if err != nil {
				return err
			}
			if again != hot {
				t.Fatalf("the statement used before every query was prepared again after %d queries", i+1)
			}
		}
		return nil
	}))
}

func TestCloseClosesKeptStatements(t *testing.T) {
	s := must(OpenInMemory())
	ctx := context.Background()
	stmt := must(s.writer.prepared(ctx, "SELECT 1"))
	ok(t, s.Close())
	if _, err := stmt.ExecContext(ctx); err == nil {
		t.Fatal("a kept statement is still open after Close")
	}
	if len(s.writer.stmts) != 0 {
		t.Fatalf("%d statements kept after Close", len(s.writer.stmts))
	}
}

// The reader keeps its statements while the writer changes the schema, as
// DownsampleOlderThan does with its scratch tables.
func TestKeptStatementSurvivesSchemaChange(t *testing.T) {
	path := tmpPath(t, "metrics.sqlite")
	s := must(Open(path))
	defer s.Close()
	ok(t, s.InsertCPU(1000, 1.5))
	history := func() []CPURow { return must(s.CPUHistory(0, 2000, 0)) }
	want := history()
	if len(want) != 1 || want[0].Percent != 1.5 {
		t.Fatalf("history before the schema change: %+v", want)
	}

	// Another connection changes the table the kept statement reads.
	rawExec(t, path, "ALTER TABLE cpu_usage ADD COLUMN extra INTEGER NOT NULL DEFAULT 0")
	// The store's own writer changes the schema too.
	ok(t, s.withConn(func(c *conn) error {
		_, err := exec(c, "CREATE TABLE scratch (a INTEGER)")
		return err
	}))
	ok(t, s.InsertCPU(1500, 2.5))

	got := history()
	if len(got) != 2 || got[0] != want[0] || got[1].Percent != 2.5 {
		t.Fatalf("history after the schema change: %+v", got)
	}
}

func TestTxRunsKeptStatementsInTheTransaction(t *testing.T) {
	s := memStore(t)
	insert := func(time int64, fail error) error {
		return s.withConn(func(c *conn) error {
			return c.tx(func(tx *conn) error {
				if _, err := exec(tx, "INSERT INTO cpu_usage (time, percent) VALUES (?1, 1)", time); err != nil {
					return err
				}
				return fail
			})
		})
	}
	ok(t, insert(1, nil))
	boom := errors.New("boom")
	if err := insert(2, boom); !errors.Is(err, boom) {
		t.Fatalf("err = %v, want boom", err)
	}
	ok(t, insert(3, nil))
	rows := must(s.CPUHistory(0, 10, 0))
	if len(rows) != 2 || rows[0].Time != 1 || rows[1].Time != 3 {
		t.Fatalf("rows = %+v, want times 1 and 3: the failed transaction's insert must roll back", rows)
	}
}
