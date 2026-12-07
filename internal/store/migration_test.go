package store

import (
	"bytes"
	"fmt"
	"os"
	"reflect"
	"strconv"
	"testing"
)

// legacyDB recreates the exact legacy schema of pkg/db/database.go.
func legacyDB(t *testing.T, path string) {
	t.Helper()
	rawExec(t, path, `
        CREATE TABLE cpu_usage (time VARCHAR, percent VARCHAR, PRIMARY KEY (time));
        CREATE TABLE memory_usage (
            time VARCHAR, total VARCHAR, available VARCHAR,
            used VARCHAR, usedPercent VARCHAR, free VARCHAR, PRIMARY KEY (time));
        CREATE TABLE container_cpu_usage (
            time VARCHAR, container_id VARCHAR, percent VARCHAR,
            PRIMARY KEY (time, container_id));
        CREATE TABLE container_memory_usage (
            time VARCHAR, container_id VARCHAR, total VARCHAR, available VARCHAR,
            used VARCHAR, usedPercent VARCHAR, free VARCHAR,
            PRIMARY KEY (time, container_id));
        CREATE TABLE container_logs (time VARCHAR, container_id VARCHAR, log VARCHAR);

        INSERT INTO cpu_usage VALUES ('1700000000000', '42.50');
        INSERT INTO cpu_usage VALUES ('1700000005000', '43.25');
        INSERT INTO memory_usage VALUES
            ('1700000000000','16000000000','8000000000','7000000000','43.75','1000000000');
        INSERT INTO container_cpu_usage VALUES ('1700000000000', 'web', '10.00');
        INSERT INTO container_memory_usage VALUES
            ('1700000000000','web','100','40','60','60.00','40');
    `)
}

func openFile(t *testing.T, path string) *Store {
	t.Helper()
	s := must(Open(path))
	t.Cleanup(func() { s.Close() })
	return s
}

func TestMigratesLegacyTextSchemaPreservingData(t *testing.T) {
	path := tmpPath(t, "m.sqlite")
	legacyDB(t, path)
	s := openFile(t, path)

	cpu := must(s.CPUHistory(0, maxI64, 0))
	if len(cpu) != 2 || cpu[0].Time != 1_700_000_000_000 || !approx(cpu[0].Percent, 42.5, 1e-9) {
		t.Fatalf("%+v", cpu)
	}
	m := must(s.MemoryHistory(0, maxI64, 0))
	if len(m) != 1 || m[0].Total != 16_000_000_000 || !approx(m[0].UsedPercent, 43.75, 1e-9) {
		t.Fatalf("%+v", m)
	}
	ccpu := must(s.ContainerCPUHistory("web", 0, maxI64, 0))
	if len(ccpu) != 1 || !approx(ccpu[0].Percent, 10, 1e-9) {
		t.Fatalf("%+v", ccpu)
	}
	cmem := must(s.ContainerMemoryHistory("web", 0, maxI64, 0))
	if len(cmem) != 1 || cmem[0].Used != 60 {
		t.Fatalf("%+v", cmem)
	}
}

func TestMigrationIsIdempotent(t *testing.T) {
	path := tmpPath(t, "m.sqlite")
	legacyDB(t, path)
	ok(t, must(Open(path)).Close())
	s := openFile(t, path)
	if n := len(must(s.CPUHistory(0, maxI64, 0))); n != 2 {
		t.Fatalf("%d", n)
	}
}

func TestOpenCompactsAnExistingDatabaseOnce(t *testing.T) {
	path := tmpPath(t, "m.sqlite")
	legacyDB(t, path)
	rawExec(t, path, `CREATE TABLE migration_padding (value BLOB);
        INSERT INTO migration_padding VALUES (zeroblob(1048576));
        DROP TABLE migration_padding;`)
	before := must(os.Stat(path)).Size()

	s := must(Open(path))
	if n := len(must(s.CPUHistory(0, maxI64, 0))); n != 2 {
		t.Fatalf("%d", n)
	}
	ok(t, s.Close())

	db := rawDB(t, path)
	pragma := func(name string) int64 {
		var v int64
		ok(t, db.QueryRow("PRAGMA "+name).Scan(&v))
		return v
	}
	if v := pragma("freelist_count"); v != 0 {
		t.Fatalf("freelist_count %d", v)
	}
	if v := pragma("auto_vacuum"); v != 2 {
		t.Fatalf("auto_vacuum %d, want 2 (INCREMENTAL)", v)
	}
	if size := must(os.Stat(path)).Size(); size >= before/2 {
		t.Fatalf("size %d, before %d", size, before)
	}
}

func TestMigratesAvailableLegacyTablesWhenOneIsMissing(t *testing.T) {
	path := tmpPath(t, "m.sqlite")
	legacyDB(t, path)
	rawExec(t, path, "DROP TABLE memory_usage")
	s := openFile(t, path)
	if n := len(must(s.CPUHistory(0, maxI64, 0))); n != 2 {
		t.Fatalf("cpu %d", n)
	}
	if n := len(must(s.MemoryHistory(0, maxI64, 0))); n != 0 {
		t.Fatalf("memory %d", n)
	}
	if n := len(must(s.ContainerCPUHistory("web", 0, maxI64, 0))); n != 1 {
		t.Fatalf("container cpu %d", n)
	}
}

func TestDetectsLegacySchemaWhenCpuTableIsMissing(t *testing.T) {
	path := tmpPath(t, "m.sqlite")
	legacyDB(t, path)
	rawExec(t, path, "DROP TABLE cpu_usage")
	s := openFile(t, path)
	if n := len(must(s.CPUHistory(0, maxI64, 0))); n != 0 {
		t.Fatalf("cpu %d", n)
	}
	if n := len(must(s.MemoryHistory(0, maxI64, 0))); n != 1 {
		t.Fatalf("memory %d", n)
	}
	if n := len(must(s.ContainerCPUHistory("web", 0, maxI64, 0))); n != 1 {
		t.Fatalf("container cpu %d", n)
	}
}

func TestRecoveryMovesSqliteSidecarsUsingAppendedSuffixes(t *testing.T) {
	path := tmpPath(t, "metrics.db")
	backup := withExtension(path, "legacy-backup.sqlite")
	ok(t, os.WriteFile(path, []byte("not sqlite"), 0o644))
	ok(t, os.WriteFile(path+"-wal", []byte("wal"), 0o644))
	ok(t, os.WriteFile(path+"-shm", []byte("shm"), 0o644))

	openFile(t, path)

	if _, err := os.Stat(backup); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(path + "-wal"); bytes.Equal(b, []byte("wal")) {
		t.Fatal("the stale WAL must be removed before SQLite creates a fresh sidecar")
	}
	if b, _ := os.ReadFile(path + "-shm"); bytes.Equal(b, []byte("shm")) {
		t.Fatal("the stale SHM must be removed before SQLite creates a fresh sidecar")
	}
}

// SQL CAST would coerce each malformed value to 0 or 0.0; the migration must
// skip the row instead.
func TestSkipsUnparseableRowsInsteadOfFailing(t *testing.T) {
	path := tmpPath(t, "m.sqlite")
	legacyDB(t, path)
	rawExec(t, path, `INSERT INTO cpu_usage VALUES ('not-a-number', 'garbage');
        INSERT INTO cpu_usage VALUES ('123abc', '10.00');
        INSERT INTO cpu_usage VALUES ('1700000099999', 'garbage');`)
	s := openFile(t, path)
	rows := must(s.CPUHistory(0, maxI64, 0))
	if len(rows) != 2 {
		t.Fatalf("%+v", rows)
	}
	for _, r := range rows {
		if r.Time != 1_700_000_000_000 && r.Time != 1_700_000_005_000 {
			t.Fatalf("%+v", rows)
		}
	}
}

// A legacy value can be a real SQL NULL; the row is skipped like a parse
// failure, the migration does not fail.
func TestSkipsRowsWithAGenuineSqlNullNotJustUnparseableText(t *testing.T) {
	path := tmpPath(t, "m.sqlite")
	legacyDB(t, path)
	rawExec(t, path, `INSERT INTO cpu_usage VALUES (NULL, '10.00');
        INSERT INTO cpu_usage VALUES ('1700000099999', NULL);
        INSERT INTO container_cpu_usage VALUES ('1700000099999', NULL, '5.00');`)
	s := openFile(t, path)
	if rows := must(s.CPUHistory(0, maxI64, 0)); len(rows) != 2 {
		t.Fatalf("NULL rows must be skipped: %+v", rows)
	}
}

// The migration streams rows; every row must still land with its exact
// values when there are many.
func TestMigratesALargeLegacyDatabaseRowForRow(t *testing.T) {
	const n = 2_000
	path := tmpPath(t, "m.sqlite")
	legacyDB(t, path)
	db := rawDB(t, path)
	tx := must(db.Begin())
	for i := int64(0); i < n; i++ {
		ts := strconv.FormatInt(1_700_000_100_000+i*1_000, 10)
		pct := fmt.Sprintf("%.2f", float64(i)/100)
		_, err := tx.Exec("INSERT INTO cpu_usage VALUES (?1, ?2)", ts, pct)
		ok(t, err)
		_, err = tx.Exec("INSERT INTO memory_usage VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
			ts, "16000000000", strconv.FormatInt(8_000_000_000+i, 10), strconv.FormatInt(7_000_000_000+i, 10), pct, "1000000000")
		ok(t, err)
		for _, name := range []string{"web", "db"} {
			_, err = tx.Exec("INSERT INTO container_cpu_usage VALUES (?1, ?2, ?3)", ts, name, pct)
			ok(t, err)
			_, err = tx.Exec("INSERT INTO container_memory_usage VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
				ts, name, "100", strconv.FormatInt(40+i, 10), strconv.FormatInt(60+i, 10), pct, strconv.FormatInt(40+i, 10))
			ok(t, err)
		}
	}
	ok(t, tx.Commit())
	ok(t, db.Close())

	s := openFile(t, path)
	if got := len(must(s.CPUHistory(0, maxI64, 0))); got != n+2 {
		t.Fatalf("cpu %d", got)
	}
	if got := len(must(s.MemoryHistory(0, maxI64, 0))); got != n+1 {
		t.Fatalf("memory %d", got)
	}
	for _, name := range []string{"web", "db"} {
		seeded := 0
		if name == "web" {
			seeded = 1
		}
		if got := len(must(s.ContainerCPUHistory(name, 0, maxI64, 0))); got != n+seeded {
			t.Fatalf("%s cpu %d", name, got)
		}
		if got := len(must(s.ContainerMemoryHistory(name, 0, maxI64, 0))); got != n+seeded {
			t.Fatalf("%s mem %d", name, got)
		}
	}
	for _, i := range []int64{0, n / 2, n - 1} {
		ts := 1_700_000_100_000 + i*1_000
		expected := float64(i) / 100
		cpu := must(s.CPUHistory(ts, ts, 0))
		if len(cpu) != 1 || !approx(cpu[0].Percent, expected, 1e-9) {
			t.Fatalf("cpu at %d: %+v", ts, cpu)
		}
		m := must(s.MemoryHistory(ts, ts, 0))
		if len(m) != 1 || m[0].Used != uint64(7_000_000_000+i) || !approx(m[0].UsedPercent, expected, 1e-9) {
			t.Fatalf("mem at %d: %+v", ts, m)
		}
		ccpu := must(s.ContainerCPUHistory("db", ts, ts, 0))
		if len(ccpu) != 1 || !approx(ccpu[0].Percent, expected, 1e-9) {
			t.Fatalf("ccpu at %d: %+v", ts, ccpu)
		}
		cmem := must(s.ContainerMemoryHistory("db", ts, ts, 0))
		if len(cmem) != 1 || cmem[0].Used != uint64(60+i) || cmem[0].Free != uint64(40+i) {
			t.Fatalf("cmem at %d: %+v", ts, cmem)
		}
	}
}

// A corrupt file must not be fatal: it is kept aside and a fresh database
// takes its place.
func TestUnreadableDatabaseIsMovedAsideInsteadOfFailingStartup(t *testing.T) {
	path := tmpPath(t, "m.sqlite")
	backup := withExtension(path, "legacy-backup.sqlite")
	garbage := []byte("this is definitely not a sqlite database\n")
	ok(t, os.WriteFile(path, garbage, 0o644))

	s := openFile(t, path)
	if n := len(must(s.CPUHistory(0, maxI64, 0))); n != 0 {
		t.Fatalf("%d", n)
	}
	ok(t, s.InsertCPU(1_000, 1))
	if n := len(must(s.CPUHistory(0, maxI64, 0))); n != 1 {
		t.Fatalf("%d", n)
	}
	if b := must(os.ReadFile(backup)); !bytes.Equal(b, garbage) {
		t.Fatalf("backup must hold the original bytes verbatim: %q", b)
	}
}

func TestFreshDatabaseNeedsNoMigration(t *testing.T) {
	s := openFile(t, tmpPath(t, "m.sqlite"))
	ok(t, s.InsertCPU(1_000, 1))
	if n := len(must(s.CPUHistory(0, maxI64, 0))); n != 1 {
		t.Fatalf("%d", n)
	}
}

func TestDropsUnusedContainerLogsTable(t *testing.T) {
	path := tmpPath(t, "m.sqlite")
	legacyDB(t, path)
	ok(t, must(Open(path)).Close())
	var n int64
	ok(t, rawDB(t, path).QueryRow("SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='container_logs'").Scan(&n))
	if n != 0 {
		t.Fatal("container_logs should be dropped: never read or written")
	}
}

// rowidContainerDB is the typed schema of the container tables before they
// were clustered.
func rowidContainerDB(t *testing.T, path string) {
	rawExec(t, path, `
        CREATE TABLE container_cpu_usage (
            time INTEGER NOT NULL, container_id TEXT NOT NULL, percent REAL NOT NULL,
            PRIMARY KEY (time, container_id)) STRICT;
        CREATE TABLE container_memory_usage (
            time INTEGER NOT NULL, container_id TEXT NOT NULL, total INTEGER NOT NULL,
            available INTEGER NOT NULL, used INTEGER NOT NULL, used_percent REAL NOT NULL,
            free INTEGER NOT NULL, PRIMARY KEY (time, container_id)) STRICT;
        CREATE INDEX idx_ccu_container_time ON container_cpu_usage (container_id, time);
        CREATE INDEX idx_cmu_container_time ON container_memory_usage (container_id, time);

        INSERT INTO container_cpu_usage VALUES (1000, 'web', 10.0), (1000, 'db', 20.0),
                                               (2000, 'web', 30.0), (2000, 'db', 40.0);
        INSERT INTO container_memory_usage VALUES (1000, 'web', 100, 40, 60, 60.0, 40);
    `)
}

func withoutRowid(t *testing.T, path, table string) bool {
	t.Helper()
	db := rawDB(t, path)
	var wr bool
	ok(t, db.QueryRow("SELECT wr FROM pragma_table_list WHERE schema = 'main' AND name = ?1", table).Scan(&wr))
	return wr
}

func indexExists(t *testing.T, path, name string) bool {
	t.Helper()
	db := rawDB(t, path)
	var exists bool
	ok(t, db.QueryRow("SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE name = ?1)", name).Scan(&exists))
	return exists
}

func TestClustersRowidContainerTablesPreservingRows(t *testing.T) {
	path := tmpPath(t, "metrics.sqlite")
	rowidContainerDB(t, path)
	if withoutRowid(t, path, "container_cpu_usage") {
		t.Fatal("fixture is already clustered")
	}

	s := must(Open(path))
	for _, table := range []string{"container_cpu_usage", "container_memory_usage", "container_disk_usage", "container_network_usage"} {
		if !withoutRowid(t, path, table) {
			t.Fatalf("%s not clustered", table)
		}
	}
	web := must(s.ContainerCPUHistory("web", 0, maxI64, 0))
	if !reflect.DeepEqual(web, []CPURow{{1000, 10}, {2000, 30}}) {
		t.Fatalf("%+v", web)
	}
	if n := len(must(s.ContainerCPUHistory("db", 0, maxI64, 0))); n != 2 {
		t.Fatalf("db %d", n)
	}
	if m := must(s.ContainerMemoryHistory("web", 0, maxI64, 0)); m[0].Used != 60 {
		t.Fatalf("%+v", m)
	}
	ok(t, s.Close())

	if indexExists(t, path, "idx_ccu_container_time") {
		t.Fatal("the old (container_id, time) index must go with the old table")
	}

	s = openFile(t, path)
	if n := len(must(s.ContainerCPUHistory("web", 0, maxI64, 0))); n != 2 {
		t.Fatalf("reopen %d", n)
	}
}

func TestFailedContainerRebuildKeepsHistoryInTheOldLayout(t *testing.T) {
	path := tmpPath(t, "metrics.sqlite")
	// Not STRICT, so it holds a value the STRICT copy rejects: the rebuild
	// fails like it would on a full disk.
	rawExec(t, path, `
            CREATE TABLE container_disk_usage (
                time INTEGER NOT NULL, container_id TEXT NOT NULL,
                writable_layer INTEGER NOT NULL, volumes_total INTEGER NOT NULL,
                PRIMARY KEY (time, container_id));
            INSERT INTO container_disk_usage VALUES (1000, 'web', 1, 2), (2000, 'web', 'x', 2);
            CREATE TABLE cpu_usage (time INTEGER PRIMARY KEY, percent REAL NOT NULL) STRICT;
            INSERT INTO cpu_usage VALUES (1000, 1.0);
    `)

	s := must(Open(path))
	if _, err := os.Stat(withExtension(path, "legacy-backup.sqlite")); err == nil {
		t.Fatal("the database must not be moved aside")
	}
	if n := len(must(s.CPUHistory(0, maxI64, 0))); n != 1 {
		t.Fatalf("cpu %d", n)
	}
	if withoutRowid(t, path, "container_disk_usage") {
		t.Fatal("container_disk_usage must keep the old layout")
	}
	if !withoutRowid(t, path, "container_memory_usage") {
		t.Fatal("container_memory_usage must be clustered")
	}
	ok(t, s.Close())

	if indexExists(t, path, "idx_cdu_time") {
		t.Fatal("the old layout gets no redundant time index")
	}
}
