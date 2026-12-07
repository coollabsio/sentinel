package store

import (
	"reflect"
	"testing"
)

func TestReportsRowCountsAndStorageForEveryTable(t *testing.T) {
	s := memStore(t)
	ok(t, s.InsertCPU(1_000, 1))
	ok(t, s.InsertCPU(2_000, 2))
	ok(t, s.InsertMemory(MemRow{Time: 1_000, Total: 1, Available: 1, Used: 1, UsedPercent: 1, Free: 1}))

	stats := must(s.DBStats())
	if stats.RowCount != 3 || stats.StorageBytes <= 0 {
		t.Fatalf("%+v", stats)
	}
	var names []string
	for _, tb := range stats.Tables {
		names = append(names, tb.TableName)
		if tb.TableName == "cpu_usage" && tb.RowCount != 2 {
			t.Fatalf("cpu rows: %d", tb.RowCount)
		}
	}
	want := []string{"cpu_usage", "memory_usage", "container_cpu_usage", "container_memory_usage", "disk_usage", "container_disk_usage"}
	if !reflect.DeepEqual(names, want) {
		t.Fatalf("%v", names)
	}
}

func TestReportsZeroesForAnEmptyDatabase(t *testing.T) {
	s := memStore(t)
	stats := must(s.DBStats())
	if stats.RowCount != 0 || len(stats.Tables) != 6 {
		t.Fatalf("%+v", stats)
	}
	for _, tb := range stats.Tables {
		if tb.RowCount != 0 {
			t.Fatalf("%+v", tb)
		}
	}
}
