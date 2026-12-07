package store

import "testing"

// benchStore is a file-backed store (WAL, separate reader connection, as in
// production) with one hour of 5-second host samples ending at benchEndMs.
func benchStore(b *testing.B) *Store {
	b.Helper()
	s, err := Open(tmpPath(b, "metrics.sqlite"))
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { s.Close() })
	for i := range int64(720) {
		t := benchEndMs - (719-i)*5000
		f := float64(i % 100)
		must(0, s.InsertCPU(t, f))
		must(0, s.InsertMemory(MemRow{Time: t, Total: 8 << 30, Available: 4 << 30, Used: 4 << 30, UsedPercent: f, Free: 1 << 30}))
		must(0, s.InsertNetwork(t, f, f))
		must(0, s.InsertLoad(t, f, f, f))
		must(0, s.InsertDiskBatch(t, []DiskSample{{Mount: "/", Total: 100 << 30, Used: 40 << 30, Available: 60 << 30, UsedPercent: 40}}))
	}
	must(0, s.UpsertHostStatus(HostStatusRow{UptimeSeconds: 3600, Time: benchEndMs}))
	return s
}

const benchEndMs = int64(1_700_000_000_000)

// BenchmarkHostSummary is the store work of GET /api/summary.
func BenchmarkHostSummary(b *testing.B) {
	s := benchStore(b)
	b.ReportAllocs()
	for b.Loop() {
		if _, err := s.HostSummary(); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkCPUHistory is the store work of GET /api/cpu/history over the last
// five minutes (60 rows), raw and in 60-second buckets (5 rows).
func BenchmarkCPUHistory(b *testing.B) {
	for _, bc := range []struct {
		name     string
		bucketMs int64
	}{{"raw", 0}, {"bucketed", 60_000}} {
		b.Run(bc.name, func(b *testing.B) {
			s := benchStore(b)
			b.ReportAllocs()
			for b.Loop() {
				rows, err := s.CPUHistory(benchEndMs-300_000, benchEndMs, bc.bucketMs)
				if err != nil || len(rows) == 0 {
					b.Fatal(len(rows), err)
				}
			}
		})
	}
}

// BenchmarkInsertContainerBatch is one collector cycle's container write: a
// transaction of two inserts for each of 20 containers.
func BenchmarkInsertContainerBatch(b *testing.B) {
	s := benchStore(b)
	rows := make([]ContainerSample, 20)
	for i := range rows {
		rows[i] = ContainerSample{ContainerID: string(rune('a' + i)), CPUPercent: 1, MemTotal: 1 << 30, MemUsed: 1 << 20}
	}
	b.ReportAllocs()
	t := benchEndMs
	for b.Loop() {
		t += 5000
		if err := s.InsertContainerBatch(t, rows); err != nil {
			b.Fatal(err)
		}
	}
}
