package main

// Storage-feature micro-benchmark (BENCHMARK.md §4.9). It measures the
// collector-side cost of the storage feature, which has no HTTP surface, by
// driving the production functions: the du-walk, disk sampling, store batch
// inserts and downsampling.

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/coollabsio/sentinel/internal/collector"
	"github.com/coollabsio/sentinel/internal/store"
)

type storageOpts struct {
	treeDir     string
	breadth     uint
	depth       uint
	filesPerDir uint
	fileBytes   uint
	keep        bool
	rows        uint
	stress      bool
}

// effective applies the stress preset as a floor under the given shape:
// ~3.9k dirs x 20 files (~78k files, ~305 MiB) and 1M rows.
func (o storageOpts) effective() storageOpts {
	if o.stress {
		o.breadth = max(o.breadth, 5)
		o.depth = max(o.depth, 5)
		o.filesPerDir = max(o.filesPerDir, 20)
		o.rows = max(o.rows, 1_000_000)
	}
	return o
}

type built struct {
	dirs, files, logicalBytes uint64
}

// buildLevel materializes a tree of breadth^depth directories, each holding
// filesPerDir files of buf.
func buildLevel(dir string, depth uint, o *storageOpts, buf []byte, b *built) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	b.dirs++
	for f := range o.filesPerDir {
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("f%d.bin", f)), buf, 0o644); err != nil {
			return err
		}
		b.files++
		b.logicalBytes += uint64(len(buf))
	}
	if depth > 0 {
		for i := range o.breadth {
			if err := buildLevel(filepath.Join(dir, fmt.Sprintf("d%d", i)), depth-1, o, buf, b); err != nil {
				return err
			}
		}
	}
	return nil
}

func fmtBytes(b uint64) string {
	units := [...]string{"B", "KiB", "MiB", "GiB"}
	v := float64(b)
	i := 0
	for v >= 1024 && i < len(units)-1 {
		v /= 1024
		i++
	}
	return fmt.Sprintf("%.2f %s", v, units[i])
}

func minAvgMax(samples []time.Duration) (time.Duration, time.Duration, time.Duration) {
	if len(samples) == 0 {
		return 0, 0, 0
	}
	var sum time.Duration
	for _, d := range samples {
		sum += d
	}
	return slices.Min(samples), sum / time.Duration(len(samples)), slices.Max(samples)
}

func ms(d time.Duration) float64 { return d.Seconds() * 1000 }

func runStorage(w io.Writer, opts storageOpts) error {
	o := opts.effective()
	mode := "default"
	if o.stress {
		mode = "stress"
	}
	fmt.Fprintln(w, "=== Storage collection micro-benchmark ===")
	fmt.Fprintf(w, "mode=%s tree(breadth=%d depth=%d files/dir=%d file_bytes=%d) rows=%d\n",
		mode, o.breadth, o.depth, o.filesPerDir, o.fileBytes, o.rows)

	// Unique tree root so parallel runs and leftovers never collide.
	root := filepath.Join(o.treeDir, fmt.Sprintf("sentinel-bench-storage-%d", os.Getpid()))
	_ = os.RemoveAll(root)

	// Phase A: du-walk throughput.
	fmt.Fprintln(w, "\n[A] du-walk (collector::storage::dir_size)")
	t0 := time.Now()
	var b built
	if err := buildLevel(root, o.depth, &o, make([]byte, o.fileBytes), &b); err != nil {
		return err
	}
	fmt.Fprintf(w, "    built %d dirs, %d files, %s logical in %.2fs\n",
		b.dirs, b.files, fmtBytes(b.logicalBytes), time.Since(t0).Seconds())

	const iters = 5
	walks := make([]time.Duration, 0, iters)
	var onDisk uint64
	for range iters {
		t := time.Now()
		onDisk = collector.DirSize(root)
		walks = append(walks, time.Since(t))
	}
	wmin, wavg, wmax := minAvgMax(walks)
	avgS := max(wavg.Seconds(), 1e-9)
	fmt.Fprintf(w, "    on-disk=%s  walks(n=%d) min=%.2fms avg=%.2fms max=%.2fms\n",
		fmtBytes(onDisk), iters, ms(wmin), ms(wavg), ms(wmax))
	fmt.Fprintf(w, "    throughput: %.0f files/s, %s/s (avg walk)\n",
		float64(b.files)/avgS, fmtBytes(uint64(float64(b.logicalBytes)/avgS)))

	// Phase B: SampleDisks against the host's real mounts.
	fmt.Fprintln(w, "\n[B] sample_disks (host filesystems)")
	samples := make([]time.Duration, 0, iters)
	mounts := 0
	for range iters {
		t := time.Now()
		mounts = len(collector.SampleDisks())
		samples = append(samples, time.Since(t))
	}
	smin, savg, smax := minAvgMax(samples)
	fmt.Fprintf(w, "    mounts=%d  n=%d min=%.2fms avg=%.2fms max=%.2fms\n", mounts, iters, ms(smin), ms(savg), ms(smax))

	// Phase C: store batch-insert throughput.
	fmt.Fprintln(w, "\n[C] store batch inserts (in-memory SQLite)")
	st, err := store.OpenInMemory()
	if err != nil {
		return err
	}
	defer st.Close()

	// 8 mounts per cycle is a realistic server; insert exactly rows total,
	// with a partial final batch.
	const mountsPerCycle = 8
	diskBatch := make([]store.DiskSample, mountsPerCycle)
	for m := range diskBatch {
		diskBatch[m] = store.DiskSample{
			Mount: fmt.Sprintf("/mnt/d%d", m), Total: 1_000_000_000,
			Used: 500_000_000, Available: 500_000_000, UsedPercent: 50,
		}
	}
	t := time.Now()
	var diskRows uint
	for cycle := int64(0); diskRows < o.rows; cycle++ {
		n := min(o.rows-diskRows, mountsPerCycle)
		if err := st.InsertDiskBatch(cycle*1000, diskBatch[:n]); err != nil {
			return err
		}
		diskRows += n
	}
	el := time.Since(t).Seconds()
	fmt.Fprintf(w, "    disk_usage: %d rows in %.2fs → %.0f rows/s\n", diskRows, el, float64(diskRows)/max(el, 1e-9))

	// 100 containers per cycle, exactly rows total.
	const contPerCycle = 100
	contBatch := make([]store.ContainerDiskSample, contPerCycle)
	for c := range contBatch {
		contBatch[c] = store.ContainerDiskSample{
			ContainerID: fmt.Sprintf("container-%04d", c), WritableLayer: 12_000_000, VolumesTotal: 340_000_000,
		}
	}
	t = time.Now()
	var contRows uint
	for cycle := int64(0); contRows < o.rows; cycle++ {
		n := min(o.rows-contRows, contPerCycle)
		if err := st.InsertContainerDiskBatch(cycle*1000, contBatch[:n]); err != nil {
			return err
		}
		contRows += n
	}
	el = time.Since(t).Seconds()
	fmt.Fprintf(w, "    container_disk_usage: %d rows in %.2fs → %.0f rows/s\n", contRows, el, float64(contRows)/max(el, 1e-9))

	// Phase D: downsample the rows just written. They carry tiny timestamps,
	// so from a "now" 400 days in they are all older than the 24h window.
	fmt.Fprintln(w, "\n[D] downsample (collapse aged rows)")
	const now = int64(400) * 24 * 60 * 60 * 1000
	t = time.Now()
	collapsed, err := st.Downsample(now)
	if err != nil {
		return err
	}
	el = time.Since(t).Seconds()
	fmt.Fprintf(w, "    collapsed %d aged rows in %.2fs → %.0f rows/s\n", collapsed, el, float64(collapsed)/max(el, 1e-9))

	// A tree left behind by an earlier failure is kept for debugging and
	// cleared by the next run's pre-clean; a failed removal here fails the run.
	if o.keep {
		fmt.Fprintf(w, "\ntree kept at %s\n", root)
	} else if err := os.RemoveAll(root); err != nil {
		return err
	}

	fmt.Fprintln(w, "\nstorage_bench=OK")
	return nil
}
