package main

import (
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"

	"golang.org/x/sys/unix"
)

// limitRuntime makes the Go runtime use less memory than its defaults, which
// suit a busy server and not a small agent. A GOGC or GOMAXPROCS variable
// overrides it. Two threads cut the per-thread caches and the peak heap of
// concurrent requests.
func limitRuntime() {
	if os.Getenv("GOGC") == "" {
		debug.SetGCPercent(50)
	}
	if os.Getenv("GOMAXPROCS") == "" {
		runtime.GOMAXPROCS(min(2, runtime.NumCPU()))
	}
}

// releaseMemory gives memory that Sentinel does not use back to the kernel:
// the free Go heap, which the runtime otherwise keeps for minutes, and the
// page cache of the files under dirs.
func releaseMemory(dirs ...string) {
	debug.FreeOSMemory()
	dropPageCache(dirs...)
}

// dropPageCache asks the kernel to remove the cached pages of every file
// under dirs. The kernel charges these pages to the Sentinel container, so
// without this the container memory grows to the size of the files that
// Sentinel writes and reads. The kernel keeps dirty and mapped pages; a
// later pass removes the dirty pages after they are written back.
func dropPageCache(dirs ...string) {
	for _, dir := range dirs {
		_ = filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
			if err != nil || !d.Type().IsRegular() {
				return nil
			}
			f, err := os.Open(path)
			if err != nil {
				return nil
			}
			_ = unix.Fadvise(int(f.Fd()), 0, 0, unix.FADV_DONTNEED)
			_ = f.Close()
			return nil
		})
	}
}
