# Collector port notes

Unit: `crates/collector` to `internal/collector`. 24/24 Rust tests ported, none
skipped.

## sysinfo parity

`sysinfo.go` reproduces the sysinfo 0.39.6 Linux reads the Rust code made:
global CPU from `/proc/stat` (float32 math, 200 ms refresh throttle),
`/proc/meminfo` (KiB x 1024, MemAvailable fallback, stale fields kept on a
failed read), `/proc/loadavg`, `/proc/uptime` with a sysinfo(2) fallback, and
the `/proc/mounts` disk list (same ignored filesystems and mount points as the
default features, statvfs `f_frsize * f_blocks` / `f_bavail`).

Evidence:

- Fixtures in `internal/collector/testdata/sysinfo` were bind-mounted over
  `/proc` and read by the real Rust `collector::HostSampler`
  (`testdata/sysinfo/oracle` at commit `a20f070`, run with `oracle/run.sh`; see
  `docs/go-port/oracles.md`). Its output is the
  `*.golden` files. The Go tests compare float bits: 10 CPU readings,
  4 memory+swap rows, 5 load rows, and 3 uptimes match.
- Mutating the guest subtraction or the MemAvailable fallback fails the
  golden tests.
- Live host, no fakes: memory total, swap total, `sample_disks` output and the
  raw sysinfo disk list (mount, fs, total, available; 16 disks) are equal.
- In a `--pid host` container with a bind mount at `/app/db`: both report one
  disk labelled `/` with the same total.
- A fake `/proc/mounts` gives the same filtered list as `TestSysinfoMountFilter`.

Finding: a `HostSampler` sampled within 200 ms of construction returns the
since-boot CPU average (the constructor's reading), not ~0 as the Rust doc
comment says. Go keeps the Rust behavior and documents the real one.

## Differences from Rust

- Log lines go through `log/slog` with the same messages and keys. The Rust
  `collector::storage` tracing target (filtered in `src/tests.rs`) has no slog
  equivalent; cmd/sentinel decides how to filter.
- `HostSampler` is not safe for concurrent use; the api holds a mutex around
  it, as Rust held `Arc<Mutex<HostSampler>>`.
- `Run(ctx)` returns on cancellation between cycles. A started cycle runs to
  completion with `context.WithoutCancel`, as the Rust select did.
- Unreachable on Linux: invalid UTF-8 after mount path unescaping is replaced
  per run (Rust: per maximal subpart), and `/proc/loadavg` floats parse with
  `strconv.ParseFloat`, which also accepts hex floats.
