# logarchive

`crates/logarchive` -> `internal/logarchive`. 24/24 Rust tests ported, none skipped.

## Parity choices

- Timestamps use a port of the Rust `time` crate's RFC 3339 parser, not
  `time.Parse`: any byte separates date and time, `z` equals `Z`, fraction
  digits past the ninth are dropped, second 60 is accepted only as the last
  UTC second of a month. `TestParsesLikeTheRustTimeCrate` pins these cases.
- The log stream demux ports bollard's `NewlineLogOutputDecoder` (Unix
  socket): first byte 0-2 starts an 8-byte frame header, any other byte a
  raw line up to `\n`; leftovers at EOF become one last message. Each message
  goes through `parseChunk` on its own, as in Rust. `stdcopy` is not used.
- Retention lists directories with `File.ReadDir` (directory order, like
  Rust `read_dir`), so equal-mtime files are deleted in the same order.
- `LOG_ARCHIVE_RETENTION_DAYS` beyond ~292 years caps at the largest
  `time.Duration`; Rust's `Duration` held it exactly. Neither ever expires.
- The Rust client sent logs `since` as an i32; Go omits it when the resume
  second is <= 0 or > MaxInt32, which the daemon treats the same as `since=0`.

## Live check (Docker 29.9.3)

Rust release binary and the Go package ran side by side on the same
containers: non-TTY stdout+stderr with a partial line and a 40 000-byte line
(16 KiB partial frames), a TTY container, 120 000 lines with 1 MB rotation,
an OOM-killed container (exit 137), a container running before start
(reconcile + tail), then a restart of both archivers (resume) and a second
run of one container. `diff -r` of both archive trees: identical; modes 700
on dirs and 600 on files in both.
