# Recipe for a port worker

Read `docs/go-port/PLAN.md` first. You port one Rust crate (or a named part of
one) to one Go package directory. The Rust code is the specification.

## Fences

- Write only inside the Go directory you own, plus your rows in
  `docs/go-port/skipped-tests.md` and `docs/go-port/notes/<your-unit>.md`.
- Do not edit `go.mod`, `go.sum`, Rust files, or another Go package. If you need
  a dependency that `go.mod` lacks, stop and report it (name + why).
- Do not commit, stash, switch branches, or create worktrees. The lead commits.
- Build and test only your package: `go build ./internal/<pkg>/... && go vet
  ./internal/<pkg>/... && go test ./internal/<pkg>/...`. Other packages may be
  broken while their workers run.
- If you depend on a package that is not ported yet, read its Rust crate, and
  report the exact Go API you need. Do not write a stub inside another package.

## Steps

1. Outline your approach in 5-10 lines (types, files, risky parts) before code.
2. Read the whole Rust crate, its tests, and the callers of its public API
   (`grep -rn '<crate>::' crates src`).
3. Port the public API with the same behavior. Keep everything a client or a
   file on disk can see byte-for-byte the same: JSON field names and order,
   number formatting, SQL schema and queries, env var names and defaults,
   error messages that reach an HTTP or gRPC client, file paths and formats.
4. Port every Rust test. Name: `Test` + PascalCase of the Rust fn name
   (`fn cpu_history_empty` -> `TestCpuHistoryEmpty`), or a `t.Run("<rust_name>")`
   subtest. A test that cannot apply in Go (for example it tests a Rust type
   system guarantee) gets a row in `docs/go-port/skipped-tests.md`:
   `| <crate> | <rust test name> | <reason> |`.
5. Run `scripts/go-port/test-parity.sh <crate>` until it reports no gap.
6. Use idiomatic Go: `context.Context` for cancellation, `log/slog`, errors
   with `%w`, no global state unless the Rust code has it. No comments that
   restate the code. Keep it simple.

## Report

Reply with: files written, Rust tests vs Go tests (from the parity script),
skipped tests with reasons, behavior you could not match exactly, and the exact
Go API that other packages will call.
