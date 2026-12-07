# Skipped Rust tests

Rust tests with no Go counterpart, one row each. `scripts/go-port/test-parity.sh`
reads the first two columns; the crate name is the Rust crate (`sentinel` for
`src/` and `tests/`), the name is the Rust test fn name.

| Crate | Rust test | Reason |
|---|---|---|
