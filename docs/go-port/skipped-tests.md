# Skipped Rust tests

Rust tests with no Go counterpart, one row each. `scripts/go-port/test-parity.sh`
read the first two columns. It ran green at `a20f070` and was removed with the
Rust code. The crate column is the Rust crate (`sentinel` for `src/` and
`tests/`). The test column is the Rust test function name.

| Crate | Rust test | Reason |
|---|---|---|
