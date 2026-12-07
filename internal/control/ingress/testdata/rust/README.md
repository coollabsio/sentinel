These files were written by the Rust ingress (crates/control) for the inputs
in `go_oracle.rs.txt`. To regenerate them, copy the workspace, add that file
as `crates/control/src/go_oracle.rs` with `#[cfg(test)] mod go_oracle;` in
`lib.rs`, write the Go inputs to `/tmp/ingress-oracle/in` (`go_sealed.txt`:
`seal` with key 0x01..., context `app.example.com`, text `go secret`;
`go_credentials.json`: `accountCredentials.encode` with a Go P-256 key), and
run `cargo test -p control --lib go_oracle`. The test asserts that Rust
opens the Go secret and loads the Go account key.
