# ingress unit

`internal/control/ingress` ports `ingress.rs`, `ingress_options.rs`,
`ingress_tls.rs` and `acme.rs`: 31/31 Rust tests ported, none skipped.

## Evidence

- `testdata/rust/*` are outputs of the Rust code for fixed inputs
  (`go_oracle.rs.txt` at commit `a20f070`, see `docs/go-port/oracles.md`): a Caddy configuration with every route kind
  (options, paths, strip, redirects, HTTP-only, TLS, challenges, duplicate
  upstreams), the bootstrap configuration, stored options with `<&>"`, the
  unit, the issuer settings file, a sealed secret, an account key and
  credentials. Go output is byte-equal; a planted change fails the test.
- Rust opened a Go-sealed secret and loaded a Go-generated PKCS#8 ACME
  account key (instant-acme `Key::from_pkcs8_der`), so an issuer can move
  between Rust and Go in either direction.
- `TestIssuerOrdersFromPebble` (opt-in, needs a Pebble directory) ran the
  issuer against Pebble with real HTTP-01 validation and a fake Corrosion
  that runs the real SQL on SQLite: register, order, store, no re-order,
  account restore by a new issuer, `dns_mismatch`. It passed.

## Behavior that differs from Rust

- ACME runs on `golang.org/x/crypto/acme`. Problem documents keep the
  instant-acme text (`API error: <detail> (<type>)`, subproblems). Other
  ACME error texts (transport, JSON) come from the Go stack. Order polling
  ignores `Retry-After` (Go's `GetOrder` hides it) and keeps the 250 ms
  doubling wait with the 120 s limit.
- The stored certificate chain is the CA's chain re-encoded as standard PEM,
  not the CA's response bytes. The private key is PKCS#8 P-256 as before;
  the DER bytes differ in form from ring's, and both sides read both.
- Stored credentials without `directory` (instant-acme before 0.8, with
  `urls`) are refused with `missing data: no server URLs found`. Sentinel
  never wrote that form.
- `renewal_due` and `not_after` read the first certificate with the strict
  PEM reader, so a chain whose later section is malformed counts as
  unreadable (Rust read only the first section).
- The ACME directory URL is parsed with `net/url`; forms such as
  `https:host` that the `url` crate normalizes are refused as invalid.
- The ingress lock lives in the unit (one per process) instead of a static.
- The renderer and issuer read `Node.Root`; Rust hard-coded `/`. Same in
  production.
- On shutdown an order in flight is dropped without writing a row, as the
  aborted Rust task did.
