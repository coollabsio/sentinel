# push

`crates/push` is now `internal/push`. Tests: 12 Rust, 12 Go, none skipped. The
Go package also has 7 more tests for byte layout, the request on the wire,
Retry-After parsing and float formatting.

## Checked against the Rust binary

- `/api/push-payload`: the Rust `target/release/sentinel` answer was compared
  with the Go `PayloadBuilder.Build` output. Both used copies of one diff-http
  seed DB and the diff-http fake Docker. The two were byte-identical (2953
  bytes) after two masks: `containers[*].time` and container order. Rust
  orders containers by inspect completion. The Go summary callback got the Rust
  `/api/summary` body, whose keys are in struct order. The payload re-sorts
  them and keeps the number literals.
- The push request on the wire: Rust and Go send the same method, path and
  header set. Neither sends User-Agent or Accept-Encoding, and both use
  HTTP/1.1. A 410 with `Retry-After: 86400` gave the same `last_error` and the
  same `last_status`.

## Differences

- Header names: hyper writes them in lower case, Go in canonical case. Header
  order differs too. Neither matters in HTTP.
- `HTTPError` cause text comes from Go's net errors. Rust reqwest:
  `http: error sending request for url (U): client error (Connect): tcp connect error: Connection refused (os error 111)`.
  Go: `http: error sending request for url (U): dial tcp H: connect: connection refused`.
  A timeout reads `context deadline exceeded (Client.Timeout exceeded ...)`
  instead of `operation timed out`. This text reaches `/api/push-status`.
- `EndpointCAError` reasons use Go texts, for example `no such file or directory`
  instead of `No such file or directory (os error 2)`. Go parses the DER when
  the file loads. Rust failed later, at client build. Either way startup fails
  and the error names the file.
- No `TimeFormat` error: Go's RFC 3339 formatting cannot fail.
