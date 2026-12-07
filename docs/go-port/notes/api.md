# api

`crates/api` is now `internal/api`. Tests: 105 Rust, 105 Go, none skipped.
The Go package has 4 more tests that pin behavior captured from the Rust
binary: date parsing, `human_friendly_time` at the year limits, `{:.2}`
formatting, and routing (`TestRoutingMatchesAxum`).

`internal/serdejson` now holds the serde_json-compatible writer (`Marshal`,
`Float64`, `FormatFloat`, `LossyString`). `internal/flux` and `internal/push`
use it, and their copies are deleted.

## Go API for cmd/sentinel

```go
sampler := api.NewSampler(collector.NewHostSampler())
memory := api.NewCachedMemory(sampler.SampleMemory())
attribution := &api.Attribution{} // Set(*string) on every GeoIP source swap
pushStatus := &push.SharedStatus{}
payload := push.NewPayloadBuilder(dockerClient, st, api.HostSummaryJSON)
handler := api.Router(&api.State{
	Config: cfg, Store: st, Sampler: sampler, Memory: memory,
	Analytics: analytics, // nil when TRAFFIC_ENABLED is off or the DB failed to open
	GeoIPAttribution: attribution, PushStatus: pushStatus, Payload: payload,
})
err := api.Serve(ctx, listener, handler) // nil after ctx ends and open requests finish
```

- `api.StartupRouter(version)` answers `/api/health` and `/api/version`, and
  503 for every other path, while the store opens.
- `api.Serve` waits for open requests without a deadline, like axum. Main
  owns the 5-second shutdown window.
- Main refreshes the memory snapshot every 500 ms:
  `memory.Set(sampler.SampleMemory())`.
- `api.MaxConcurrentHistoryQueries` and `api.MaxConcurrentAnalyticsQueries`
  are 8. The router creates the two admission limits itself.

## Routing

The router is a small matcher, not `ServeMux`. `ServeMux` cleans paths with a
301, decodes segments before it matches them, and writes a `text/plain` body
on 405. All three differ from axum. The Go router does what axum 0.8 did,
checked against the Rust binary:

- Routes match the raw path from the request line, still percent-encoded.
  `/api/%68ealth` and `/api//health` are 404, and `/api/./health` is not
  normalized.
- A parameter matches one segment, including an empty one:
  `/api/container//cpu/history` is a 200 with `[]`.
- The bearer check wraps every route and the 404 fallback. `/api/health` and
  `/api/version` are public by exact raw path.
- GET routes answer HEAD with the GET headers and no body. Other methods get
  405, `Allow: GET,HEAD` and an empty body. The 401 for such a method also
  carries `Allow`.
- A path parameter that is not UTF-8 after percent-decoding is a 400
  `text/plain` ``Invalid URL: Invalid UTF-8 in `containerId` ``. A known
  query key given twice is a 400 ``Failed to deserialize query string:
  duplicate field `from` ``. Path errors come before query errors, and both
  come before the traffic `404 traffic analytics not enabled`.
- Query decoding follows serde_urlencoded: `+` is a space, a bad `%` escape
  stays literal, invalid UTF-8 becomes U+FFFD, and unknown keys are ignored.
  `limit` accepts a leading `+`, like Rust `usize::from_str`.
- Dates accept a four-digit year with an optional sign, and the year must be
  between -9999 and 9999, as the `time` crate without `large-dates` does.
  `+009999` is rejected.

## Checked against the Rust binary

- `scripts/go-port/diff-http.sh target/release/sentinel <go>`: 384/384 PASS,
  39/39 operations. The reverse order also gives 384/384 PASS. The Go binary
  was a throwaway main in `/tmp` that wires config, store, traffic
  compaction and api like `src/main.rs`. A planted SQL change on B failed both
  checked cases, so the run compared the Go side.
- 44 routing and validation probes with curl `--path-as-is` gave the same
  status, `Content-Type`, `Allow`, `Content-Length` and body. One probe
  differs; see below.
- 22 `from` values (after the signed-year fix) and 8 `human_friendly_time`
  timestamps at the year limits gave the same results.

## Differences

- A path with an invalid percent escape (`/api/container/%zz/cpu/history`)
  is a 400 from net/http before any handler runs. axum served it (200,
  `[]`). Only a hand-built request can contain it.
- Header names are written in canonical case and in a different order. The
  values are the same.
- `/api/push-payload` when Docker is unreachable: the body is the fixed
  `{"error":"Internal server error"}` in both binaries, because Rust
  `internal_error` only logs the cause. The gap listed in `diff-http.md`
  therefore does not exist. Only the logged text differs.
- A server-wide breakdown read logs its truncation warning under the
  `breakdown` label, where Rust used `server_breakdown`. This affects logs
  only.
