use super::*;
use axum::body::Body;
use axum::http::Request;
use http_body_util::BodyExt;
use std::net::{IpAddr, Ipv4Addr};
use store::traffic::AnalyticsStore;
use tower::ServiceExt;
use traffic::sketches::{LatencyDigest, Uniques};

/// 2023-11-14T22:13:20Z. Both seeded buckets sit inside RANGE below.
const BUCKET: i64 = 1_700_000_000_000;
const NEXT_BUCKET: i64 = BUCKET + 60_000;
/// A 1h window around `BUCKET` (2023-11-14T22:13:20Z). The union read still
/// picks these rows up out of the `1m` tier (the only one `flush_window`
/// writes); the empty `1h`/`1d` reads contribute nothing.
const RANGE: &str = "from=2023-11-14T22:00:00Z&to=2023-11-14T23:00:00Z";

fn digest_bytes(values: &[f64]) -> Vec<u8> {
    let mut d = LatencyDigest::new();
    d.add(values);
    d.to_bytes()
}

fn uniques_bytes(range: std::ops::Range<u32>) -> Vec<u8> {
    let mut u = Uniques::new();
    for i in range {
        u.add_ip(IpAddr::V4(Ipv4Addr::from(i)));
    }
    u.to_bytes()
}

fn ramp(lo: u32, hi: u32) -> Vec<f64> {
    (lo..=hi).map(f64::from).collect()
}

fn stats(
    bucket: i64,
    app: &str,
    host: &str,
    requests: i64,
    latency: Vec<u8>,
    uniques: Vec<u8>,
) -> StatsRow {
    StatsRow {
        bucket,
        app: app.into(),
        host: host.into(),
        requests,
        bytes_in: requests * 10,
        bytes_out: requests * 100,
        s2xx: requests - 2,
        s3xx: 1,
        s4xx: 1,
        s5xx: 0,
        latency_tdigest: latency,
        uniques_hll: uniques,
    }
}

fn path_row(bucket: i64, app: &str, path: &str, requests: i64, latency: Vec<u8>) -> PathRow {
    PathRow {
        bucket,
        app: app.into(),
        path: path.into(),
        requests,
        bytes_out: requests * 100,
        s4xx: 2,
        s5xx: 1,
        latency_tdigest: latency,
    }
}

#[test]
fn top_paths_returns_error_counts() {
    let rows = vec![
        path_row(0, "app", "/checkout", 4, LatencyDigest::new().to_bytes()),
        path_row(
            60_000,
            "app",
            "/checkout",
            6,
            LatencyDigest::new().to_bytes(),
        ),
    ];

    let paths = top_paths(rows, 10);

    assert_eq!(paths.len(), 1);
    assert_eq!(paths[0].requests, 10);
    assert_eq!(paths[0].s4xx, 4);
    assert_eq!(paths[0].s5xx, 2);
}

fn bd(bucket: i64, app: &str, value: &str, requests: i64) -> BreakdownRow {
    BreakdownRow {
        bucket,
        app: app.into(),
        dimension: "country".into(),
        value: value.into(),
        requests,
        bytes_out: requests * 100,
    }
}

/// Two hosts of `app-a` in one bucket plus a second bucket's paths and
/// breakdown, so grouping across buckets is exercised for real.
fn seeded() -> AnalyticsStore {
    let a = AnalyticsStore::open_in_memory().unwrap();
    a.flush_window(
        &[
            stats(
                BUCKET,
                "app-a",
                "h1",
                10,
                digest_bytes(&ramp(1, 100)),
                uniques_bytes(0..500),
            ),
            stats(
                BUCKET,
                "app-a",
                "h2",
                30,
                digest_bytes(&ramp(101, 200)),
                uniques_bytes(250..750),
            ),
            stats(
                BUCKET,
                "app-b",
                "h1",
                7,
                digest_bytes(&ramp(1, 10)),
                uniques_bytes(0..10),
            ),
        ],
        &[
            path_row(BUCKET, "app-a", "/a", 5, digest_bytes(&ramp(1, 10))),
            path_row(BUCKET, "app-a", "/b", 2, digest_bytes(&ramp(1, 10))),
            path_row(NEXT_BUCKET, "app-a", "/a", 3, digest_bytes(&ramp(1, 10))),
            path_row(NEXT_BUCKET, "app-a", "/b", 20, digest_bytes(&ramp(1, 10))),
            // app-b shares path `/a`, so server-wide grouping must merge it.
            path_row(BUCKET, "app-b", "/a", 4, digest_bytes(&ramp(1, 10))),
        ],
        &[
            bd(BUCKET, "app-a", "US", 5),
            bd(BUCKET, "app-a", "DE", 3),
            bd(NEXT_BUCKET, "app-a", "US", 4),
            bd(NEXT_BUCKET, "app-a", "FR", 10),
            // app-b shares dimension value `US`, merged server-wide.
            bd(BUCKET, "app-b", "US", 6),
        ],
    )
    .unwrap();
    a
}

fn city_bd(bucket: i64, app: &str, value: &str, requests: i64) -> BreakdownRow {
    BreakdownRow {
        dimension: "city".into(),
        ..bd(bucket, app, value, requests)
    }
}

/// `seeded()` plus city rows: Berlin on two apps and two buckets with
/// coordinates, a city and an `__other__` row with none.
fn seeded_cities() -> AnalyticsStore {
    let a = seeded();
    a.flush_window(
        &[],
        &[],
        &[
            city_bd(BUCKET, "app-a", "DE|BE|Berlin", 5),
            city_bd(NEXT_BUCKET, "app-a", "DE|BE|Berlin", 4),
            city_bd(BUCKET, "app-a", "SG||Singapore", 2),
            city_bd(BUCKET, "app-a", "__other__", 1),
            city_bd(BUCKET, "app-b", "DE|BE|Berlin", 6),
        ],
    )
    .unwrap();
    a.record_city_coords(&[store::traffic::CityCoordRow {
        value: "DE|BE|Berlin".into(),
        lat: 52.52,
        lon: 13.405,
    }])
    .unwrap();
    a
}

async fn get_cities(uri: &str) -> (StatusCode, serde_json::Value) {
    get_with(state(Some(seeded_cities())), uri).await
}

fn state(analytics: Option<AnalyticsStore>) -> Arc<AppState> {
    let mut config = config::Config::load_for_test();
    config.token = "secret".into();
    Arc::new(AppState {
        auth_header: format!("Bearer {}", config.token),
        config: Arc::new(config),
        store: store::Store::open_in_memory().unwrap(),
        sampler: Arc::new(tokio::sync::Mutex::new(collector::HostSampler::new())),
        memory: Arc::new(crate::CachedMemory::new(
            collector::HostSampler::new().sample_memory(),
        )),
        history_queries: Arc::new(tokio::sync::Semaphore::new(
            crate::MAX_CONCURRENT_HISTORY_QUERIES,
        )),
        analytics_queries: Arc::new(tokio::sync::Semaphore::new(
            crate::MAX_CONCURRENT_ANALYTICS_QUERIES,
        )),
        analytics,
        geoip_attribution: Arc::new(std::sync::RwLock::new(None)),
        push_status: Default::default(),
        payload: push::PayloadBuilder::new(
            docker::DockerClient::new().unwrap(),
            store::Store::open_in_memory().unwrap(),
            crate::routes::summary::host_summary_json,
        ),
    })
}

async fn get_with(state: Arc<AppState>, uri: &str) -> (StatusCode, serde_json::Value) {
    let res = crate::router(state)
        .oneshot(
            Request::builder()
                .uri(uri)
                .header("Authorization", "Bearer secret")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let status = res.status();
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null),
    )
}

async fn get(uri: &str) -> (StatusCode, serde_json::Value) {
    get_with(state(Some(seeded())), uri).await
}

#[test]
fn tier_reads_cover_every_tier_floored_to_its_bucket() {
    // BUCKET (2023-11-14T22:13:20Z) is mid-minute, mid-hour, and mid-day, so
    // each tier's flooring is visible and distinct.
    let from = BUCKET;
    let to = BUCKET + HOUR_MS;
    let reads = tier_reads(from, to);

    // One read per tier, finest first, each ending at the raw `to`.
    assert_eq!(reads[0].0, Tier::M1);
    assert_eq!(reads[1].0, Tier::H1);
    assert_eq!(reads[2].0, Tier::D1);
    for (_, _, hi) in reads {
        assert_eq!(hi, to, "every tier read runs to the requested end");
    }

    // Each low bound is `from` floored to that tier's bucket width, so a range
    // starting partway through a coarse bucket still includes that bucket
    // instead of silently dropping it.
    assert_eq!(reads[0].1, (from / MIN_MS) * MIN_MS);
    assert_eq!(reads[1].1, (from / HOUR_MS) * HOUR_MS);
    assert_eq!(reads[2].1, (from / DAY_MS) * DAY_MS);
    assert!(
        reads[2].1 <= reads[1].1 && reads[1].1 <= reads[0].1 && reads[0].1 <= from,
        "coarser tiers floor to an earlier-or-equal boundary"
    );
}

/// The whole point of the union: compaction splits a range's data across tiers
/// (current hour in `1m`, an already-folded hour in `1h`, an older day in
/// `1d`), and one query spanning all three must sum every part *exactly once*.
/// This is what makes a "last hour" query whole right after a compaction sweep,
/// and what stops the default all-history query from reading an empty coarse
/// tier — the two bugs the single-tier routing had.
#[tokio::test]
async fn a_range_split_across_tiers_is_summed_not_dropped() {
    let a = AnalyticsStore::open_in_memory().unwrap();
    // Each row written into the tier compaction would have left it in; the
    // buckets are aligned and disjoint, exactly as the moving compaction keeps
    // them at steady state.
    a.write_rows(
        Tier::D1,
        &[stats(0, "app-a", "h", 100, digest_bytes(&[1.0]), vec![])],
        &[],
        &[],
    )
    .unwrap();
    a.write_rows(
        Tier::H1,
        &[stats(
            DAY_MS,
            "app-a",
            "h",
            20,
            digest_bytes(&[1.0]),
            vec![],
        )],
        &[],
        &[],
    )
    .unwrap();
    a.flush_window(
        &[stats(
            DAY_MS + HOUR_MS,
            "app-a",
            "h",
            3,
            digest_bytes(&[1.0]),
            vec![],
        )],
        &[],
        &[],
    )
    .unwrap();

    // `from` omitted (all history) with a far-future `to` so the range covers
    // all three buckets regardless of the wall clock.
    let (s, j) = get_with(
        state(Some(a)),
        "/api/app/app-a/traffic/overview?to=2100-01-01T00:00:00Z",
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(
        j["requests"], 123,
        "100 (1d) + 20 (1h) + 3 (1m) must all be summed across tiers"
    );
}

#[tokio::test]
async fn apps_lists_recorded_apps() {
    let (s, j) = get("/api/traffic/apps").await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(j, serde_json::json!(["app-a", "app-b"]));
}

#[tokio::test]
async fn attribution_is_null_when_geoip_has_not_resolved_yet() {
    // Mirrors real startup: the cell is created empty and only ever
    // filled in once GeoIp::bootstrap succeeds, which can take a while
    // (or never happen, e.g. GEOIP_ENABLED=false).
    let (s, j) = get("/api/traffic/attribution").await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(j["attribution"], serde_json::Value::Null);
}

#[tokio::test]
async fn attribution_reports_the_resolved_string() {
    let st = state(Some(seeded()));
    *st.geoip_attribution.write().unwrap() =
        Some("IP Geolocation by DB-IP (https://db-ip.com)".to_string());
    let (s, j) = get_with(st, "/api/traffic/attribution").await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(
        j["attribution"],
        "IP Geolocation by DB-IP (https://db-ip.com)"
    );
}

#[tokio::test]
async fn attribution_reflects_a_later_source_swap_not_the_boot_value() {
    // Regression test for the write-once `OnceLock` design: a GeoIP
    // refresh can swap which source is active (mirror <-> DB-IP
    // fallback) well after boot, and `AppState::geoip_attribution` must
    // be re-writable so the endpoint tracks the *current* source rather
    // than freezing whatever was true at startup. Writing twice with
    // different values, as a real bootstrap-then-refresh-swap sequence
    // would, proves the cell picks up the second write.
    let st = state(Some(seeded()));
    *st.geoip_attribution.write().unwrap() =
        Some("This product includes GeoLite2 data created by MaxMind, available from https://www.maxmind.com".to_string());
    *st.geoip_attribution.write().unwrap() =
        Some("IP Geolocation by DB-IP (https://db-ip.com)".to_string());
    let (s, j) = get_with(st, "/api/traffic/attribution").await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(
        j["attribution"], "IP Geolocation by DB-IP (https://db-ip.com)",
        "the endpoint must report the latest write, not the first"
    );
}

#[tokio::test]
async fn overview_merges_every_host_of_the_app() {
    let (s, j) = get(&format!("/api/app/app-a/traffic/overview?{RANGE}")).await;
    assert_eq!(s, StatusCode::OK);

    assert_eq!(j["requests"], 40, "10 (h1) + 30 (h2)");
    assert_eq!(j["bytes_in"], 400);
    assert_eq!(j["bytes_out"], 4000);
    assert_eq!(j["status"]["s2xx"], 36, "8 + 28");
    assert_eq!(j["status"]["s3xx"], 2);
    assert_eq!(j["status"]["s4xx"], 2);
    assert_eq!(j["status"]["s5xx"], 0);

    // h1 saw latencies 1..=100, h2 saw 101..=200: the merged digest must
    // describe 1..=200, not either half alone.
    let p50 = j["latency"]["p50"].as_f64().unwrap();
    let p95 = j["latency"]["p95"].as_f64().unwrap();
    let p99 = j["latency"]["p99"].as_f64().unwrap();
    assert!((90.0..=112.0).contains(&p50), "p50 was {p50}");
    assert!((180.0..=200.0).contains(&p95), "p95 was {p95}");
    assert!(p99 >= p95 && p99 <= 201.0, "p99 was {p99}");

    // 0..500 unioned with 250..750 is 750 distinct IPs; HLL++ at
    // precision 14 is well inside 5% of that.
    let uniq = j["unique_visitors"].as_u64().unwrap();
    assert!((712..=788).contains(&uniq), "unique_visitors was {uniq}");
}

#[tokio::test]
async fn overview_of_an_app_without_data_is_zeroed_not_404() {
    let (s, j) = get(&format!("/api/app/nosuch/traffic/overview?{RANGE}")).await;
    assert_eq!(s, StatusCode::OK, "no data in range is not 'not enabled'");
    assert_eq!(j["requests"], 0);
    assert_eq!(j["latency"]["p50"], 0.0);
    assert_eq!(j["unique_visitors"], 0);
}

#[tokio::test]
async fn overview_skips_undecodable_sketches_without_failing() {
    let a = AnalyticsStore::open_in_memory().unwrap();
    a.flush_window(
        &[
            stats(BUCKET, "app-a", "good", 4, digest_bytes(&[50.0; 20]), {
                let mut u = Uniques::new();
                u.add_ip(IpAddr::V4(Ipv4Addr::from(1u32)));
                u.to_bytes()
            }),
            // Truncated postcard varints: neither blob can decode.
            stats(
                BUCKET,
                "app-a",
                "corrupt",
                6,
                vec![0xff, 0xff],
                vec![0xff, 0xff],
            ),
        ],
        &[],
        &[],
    )
    .unwrap();

    let (s, j) = get_with(
        state(Some(a)),
        &format!("/api/app/app-a/traffic/overview?{RANGE}"),
    )
    .await;
    assert_eq!(
        s,
        StatusCode::OK,
        "one corrupt blob must not fail the query"
    );
    assert_eq!(j["requests"], 10, "counters from both rows still count");
    let p50 = j["latency"]["p50"].as_f64().unwrap();
    assert!(
        (49.0..=51.0).contains(&p50),
        "the decodable digest must still drive the quantiles, got {p50}"
    );
    assert_eq!(j["unique_visitors"], 1);
}

#[tokio::test]
async fn paths_sum_across_buckets_and_sort_by_requests() {
    let (s, j) = get(&format!("/api/app/app-a/traffic/paths?{RANGE}")).await;
    assert_eq!(s, StatusCode::OK);
    let rows = j.as_array().unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0]["path"], "/b", "22 requests must outrank /a's 8");
    assert_eq!(rows[0]["app"], "app-a", "every row carries its owning app");
    assert_eq!(rows[0]["requests"], 22);
    assert_eq!(rows[0]["bytes_out"], 2200);
    assert_eq!(rows[1]["path"], "/a");
    assert_eq!(rows[1]["app"], "app-a");
    assert_eq!(rows[1]["requests"], 8);
    assert!(rows[0]["p50"].as_f64().unwrap() > 0.0);
    assert!(rows[0]["p95"].as_f64().unwrap() > 0.0);
    assert!(rows[0].get("p99").is_none(), "p99 is deliberately omitted");
}

#[tokio::test]
async fn paths_limit_applies_after_grouping() {
    let (s, j) = get(&format!("/api/app/app-a/traffic/paths?{RANGE}&limit=1")).await;
    assert_eq!(s, StatusCode::OK);
    let rows = j.as_array().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(
        rows[0]["requests"], 22,
        "the limit must cut the grouped top-N, not the raw bucket rows"
    );
}

#[tokio::test]
async fn breakdown_sums_across_buckets_sorts_and_limits() {
    let (s, j) = get(&format!("/api/app/app-a/traffic/breakdown/country?{RANGE}")).await;
    assert_eq!(s, StatusCode::OK);
    let rows = j.as_array().unwrap();
    assert_eq!(rows.len(), 3);
    // US is 5 + 4 = 9 across two buckets; FR is 10 in one. Summing first
    // is what puts FR ahead of US and DE last.
    assert_eq!(rows[0]["value"], "FR");
    assert_eq!(rows[0]["requests"], 10);
    assert_eq!(rows[1]["value"], "US");
    assert_eq!(rows[1]["requests"], 9);
    assert_eq!(rows[1]["bytes_out"], 900);
    assert_eq!(rows[2]["value"], "DE");

    let (s, j) = get(&format!(
        "/api/app/app-a/traffic/breakdown/country?{RANGE}&limit=2"
    ))
    .await;
    assert_eq!(s, StatusCode::OK);
    let rows = j.as_array().unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0]["value"], "FR");
    assert_eq!(rows[1]["value"], "US");
}

#[tokio::test]
async fn unknown_dimension_returns_an_empty_array() {
    let (s, j) = get(&format!("/api/app/app-a/traffic/breakdown/nosuch?{RANGE}")).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(j, serde_json::json!([]));
}

#[tokio::test]
async fn server_overview_merges_across_all_apps() {
    let (s, j) = get(&format!("/api/traffic/overview?{RANGE}")).await;
    assert_eq!(s, StatusCode::OK);
    // app-a: 10 + 30 = 40, app-b: 7 → 47 across every app/host.
    assert_eq!(j["requests"], 47);
    assert_eq!(j["bytes_in"], 470);
    assert_eq!(j["bytes_out"], 4700);
    assert_eq!(j["status"]["s2xx"], 41, "36 (app-a) + 5 (app-b)");
    assert_eq!(j["status"]["s3xx"], 3);
    assert_eq!(j["status"]["s4xx"], 3);
    assert_eq!(j["status"]["s5xx"], 0);
    // app-a hosts cover IPs 0..750; app-b's 0..10 is a subset, so the union is
    // still ~750 distinct visitors.
    let uniq = j["unique_visitors"].as_u64().unwrap();
    assert!((712..=788).contains(&uniq), "unique_visitors was {uniq}");
}

#[tokio::test]
async fn server_paths_keep_apps_separate_with_per_app_attribution() {
    // `/a` is served by both app-a (8) and app-b (4). Keyed by (app, path),
    // the server-wide endpoint must return two distinct `/a` rows — one per
    // app — instead of merging them into a single 12-request row, so a UI can
    // map each path back to its owning app.
    let (s, j) = get(&format!("/api/traffic/paths?{RANGE}")).await;
    assert_eq!(s, StatusCode::OK);
    let rows = j.as_array().unwrap();
    assert_eq!(rows.len(), 3, "/a is not merged across apps");

    assert_eq!(rows[0]["path"], "/b", "app-a's 22 still leads");
    assert_eq!(rows[0]["app"], "app-a");
    assert_eq!(rows[0]["requests"], 22);

    // Both `/a` rows follow; requests desc then the (app, path) tie-break puts
    // app-a's 8 ahead of app-b's 4.
    assert_eq!(rows[1]["path"], "/a");
    assert_eq!(rows[1]["app"], "app-a");
    assert_eq!(rows[1]["requests"], 8);

    assert_eq!(rows[2]["path"], "/a");
    assert_eq!(rows[2]["app"], "app-b");
    assert_eq!(
        rows[2]["requests"], 4,
        "app-b's /a stays its own row, attributed to app-b"
    );
}

#[tokio::test]
async fn server_breakdown_merges_a_dimension_across_apps() {
    let (s, j) = get(&format!("/api/traffic/breakdown/country?{RANGE}")).await;
    assert_eq!(s, StatusCode::OK);
    let rows = j.as_array().unwrap();
    assert_eq!(rows.len(), 3);
    assert_eq!(rows[0]["value"], "US", "9 (app-a) + 6 (app-b) = 15 leads");
    assert_eq!(rows[0]["requests"], 15);
    assert_eq!(rows[1]["value"], "FR");
    assert_eq!(rows[1]["requests"], 10);
    assert_eq!(rows[2]["value"], "DE");
}

#[tokio::test]
async fn server_breakdown_unknown_dimension_is_empty() {
    let (s, j) = get(&format!("/api/traffic/breakdown/nosuch?{RANGE}")).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(j, serde_json::json!([]));
}

#[tokio::test]
async fn every_endpoint_404s_when_analytics_is_disabled() {
    for uri in [
        "/api/traffic/apps",
        "/api/app/app-a/traffic/overview",
        "/api/app/app-a/traffic/paths",
        "/api/app/app-a/traffic/breakdown/country",
        "/api/traffic/overview",
        "/api/traffic/paths",
        "/api/traffic/breakdown/country",
        "/api/traffic/attribution",
        "/api/traffic/dashboard",
        "/api/app/app-a/traffic/dashboard",
    ] {
        let (s, j) = get_with(state(None), uri).await;
        assert_eq!(s, StatusCode::NOT_FOUND, "{uri}");
        assert_eq!(j["error"], "traffic analytics not enabled", "{uri}");
    }
}

#[tokio::test]
async fn malformed_bounds_and_limits_are_rejected() {
    for uri in [
        "/api/app/app-a/traffic/overview?from=bogus",
        "/api/app/app-a/traffic/paths?to=bogus",
        "/api/app/app-a/traffic/paths?limit=abc",
        "/api/app/app-a/traffic/breakdown/country?limit=0",
    ] {
        let (s, _) = get(uri).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{uri}");
    }
}

/// `?from=&to=&limit=` (a caller interpolating empty optionals) must be
/// treated as absent, exactly as `resolve_range` already does for the
/// host endpoints — never rejected as malformed.
#[tokio::test]
async fn empty_query_values_fall_back_to_defaults() {
    let (s, j) = get(&format!("/api/app/app-a/traffic/paths?{RANGE}&limit=")).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(
        j.as_array().unwrap().len(),
        2,
        "an empty limit must fall back to the default, not cap at 0"
    );

    let (s, _) = get("/api/app/app-a/traffic/paths?from=&to=&limit=").await;
    assert_eq!(s, StatusCode::OK, "empty bounds must default, not 400");
}

/// A day of minute-resolution traffic, put through the *real* hourly
/// compaction sweep, must still be fully visible to a day-wide query.
///
/// This is the regression test for the tier-selection bug. `compact_1m_to_1h`
/// deletes the `1m` rows for every window it folds into `1h` — that delete is
/// the watermark that keeps a re-compaction from double-counting, so it is
/// deliberate and load-bearing. Single-tier routing that picked `1m` for this
/// span would read a table compaction had already emptied: the fixture would
/// come back as `requests: 0` at HTTP 200, i.e. "no traffic" for a day that had
/// 240 requests. The union read instead sums the `1h` rows compaction produced.
#[tokio::test]
async fn a_day_wide_query_sees_data_the_hourly_compaction_has_already_swept() {
    const HOURS: i64 = 24;
    const PER_HOUR: i64 = 10;
    // 2023-11-14T00:00:00Z, hour-aligned so each hour is a whole bucket.
    const START: i64 = 1_699_920_000_000;

    let a = AnalyticsStore::open_in_memory().unwrap();
    let rows: Vec<StatsRow> = (0..HOURS)
        .map(|h| {
            stats(
                START + h * HOUR_MS,
                "app-a",
                "h1",
                PER_HOUR,
                digest_bytes(&ramp(1, 10)),
                uniques_bytes(0..10),
            )
        })
        .collect();
    a.flush_window(&rows, &[], &[]).unwrap();

    // The real sweep, not a stand-in: every one of these hours is closed
    // as of `now`, so all of them roll into `1h` and their `1m` rows go.
    let now = START + HOURS * HOUR_MS + HOUR_MS;
    traffic::compaction::compact_1m_to_1h(&a, now, 50).unwrap();
    assert!(
        a.stats_range(Tier::M1, "app-a", START, now)
            .unwrap()
            .is_empty(),
        "compaction must have emptied the 1m tier — that premise is the whole bug"
    );

    let (s, j) = get_with(
        state(Some(a)),
        "/api/app/app-a/traffic/overview?from=2023-11-14T00:00:00Z&to=2023-11-15T00:00:00Z",
    )
    .await;

    assert_eq!(s, StatusCode::OK);
    assert_eq!(
        j["requests"],
        HOURS * PER_HOUR,
        "the union's 1h read must surface the data compaction moved out of 1m"
    );
}

/// 2023-11-14T00:00:00Z, the start of WIDE_RANGE below.
const WIDE_FROM: i64 = 1_699_920_000_000;
/// 119 one-minute buckets of `1m` data — a deep window whose rows all come
/// from the finest tier's read (the `1h`/`1d` reads over the same range are
/// empty here).
const WIDE_BUCKETS: i64 = 119;
const WIDE_RANGE: &str = "from=2023-11-14T00:00:00Z&to=2023-11-14T01:59:00Z";
/// Distinct paths per bucket, just under the configured `topn` (50) —
/// the aggregator caps a `1m` bucket at `topn` (+ `__other__`), so this is
/// a genuinely full-depth window rather than an impossible one.
const WIDE_PATHS: i64 = 40;

/// A full-depth worst case for the `1m` tier: every bucket of the widest
/// window that tier can now be asked for carrying a full set of per-path
/// rows. `paths_range` orders by bucket ascending, so anything the SQL
/// LIMIT discards is the *most recent* data — truncation here would be
/// both silent and biased towards losing the newest buckets.
#[tokio::test]
async fn a_full_width_1m_window_is_not_truncated_by_the_scan_limit() {
    let a = AnalyticsStore::open_in_memory().unwrap();
    let latency = digest_bytes(&[5.0]);
    let mut rows = Vec::with_capacity((WIDE_BUCKETS * WIDE_PATHS) as usize);
    for b in 0..WIDE_BUCKETS {
        for p in 0..WIDE_PATHS {
            rows.push(path_row(
                WIDE_FROM + b * 60_000,
                "app-a",
                &format!("/p{p}"),
                1,
                latency.clone(),
            ));
        }
    }
    a.flush_window(&[], &rows, &[]).unwrap();

    let (s, j) = get_with(
        state(Some(a)),
        &format!("/api/app/app-a/traffic/paths?{WIDE_RANGE}&limit=1000"),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let out = j.as_array().unwrap();
    assert_eq!(out.len(), WIDE_PATHS as usize, "every path must survive");
    for row in out {
        assert_eq!(
            row["requests"], WIDE_BUCKETS,
            "{} lost buckets to truncation",
            row["path"]
        );
    }
}

/// 696 one-hour buckets of `1h` data (29 days). Over this range the union's
/// `1h` read carries every row; the `1m`/`1d` reads are empty.
const COARSE_BUCKETS: i64 = 29 * 24;
const COARSE_RANGE: &str = "from=2023-11-14T00:00:00Z&to=2023-12-13T00:00:00Z";
/// Distinct paths per *coarse* bucket. Above the configured `topn` (50)
/// and below the compaction floor (200), i.e. squarely in the band a
/// `buckets × (topn + 1)` budget wrongly rules out. 150 × 696 = 104,400
/// rows: over the 100_000 fixed budget the scan was once capped at, and
/// under the tier-aware budget of 696 × 201 = 139,896.
const COARSE_PATHS: i64 = 150;

/// Compaction re-caps each coarse `(bucket, app)` group at
/// `effective_topn(topn)`, not at `topn` — a 1h bucket unions up to 60
/// minute buckets, so it legitimately holds more distinct paths than any
/// one of them. A budget of `buckets × (topn + 1)` therefore undersizes
/// the `1h`/`1d` tiers, and since `paths_range` orders by bucket ascending
/// the rows the SQL LIMIT drops are the *newest* ones.
#[tokio::test]
async fn a_compacted_1h_window_is_not_truncated_by_the_scan_limit() {
    let a = AnalyticsStore::open_in_memory().unwrap();
    let latency = digest_bytes(&[5.0]);
    let mut rows = Vec::with_capacity((COARSE_BUCKETS * COARSE_PATHS) as usize);
    for b in 0..COARSE_BUCKETS {
        for p in 0..COARSE_PATHS {
            rows.push(path_row(
                WIDE_FROM + b * HOUR_MS,
                "app-a",
                &format!("/p{p}"),
                1,
                latency.clone(),
            ));
        }
    }
    // These are compaction's output, so they go straight into the `1h`
    // tier — `flush_window` only ever writes `1m`.
    a.write_rows(Tier::H1, &[], &rows, &[]).unwrap();
    assert!(
        rows.len() as i64 > COARSE_BUCKETS * 51,
        "the fixture must exceed a topn-sized budget to be a regression test"
    );
    assert!(
        rows.len() > 100_000,
        "…and the old fixed 100_000-row budget too"
    );

    let (s, j) = get_with(
        state(Some(a)),
        &format!("/api/app/app-a/traffic/paths?{COARSE_RANGE}&limit=1000"),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let out = j.as_array().unwrap();
    assert_eq!(out.len(), COARSE_PATHS as usize, "every path must survive");
    for row in out {
        assert_eq!(
            row["requests"], COARSE_BUCKETS,
            "{} lost buckets to truncation",
            row["path"]
        );
    }
}

/// Proves the incremental fold in [`top_paths`] is behaviourally identical
/// to the all-at-once merge it replaced: every bucket's latencies have to
/// reach the final digest, not just the last one folded in.
#[test]
fn top_paths_merges_the_latencies_of_every_bucket() {
    let rows = vec![
        path_row(BUCKET, "app-a", "/a", 1, digest_bytes(&ramp(1, 50))),
        path_row(
            BUCKET + 60_000,
            "app-a",
            "/a",
            1,
            digest_bytes(&ramp(51, 100)),
        ),
        path_row(
            BUCKET + 120_000,
            "app-a",
            "/a",
            1,
            digest_bytes(&ramp(101, 150)),
        ),
        path_row(
            BUCKET + 180_000,
            "app-a",
            "/a",
            1,
            digest_bytes(&ramp(151, 200)),
        ),
    ];
    let out = top_paths(rows, 10);
    assert_eq!(out.len(), 1);
    // 1..=200 across four buckets: a digest holding only the last bucket
    // (151..=200) would put p50 near 175, and one holding only the first
    // would put p95 near 48.
    assert!(
        (90.0..=112.0).contains(&out[0].p50),
        "p50 was {}, which is not the median of 1..=200",
        out[0].p50
    );
    assert!(
        (180.0..=200.0).contains(&out[0].p95),
        "p95 was {}, which is not the p95 of 1..=200",
        out[0].p95
    );
}

/// Regression test for the default-view bug. Omitting `from` asks for all of
/// history, which the old single-tier routing answered from the `1d` tier
/// alone — so a fresh agent's `1m` rows were invisible until a daily compaction
/// ran, leaving the default dashboard empty for up to 24h. The union read
/// surfaces those rows immediately, and still sums whatever the `1d` tier
/// already holds.
#[tokio::test]
async fn an_unbounded_range_sees_fresh_1m_data_immediately() {
    // `seeded()` only ever flushed to `1m`; the default (all-history) query
    // must still return it rather than an empty body.
    let (s, j) = get("/api/app/app-a/traffic/paths").await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(
        j.as_array().unwrap().len(),
        2,
        "freshly flushed 1m rows must show without waiting for compaction"
    );

    // A `1d` row for the same app is summed in alongside the `1m` rows.
    let a = seeded();
    a.write_rows(
        Tier::D1,
        &[],
        &[path_row(0, "app-a", "/c", 5, digest_bytes(&ramp(1, 10)))],
        &[],
    )
    .unwrap();
    let (s, j) = get_with(state(Some(a)), "/api/app/app-a/traffic/paths").await;
    assert_eq!(s, StatusCode::OK);
    let paths: Vec<&str> = j
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["path"].as_str().unwrap())
        .collect();
    assert!(
        paths.contains(&"/a") && paths.contains(&"/b") && paths.contains(&"/c"),
        "1m (/a, /b) and 1d (/c) rows must all appear: {paths:?}"
    );
}

/// Minimal `StatsRow` with explicit status counts; sketch BLOBs are unused by
/// `aggregate_series` so they are left empty.
fn srow(bucket: i64, s2xx: i64, s3xx: i64, s4xx: i64, s5xx: i64) -> StatsRow {
    StatsRow {
        bucket,
        app: "a".into(),
        host: "h".into(),
        requests: 0,
        bytes_in: 0,
        bytes_out: 0,
        s2xx,
        s3xx,
        s4xx,
        s5xx,
        latency_tdigest: Vec::new(),
        uniques_hll: Vec::new(),
    }
}

/// `Response` is not `Debug`, so `Result::unwrap` won't compile; unwrap the Ok
/// side by hand.
fn ok_series(r: Result<(i64, usize), Response>) -> (i64, usize) {
    match r {
        Ok(v) => v,
        Err(_) => panic!("expected Ok"),
    }
}

#[test]
fn resolve_series_maps_range_to_width_and_count() {
    assert_eq!(ok_series(resolve_series(None)), (HOUR_MS, 24));
    assert_eq!(ok_series(resolve_series(Some(""))), (HOUR_MS, 24));
    assert_eq!(ok_series(resolve_series(Some("24h"))), (HOUR_MS, 24));
    assert_eq!(ok_series(resolve_series(Some("7d"))), (DAY_MS, 7));
    assert_eq!(ok_series(resolve_series(Some("30d"))), (DAY_MS, 30));
    assert!(resolve_series(Some("bogus")).is_err());
}

#[test]
fn tier_reads_for_excludes_daily_at_hourly_width() {
    let hourly = tier_reads_for(HOUR_MS, 0, HOUR_MS);
    assert_eq!(hourly.len(), 2);
    assert_eq!(hourly[0].0, Tier::M1);
    assert_eq!(hourly[1].0, Tier::H1);

    let daily = tier_reads_for(DAY_MS, 0, DAY_MS);
    assert_eq!(daily.len(), 3);
    assert_eq!(daily[2].0, Tier::D1);
}

#[test]
fn aggregate_series_zero_fills_sums_and_drops_out_of_range() {
    let now = 5 * HOUR_MS + 1234; // mid-hour; end bucket = 5*HOUR
    let rows = vec![
        srow(4 * HOUR_MS + 30_000, 10, 1, 0, 0), // floors to 4*HOUR -> idx 1
        srow(4 * HOUR_MS + 90_000, 5, 0, 2, 0),  // same hour bucket -> summed
        srow(5 * HOUR_MS, 7, 0, 0, 3),           // idx 2
        srow(2 * HOUR_MS, 99, 99, 99, 99),       // before window -> dropped
    ];
    let out = aggregate_series(rows, now, HOUR_MS, 3);

    assert_eq!(out.len(), 3);
    // Bucket 0 (3*HOUR) had no rows -> zero-filled.
    assert_eq!(out[0].bucket, 3 * HOUR_MS);
    assert_eq!(
        (out[0].s2xx, out[0].s3xx, out[0].s4xx, out[0].s5xx),
        (0, 0, 0, 0)
    );
    // Bucket 1 (4*HOUR) sums the two rows in that hour.
    assert_eq!(out[1].bucket, 4 * HOUR_MS);
    assert_eq!(
        (out[1].s2xx, out[1].s3xx, out[1].s4xx, out[1].s5xx),
        (15, 1, 2, 0)
    );
    // Bucket 2 (5*HOUR).
    assert_eq!(out[2].bucket, 5 * HOUR_MS);
    assert_eq!(
        (out[2].s2xx, out[2].s3xx, out[2].s4xx, out[2].s5xx),
        (7, 0, 0, 3)
    );
}

#[test]
fn aggregate_series_sums_counters_and_merges_sketches_per_bucket() {
    let now = 5 * HOUR_MS + 1234; // end bucket = 5*HOUR
    // Two rows land in the 4*HOUR bucket with disjoint IP sets (0..100 and
    // 100..200): a per-bucket HLL union must estimate ~200 distinct, not 100.
    let rows = vec![
        stats(
            4 * HOUR_MS + 30_000,
            "a",
            "h",
            10,
            digest_bytes(&ramp(1, 200)),
            uniques_bytes(0..100),
        ),
        stats(
            4 * HOUR_MS + 90_000,
            "a",
            "h",
            5,
            digest_bytes(&ramp(1, 200)),
            uniques_bytes(100..200),
        ),
    ];
    let out = aggregate_series(rows, now, HOUR_MS, 3);

    // Bucket 0 (3*HOUR): no rows -> everything zero, sketch estimates zero.
    assert_eq!(out[0].requests, 0);
    assert_eq!(out[0].unique_visitors, 0);
    assert_eq!(out[0].p95, 0.0);

    // Bucket 1 (4*HOUR): counters sum across the two rows.
    let b = &out[1];
    assert_eq!(b.requests, 15);
    assert_eq!(b.bytes_in, 150); // requests*10 summed: 100 + 50
    assert_eq!(b.bytes_out, 1500); // requests*100 summed: 1000 + 500
    // HLL union of the two disjoint sets, ~1-2% error around 200.
    assert!(
        (188..=212).contains(&b.unique_visitors),
        "unique_visitors was {}",
        b.unique_visitors
    );
    // p95 of a 1..=200 ramp is ~190.
    assert!((180.0..=200.0).contains(&b.p95), "p95 was {}", b.p95);
}

#[tokio::test]
async fn server_series_is_fixed_length_and_zero_filled() {
    // Seeded data sits in 2023, far outside any window ending "now", so counts
    // are zero — but the array is always full length.
    let (status, body) = get("/api/traffic/series?range=7d").await;
    assert_eq!(status, StatusCode::OK);
    let arr = body.as_array().expect("array body");
    assert_eq!(arr.len(), 7);
    for b in arr {
        assert!(b["bucket"].is_i64());
        assert_eq!(b["s2xx"], 0);
        assert_eq!(b["s3xx"], 0);
        assert_eq!(b["s4xx"], 0);
        assert_eq!(b["s5xx"], 0);
    }
}

#[tokio::test]
async fn server_series_defaults_to_24_hourly_buckets() {
    let (status, body) = get("/api/traffic/series").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body.as_array().expect("array body").len(), 24);
}

#[tokio::test]
async fn app_series_is_fixed_length() {
    let (status, body) = get("/api/app/app-a/traffic/series?range=30d").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body.as_array().expect("array body").len(), 30);
}

#[tokio::test]
async fn series_rejects_unknown_range() {
    let (status, _) = get("/api/traffic/series?range=bogus").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn series_404_when_analytics_disabled() {
    let (status, _) = get_with(state(None), "/api/traffic/series").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

// --- Dashboard --------------------------------------------------------------

/// The server-wide dashboard bundles the exact shapes of the standalone
/// endpoints, so each member must match what its own endpoint returns.
#[tokio::test]
async fn server_dashboard_bundles_every_member() {
    let (s, j) = get(&format!("/api/traffic/dashboard?{RANGE}")).await;
    assert_eq!(s, StatusCode::OK);

    // Overview identical to GET /traffic/overview (47 across every app/host).
    assert_eq!(j["overview"]["requests"], 47);
    assert_eq!(j["overview"]["status"]["s2xx"], 41);

    // Paths identical to GET /traffic/paths: /a stays per-app, 3 rows.
    let paths = j["paths"].as_array().unwrap();
    assert_eq!(paths.len(), 3);
    assert_eq!(paths[0]["path"], "/b");
    assert_eq!(paths[0]["requests"], 22);

    // Breakdowns: all twelve dimensions present; country merged across apps.
    let bds = &j["breakdowns"];
    for dim in [
        "country",
        "city",
        "referer",
        "browser",
        "os",
        "device",
        "protocol",
        "cache",
        "status",
        "agent",
        "ip",
        "useragent",
    ] {
        assert!(bds[dim].is_array(), "breakdown '{dim}' missing");
    }
    let country = bds["country"].as_array().unwrap();
    assert_eq!(country[0]["value"], "US");
    assert_eq!(country[0]["requests"], 15);

    // Series is the fixed-length zero-filled array (default 24h → 24 buckets).
    assert_eq!(j["series"].as_array().unwrap().len(), 24);

    // attribution flattened to the bare value (null here — GeoIP not resolved).
    assert!(j["attribution"].is_null());

    // Leaderboard ranked by requests desc: app-a (40) then app-b (7).
    let apps = j["apps"].as_array().unwrap();
    assert_eq!(apps.len(), 2);
    assert_eq!(apps[0]["uuid"], "app-a");
    assert_eq!(apps[0]["overview"]["requests"], 40);
    assert_eq!(apps[1]["uuid"], "app-b");
    assert_eq!(apps[1]["overview"]["requests"], 7);
}

/// The per-app variant filters every member to one app and omits `apps`.
#[tokio::test]
async fn app_dashboard_filters_and_omits_leaderboard() {
    let (s, j) = get(&format!("/api/app/app-a/traffic/dashboard?{RANGE}")).await;
    assert_eq!(s, StatusCode::OK);

    // app-a only: 10 + 30 = 40, not the 47 that includes app-b.
    assert_eq!(j["overview"]["requests"], 40);
    // Every path row belongs to app-a.
    for p in j["paths"].as_array().unwrap() {
        assert_eq!(p["app"], "app-a");
    }
    // Breakdowns are app-scoped: app-a's country US is 9 (5 + 4), not the 15
    // that includes app-b's 6 — so the dimension is filtered, not server-wide.
    let country = j["breakdowns"]["country"].as_array().unwrap();
    let us = country
        .iter()
        .find(|e| e["value"] == "US")
        .expect("US present");
    assert_eq!(us["requests"], 9, "country breakdown filtered to app-a");
    // Series stays fixed-length (its window is app-filtered through the same
    // Target::App path as overview/paths).
    assert_eq!(j["series"].as_array().unwrap().len(), 24);
    // No leaderboard on the per-app variant.
    assert!(j.get("apps").is_none(), "apps must be omitted for per-app");
}

/// An out-of-range window returns 200 with zeroed/empty members, never 404.
#[tokio::test]
async fn dashboard_empty_range_is_zeroed_not_404() {
    let (s, j) =
        get("/api/traffic/dashboard?from=2000-01-01T00:00:00Z&to=2000-01-02T00:00:00Z").await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(j["overview"]["requests"], 0);
    assert_eq!(j["paths"].as_array().unwrap().len(), 0);
    assert_eq!(j["breakdowns"]["country"].as_array().unwrap().len(), 0);
    // Series stays fixed-length and zero-filled.
    assert_eq!(j["series"].as_array().unwrap().len(), 24);
    // No app had traffic in this range, so the request-ranked leaderboard is
    // empty (idle apps are absent, not zeroed tail entries) — still 200.
    assert_eq!(j["apps"].as_array().unwrap().len(), 0);
}

/// The three limits and the series range are honored, and empty values fall
/// back to defaults rather than 400.
#[tokio::test]
async fn dashboard_honors_limits_and_range() {
    let (s, j) = get(&format!(
        "/api/traffic/dashboard?{RANGE}&paths_limit=1&apps_limit=1&range=7d"
    ))
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(j["paths"].as_array().unwrap().len(), 1, "paths_limit=1");
    assert_eq!(j["apps"].as_array().unwrap().len(), 1, "apps_limit=1");
    assert_eq!(j["series"].as_array().unwrap().len(), 7, "range=7d");

    let (s, _) = get(&format!(
        "/api/traffic/dashboard?{RANGE}&paths_limit=&breakdown_limit=&apps_limit="
    ))
    .await;
    assert_eq!(s, StatusCode::OK, "empty limits must default, not 400");
}

/// Malformed knobs are rejected with 400, matching the per-endpoint routes.
#[tokio::test]
async fn dashboard_rejects_malformed_knobs() {
    for uri in [
        "/api/traffic/dashboard?from=bogus",
        "/api/traffic/dashboard?paths_limit=0",
        "/api/traffic/dashboard?breakdown_limit=abc",
        "/api/traffic/dashboard?apps_limit=0",
        "/api/traffic/dashboard?range=bogus",
    ] {
        let (s, _) = get(uri).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{uri}");
    }
}

/// The per-app variant ignores `apps_limit` (it has no leaderboard), so even
/// an invalid value must not turn into a 400 — the documented contract.
#[tokio::test]
async fn app_dashboard_ignores_invalid_apps_limit() {
    let (s, j) = get(&format!(
        "/api/app/app-a/traffic/dashboard?{RANGE}&apps_limit=0"
    ))
    .await;
    assert_eq!(s, StatusCode::OK);
    assert!(j.get("apps").is_none());
}

// --- Per-resource routes ----------------------------------------------------

/// The resource `res` owns the keys `res` and `res-web`. Both saw the same
/// single client IP. `resx` (no dash) is a different resource and must never
/// be merged in.
fn seeded_resource() -> AnalyticsStore {
    let a = AnalyticsStore::open_in_memory().unwrap();
    a.flush_window(
        &[
            stats(
                BUCKET,
                "res",
                "h1",
                10,
                digest_bytes(&ramp(1, 100)),
                uniques_bytes(5..6),
            ),
            stats(
                NEXT_BUCKET,
                "res-web",
                "h1",
                30,
                digest_bytes(&ramp(101, 200)),
                uniques_bytes(5..6),
            ),
            stats(
                BUCKET,
                "resx",
                "h1",
                1_000,
                digest_bytes(&ramp(5_000, 6_000)),
                uniques_bytes(100..200),
            ),
        ],
        &[
            path_row(BUCKET, "res", "/", 5, digest_bytes(&ramp(1, 10))),
            path_row(NEXT_BUCKET, "res", "/", 1, digest_bytes(&ramp(1, 10))),
            path_row(BUCKET, "res-web", "/", 7, digest_bytes(&ramp(1, 10))),
            path_row(BUCKET, "resx", "/", 900, digest_bytes(&ramp(1, 10))),
        ],
        &[
            bd(BUCKET, "res", "US", 5),
            bd(NEXT_BUCKET, "res-web", "US", 4),
            bd(BUCKET, "res-web", "DE", 3),
            bd(BUCKET, "resx", "US", 100),
        ],
    )
    .unwrap();
    a
}

async fn get_res(uri: &str) -> (StatusCode, serde_json::Value) {
    get_with(state(Some(seeded_resource())), uri).await
}

/// The same visitor on two keys of one resource counts once. Adding the
/// per-key app overviews (what Coolify did before) counts it twice.
#[tokio::test]
async fn resource_overview_unions_visitors_and_merges_latency_across_keys() {
    let (s, j) = get_res(&format!("/api/resource/res/traffic/overview?{RANGE}")).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(j["requests"], 40, "res 10 + res-web 30; resx excluded");
    assert_eq!(j["bytes_in"], 400);
    assert_eq!(j["status"]["s2xx"], 36);
    assert_eq!(j["unique_visitors"], 1, "one IP on two keys is one visitor");

    let mut summed = 0;
    for key in ["res", "res-web"] {
        let (_, a) = get_res(&format!("/api/app/{key}/traffic/overview?{RANGE}")).await;
        summed += a["unique_visitors"].as_u64().unwrap();
    }
    assert_eq!(summed, 2, "the per-key sum double-counts the visitor");

    // Digests merged: `res` alone is 1..=100 ms, `res-web` alone 101..=200 ms.
    let p50 = j["latency"]["p50"].as_f64().unwrap();
    let p99 = j["latency"]["p99"].as_f64().unwrap();
    assert!((90.0..=110.0).contains(&p50), "p50 {p50}");
    assert!((190.0..=200.0).contains(&p99), "p99 {p99}");
}

/// Paths group by `(app, path)`: every entry keeps its real key.
#[tokio::test]
async fn resource_paths_keep_the_real_app_key() {
    let (s, j) = get_res(&format!("/api/resource/res/traffic/paths?{RANGE}")).await;
    assert_eq!(s, StatusCode::OK);
    let rows = j.as_array().unwrap();
    assert_eq!(rows.len(), 2, "{j}");
    assert_eq!(rows[0]["app"], "res-web");
    assert_eq!(rows[0]["path"], "/");
    assert_eq!(rows[0]["requests"], 7);
    assert_eq!(rows[1]["app"], "res");
    assert_eq!(rows[1]["requests"], 6, "res `/` summed across buckets");
}

/// Breakdowns merge by value across the keys; `resx` stays out.
#[tokio::test]
async fn resource_breakdown_merges_values_across_keys() {
    let (s, j) = get_res(&format!(
        "/api/resource/res/traffic/breakdown/country?{RANGE}"
    ))
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(
        j,
        serde_json::json!([
            { "value": "US", "requests": 9, "bytes_out": 900 },
            { "value": "DE", "requests": 3, "bytes_out": 300 },
        ])
    );
}

/// Series: one output bucket holds rows of two keys with the same visitor,
/// so that bucket reports one visitor and the summed requests.
#[tokio::test]
async fn resource_series_unions_visitors_per_bucket() {
    let a = AnalyticsStore::open_in_memory().unwrap();
    let bucket = floor_to(now_ms(), MIN_MS);
    a.flush_window(
        &[
            stats(
                bucket,
                "res",
                "h1",
                10,
                digest_bytes(&ramp(1, 10)),
                uniques_bytes(5..6),
            ),
            stats(
                bucket,
                "res-web",
                "h2",
                20,
                digest_bytes(&ramp(1, 10)),
                uniques_bytes(5..6),
            ),
            stats(
                bucket,
                "resx",
                "h1",
                500,
                digest_bytes(&ramp(1, 10)),
                uniques_bytes(100..200),
            ),
        ],
        &[],
        &[],
    )
    .unwrap();
    let (s, j) = get_with(state(Some(a)), "/api/resource/res/traffic/series").await;
    assert_eq!(s, StatusCode::OK);
    let buckets = j.as_array().unwrap();
    assert_eq!(buckets.len(), 24);
    let hit: Vec<_> = buckets.iter().filter(|b| b["requests"] != 0).collect();
    assert_eq!(hit.len(), 1, "{j}");
    assert_eq!(hit[0]["requests"], 30);
    assert_eq!(hit[0]["unique_visitors"], 1);
}

/// Every JSON object key path, so two payloads can be compared by shape.
fn shape(v: &serde_json::Value, prefix: &str, out: &mut Vec<String>) {
    if let Some(map) = v.as_object() {
        for (k, child) in map {
            let path = format!("{prefix}.{k}");
            out.push(path.clone());
            shape(child, &path, out);
        }
    } else if let Some(first) = v.as_array().and_then(|a| a.first()) {
        shape(first, &format!("{prefix}[]"), out);
    }
}

/// The resource dashboard has exactly the per-app dashboard's shape (no
/// `apps`), and its members use the resource merges.
#[tokio::test]
async fn resource_dashboard_has_the_app_dashboard_shape() {
    let (s, r) = get_res(&format!(
        "/api/resource/res/traffic/dashboard?{RANGE}&apps_limit=0"
    ))
    .await;
    assert_eq!(s, StatusCode::OK, "apps_limit is ignored, like per-app");
    let (s, a) = get_res(&format!("/api/app/res/traffic/dashboard?{RANGE}")).await;
    assert_eq!(s, StatusCode::OK);

    let (mut rs, mut as_) = (Vec::new(), Vec::new());
    shape(&r, "", &mut rs);
    shape(&a, "", &mut as_);
    rs.sort();
    as_.sort();
    assert_eq!(rs, as_);
    assert!(r.get("apps").is_none());

    assert_eq!(r["overview"]["requests"], 40);
    assert_eq!(r["overview"]["unique_visitors"], 1);
    assert_eq!(r["paths"].as_array().unwrap().len(), 2);
    assert_eq!(r["breakdowns"]["country"][0]["requests"], 9);
    assert_eq!(r["series"].as_array().unwrap().len(), 24);
}

/// A valid uuid without data answers 200 with zeroed/empty bodies, never
/// 404 — Coolify reads 404 as "old Sentinel, fall back".
#[tokio::test]
async fn resource_routes_answer_200_for_a_uuid_without_data() {
    for uri in [
        "/api/resource/nodata/traffic/overview",
        "/api/resource/nodata/traffic/paths",
        "/api/resource/nodata/traffic/breakdown/country",
        "/api/resource/nodata/traffic/series",
        "/api/resource/nodata/traffic/dashboard",
    ] {
        let (s, _) = get_res(uri).await;
        assert_eq!(s, StatusCode::OK, "{uri}");
    }
    let (_, j) = get_res("/api/resource/nodata/traffic/overview").await;
    assert_eq!(j["requests"], 0);
}

/// `%`, `_` and `\` in the uuid are literal: `re%` and `re_` select no keys
/// although `res` and `res-web` exist.
#[tokio::test]
async fn resource_uuid_wildcards_are_literal() {
    for uuid in ["re%25", "re_", "re%5C", "r%25-web"] {
        let (s, j) = get_res(&format!("/api/resource/{uuid}/traffic/overview?{RANGE}")).await;
        assert_eq!(s, StatusCode::OK, "{uuid}");
        assert_eq!(j["requests"], 0, "{uuid}");
    }
}

/// The resource routes accept and reject the same inputs as the app routes:
/// same query validation, same path handling, same auth, same disabled 404.
#[tokio::test]
async fn resource_routes_validate_like_the_app_routes() {
    for suffix in [
        "overview?from=bogus",
        "paths?to=bogus",
        "paths?limit=abc",
        "breakdown/country?limit=0",
        "series?range=bogus",
        "dashboard?paths_limit=0",
        "dashboard?range=bogus",
        "overview?from=&to=",
        "paths?limit=",
        "dashboard?apps_limit=abc",
    ] {
        for uuid in ["res", "%FF", "a%2Fb"] {
            let (app, _) = get_res(&format!("/api/app/{uuid}/traffic/{suffix}")).await;
            let (res, _) = get_res(&format!("/api/resource/{uuid}/traffic/{suffix}")).await;
            assert_eq!(res, app, "{uuid} {suffix}");
        }
    }
    // Empty segment: no route matches, exactly like the app routes.
    let (app, _) = get_res("/api/app//traffic/overview").await;
    let (res, _) = get_res("/api/resource//traffic/overview").await;
    assert_eq!(res, app);

    // Invalid UTF-8 in the uuid is a 400 from the path extractor.
    let (s, _) = get_res("/api/resource/%FF/traffic/overview").await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    // No token: 401, like every other route.
    let res = crate::router(state(Some(seeded_resource())))
        .oneshot(
            Request::builder()
                .uri("/api/resource/res/traffic/overview")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

    for uri in [
        "/api/resource/res/traffic/overview",
        "/api/resource/res/traffic/paths",
        "/api/resource/res/traffic/breakdown/country",
        "/api/resource/res/traffic/series",
        "/api/resource/res/traffic/dashboard",
    ] {
        let (s, j) = get_with(state(None), uri).await;
        assert_eq!(s, StatusCode::NOT_FOUND, "{uri}");
        assert_eq!(j["error"], "traffic analytics not enabled", "{uri}");
    }
}

#[tokio::test]
async fn city_breakdown_has_coordinates_only_where_they_are_known() {
    let (s, j) = get_cities(&format!("/api/app/app-a/traffic/breakdown/city?{RANGE}")).await;
    assert_eq!(s, StatusCode::OK);
    let rows = j.as_array().unwrap();
    assert_eq!(rows.len(), 3);

    assert_eq!(rows[0]["value"], "DE|BE|Berlin");
    assert_eq!(rows[0]["requests"], 9);
    assert_eq!(rows[0]["lat"], 52.52);
    assert_eq!(rows[0]["lon"], 13.405);

    assert_eq!(rows[1]["value"], "SG||Singapore");
    assert!(rows[1].get("lat").is_none());
    assert!(rows[1].get("lon").is_none());

    assert_eq!(rows[2]["value"], "__other__");
    assert!(rows[2].get("lat").is_none());
}

#[tokio::test]
async fn server_city_breakdown_merges_apps_and_has_coordinates() {
    let (s, j) = get_cities(&format!("/api/traffic/breakdown/city?{RANGE}")).await;
    assert_eq!(s, StatusCode::OK);
    let rows = j.as_array().unwrap();

    assert_eq!(rows[0]["value"], "DE|BE|Berlin");
    assert_eq!(rows[0]["requests"], 15);
    assert_eq!(rows[0]["lat"], 52.52);
}

#[tokio::test]
async fn resource_city_breakdown_has_coordinates() {
    let (s, j) = get_cities(&format!(
        "/api/resource/app-a/traffic/breakdown/city?{RANGE}"
    ))
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(j[0]["value"], "DE|BE|Berlin");
    assert_eq!(j[0]["lat"], 52.52);
}

#[tokio::test]
async fn dashboards_bundle_the_city_breakdown_with_coordinates() {
    for uri in [
        format!("/api/traffic/dashboard?{RANGE}"),
        format!("/api/app/app-a/traffic/dashboard?{RANGE}"),
        format!("/api/resource/app-a/traffic/dashboard?{RANGE}"),
    ] {
        let (s, j) = get_cities(&uri).await;
        assert_eq!(s, StatusCode::OK, "{uri}");
        let city = j["breakdowns"]["city"].as_array().unwrap();
        assert_eq!(city[0]["value"], "DE|BE|Berlin", "{uri}");
        assert_eq!(city[0]["lat"], 52.52, "{uri}");
        assert_eq!(city[0]["lon"], 13.405, "{uri}");
    }
}

/// Other dimensions must serialize exactly as before.
#[tokio::test]
async fn other_dimensions_have_no_coordinate_keys() {
    let (s, j) = get_cities(&format!("/api/app/app-a/traffic/breakdown/country?{RANGE}")).await;
    assert_eq!(s, StatusCode::OK);
    for row in j.as_array().unwrap() {
        assert!(row.get("lat").is_none());
        assert!(row.get("lon").is_none());
    }
}

/// Data written before the upgrade has no city rows.
#[tokio::test]
async fn city_breakdown_is_empty_when_there_are_no_city_rows() {
    let (s, j) = get(&format!("/api/app/app-a/traffic/breakdown/city?{RANGE}")).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(j.as_array().unwrap().len(), 0);
}

// --- Dashboard breakdowns vs. the single-dimension endpoints ----------------

const DASHBOARD_DIMS: [&str; 12] = [
    "country",
    "city",
    "referer",
    "browser",
    "os",
    "device",
    "protocol",
    "cache",
    "status",
    "agent",
    "ip",
    "useragent",
];

/// 2023-11-01 .. 2023-11-15: covers the `1m`, `1h` and `1d` rows of
/// [`seeded_all_dims`].
const ALL_TIERS_RANGE: &str = "from=2023-11-01T00:00:00Z&to=2023-11-15T00:00:00Z";

/// Every dashboard dimension plus `method` (not on the dashboard) in all
/// three tiers. Resource `r_1` owns `r_1` and `r_1-web`; `rx1-web` (the `_`
/// as a wildcard) and `r_1x` (no dash) do not belong to it. With a limit of
/// 3, the resource ranks `top` 10, `__other__` 6, then a three-way tie at 5
/// that the value order breaks (`a` before `b` and `c`).
fn seeded_all_dims() -> AnalyticsStore {
    const H1: i64 = 1_699_992_000_000; // 2023-11-14T20:00:00Z
    const D1: i64 = 1_699_747_200_000; // 2023-11-12T00:00:00Z
    let a = AnalyticsStore::open_in_memory().unwrap();
    let row = |bucket: i64, app: &str, dim: &str, value: &str, requests: i64| BreakdownRow {
        bucket,
        app: app.into(),
        dimension: dim.into(),
        value: value.into(),
        requests,
        bytes_out: requests * 7,
    };
    let (mut m1, mut h1, mut d1) = (Vec::new(), Vec::new(), Vec::new());
    for dim in DASHBOARD_DIMS.iter().copied().chain(["method"]) {
        let top = if dim == "city" { "DE|BE|Berlin" } else { "top" };
        m1.push(row(BUCKET, "r_1", dim, top, 10));
        m1.push(row(BUCKET, "r_1", dim, "a", 3));
        m1.push(row(BUCKET, "r_1", dim, "__other__", 6));
        h1.push(row(H1, "r_1-web", dim, "a", 2));
        h1.push(row(H1, "r_1-web", dim, "c", 5));
        h1.push(row(H1, "r_1-web", dim, "b", 5));
        d1.push(row(D1, "rx1-web", dim, "b", 100));
        d1.push(row(D1, "r_1x", dim, "c", 100));
        d1.push(row(D1, "r_1", dim, "z", 1));
    }
    a.flush_window(&[], &[], &m1).unwrap();
    a.write_rows(Tier::H1, &[], &[], &h1).unwrap();
    a.write_rows(Tier::D1, &[], &[], &d1).unwrap();
    a.record_city_coords(&[
        store::traffic::CityCoordRow {
            value: "DE|BE|Berlin".into(),
            lat: 52.52,
            lon: 13.405,
        },
        store::traffic::CityCoordRow {
            value: "b".into(),
            lat: 1.5,
            lon: -2.5,
        },
    ])
    .unwrap();
    a
}

/// For the server, one app and one resource, every dashboard breakdown is
/// exactly what the single-dimension endpoint returns for the same range and
/// limit: same top-N, tie order, `__other__` row and city coordinates.
#[tokio::test]
async fn dashboard_breakdowns_equal_the_single_dimension_endpoints() {
    let state = state(Some(seeded_all_dims()));
    for (dashboard, single) in [
        ("/api/traffic/dashboard", "/api/traffic/breakdown"),
        (
            "/api/app/r_1/traffic/dashboard",
            "/api/app/r_1/traffic/breakdown",
        ),
        (
            "/api/resource/r_1/traffic/dashboard",
            "/api/resource/r_1/traffic/breakdown",
        ),
    ] {
        for limit in [3, 50] {
            let (s, j) = get_with(
                state.clone(),
                &format!("{dashboard}?{ALL_TIERS_RANGE}&breakdown_limit={limit}"),
            )
            .await;
            assert_eq!(s, StatusCode::OK);
            let bds = j["breakdowns"].as_object().unwrap();
            assert_eq!(bds.len(), DASHBOARD_DIMS.len(), "{dashboard}");
            for dim in DASHBOARD_DIMS {
                let (s, want) = get_with(
                    state.clone(),
                    &format!("{single}/{dim}?{ALL_TIERS_RANGE}&limit={limit}"),
                )
                .await;
                assert_eq!(s, StatusCode::OK);
                assert!(!want.as_array().unwrap().is_empty(), "{single}/{dim}");
                assert_eq!(bds[dim], want, "{dashboard} {dim} limit={limit}");
            }
        }
    }

    // Hand-checked: the resource ranking with the tie, and the coordinates.
    let (_, j) = get_with(
        state.clone(),
        &format!("/api/resource/r_1/traffic/dashboard?{ALL_TIERS_RANGE}&breakdown_limit=3"),
    )
    .await;
    assert_eq!(
        j["breakdowns"]["country"],
        serde_json::json!([
            { "value": "top", "requests": 10, "bytes_out": 70 },
            { "value": "__other__", "requests": 6, "bytes_out": 42 },
            { "value": "a", "requests": 5, "bytes_out": 35 },
        ])
    );
    assert_eq!(
        j["breakdowns"]["city"][0],
        serde_json::json!({
            "value": "DE|BE|Berlin", "requests": 10, "bytes_out": 70,
            "lat": 52.52, "lon": 13.405,
        })
    );
    let (_, j) = get_with(
        state,
        &format!("/api/traffic/dashboard?{ALL_TIERS_RANGE}&breakdown_limit=2"),
    )
    .await;
    assert_eq!(
        j["breakdowns"]["city"],
        serde_json::json!([
            { "value": "b", "requests": 105, "bytes_out": 735, "lat": 1.5, "lon": -2.5 },
            { "value": "c", "requests": 105, "bytes_out": 735 },
        ])
    );
}
