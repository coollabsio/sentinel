use std::sync::Arc;

use api::{AppState, router};
use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use tower::ServiceExt;

fn state(debug: bool) -> Arc<AppState> {
    let store = store::Store::open_in_memory().unwrap();
    store.insert_cpu(1_700_000_000_000, 42.5).unwrap();
    store.insert_cpu(1_700_000_005_000, 43.25).unwrap();
    store
        .insert_memory(&store::MemRow {
            time: 1_700_000_000_000,
            total: 16_000_000_000,
            available: 8_000_000_000,
            used: 7_000_000_000,
            used_percent: 43.75,
            free: 1_000_000_000,
        })
        .unwrap();

    let mut config = config::Config::load_for_test();
    config.debug = debug;
    config.token = "secret".into();

    Arc::new(AppState {
        auth_header: format!("Bearer {}", config.token),
        config: Arc::new(config),
        store: store.clone(),
        sampler: Arc::new(tokio::sync::Mutex::new(collector::HostSampler::new())),
        memory: Arc::new(api::CachedMemory::new(
            collector::HostSampler::new().sample_memory(),
        )),
        history_queries: Arc::new(tokio::sync::Semaphore::new(
            api::MAX_CONCURRENT_HISTORY_QUERIES,
        )),
        analytics_queries: Arc::new(tokio::sync::Semaphore::new(
            api::MAX_CONCURRENT_ANALYTICS_QUERIES,
        )),
        analytics: None,
        geoip_attribution: std::sync::Arc::new(std::sync::RwLock::new(None)),
        push_status: Default::default(),
        payload: push::PayloadBuilder::new(
            docker::DockerClient::new().unwrap(),
            store,
            api::routes::summary::host_summary_json,
        ),
    })
}

async fn get(app: axum::Router, uri: &str, token: Option<&str>) -> (StatusCode, serde_json::Value) {
    let mut req = Request::builder().uri(uri);
    if let Some(t) = token {
        req = req.header("Authorization", format!("Bearer {t}"));
    }
    let res = app.oneshot(req.body(Body::empty()).unwrap()).await.unwrap();
    let status = res.status();
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    let json = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
    (status, json)
}

async fn get_text(app: axum::Router, uri: &str) -> (StatusCode, String) {
    let res = app
        .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = res.status();
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8(bytes.to_vec()).unwrap())
}

#[tokio::test]
async fn internal_errors_do_not_expose_the_underlying_message() {
    let response = api::routes::cpu::internal_error("/app/db/metrics.sqlite is corrupt");
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(body["error"], "Internal server error");
    assert!(!body.to_string().contains("metrics.sqlite"));
}

#[tokio::test]
async fn health_and_version_are_public_plain_text() {
    let (s, body) = get_text(router(state(false)), "/api/health").await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(body, "ok");

    let (s, body) = get_text(router(state(false)), "/api/version").await;
    assert_eq!(s, StatusCode::OK);
    assert!(!body.is_empty());
}

#[tokio::test]
async fn protected_routes_require_the_bearer_token() {
    let (s, _) = get(router(state(false)), "/api/cpu/history", None).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);

    let (s, _) = get(router(state(false)), "/api/cpu/history", Some("wrong")).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);

    let (s, _) = get(router(state(false)), "/api/cpu/history", Some("secret")).await;
    assert_eq!(s, StatusCode::OK);
}

#[tokio::test]
async fn cpu_history_returns_strings_ordered_ascending() {
    let (s, j) = get(router(state(false)), "/api/cpu/history", Some("secret")).await;
    assert_eq!(s, StatusCode::OK);
    let arr = j.as_array().unwrap();
    assert_eq!(arr.len(), 2);
    assert_eq!(arr[0]["time"], "1700000000000");
    assert_eq!(arr[0]["percent"], "42.50", "percent is a 2dp string");
    assert_eq!(arr[1]["time"], "1700000005000");
    assert!(arr[0].get("human_friendly_time").is_none());
}

#[tokio::test]
async fn cpu_history_honours_from_and_to() {
    let app = router(state(false));
    let (s, j) = get(
        app,
        "/api/cpu/history?from=2023-11-14T22:13:21Z&to=2030-01-01T00:00:00Z",
        Some("secret"),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(
        j.as_array().unwrap().len(),
        1,
        "only the later sample matches"
    );
}

#[tokio::test]
async fn empty_from_and_to_fall_back_to_the_defaults() {
    // `?from=&to=` deserializes to Some("") through axum's Query extractor,
    // not None. Go's ctx.Query returned "" for both absent and empty and
    // applied the defaults either way, so an empty value must return full
    // history, not 400.
    for (uri, expected) in [
        ("/api/cpu/history?from=&to=", 2),
        ("/api/cpu/history?from=", 2),
        ("/api/cpu/history?to=", 2),
        ("/api/memory/history?from=&to=", 1),
    ] {
        let (s, j) = get(router(state(false)), uri, Some("secret")).await;
        assert_eq!(s, StatusCode::OK, "{uri}");
        assert_eq!(
            j.as_array().unwrap().len(),
            expected,
            "{uri} must return full history"
        );
    }
}

#[tokio::test]
async fn cpu_history_rejects_bad_dates() {
    for uri in [
        "/api/cpu/history?from=nonsense",
        "/api/cpu/history?to=2023-13-45T99:99:99Z",
    ] {
        let (s, j) = get(router(state(false)), uri, Some("secret")).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{uri}");
        assert!(j["error"].as_str().unwrap().contains("Invalid"));
    }
}

#[tokio::test]
async fn history_bucket_ms_averages_rows_per_window() {
    let (s, j) = get(
        router(state(false)),
        "/api/cpu/history?bucket_ms=10000",
        Some("secret"),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let arr = j.as_array().unwrap();
    assert_eq!(arr.len(), 1, "both samples share one 10s window");
    assert_eq!(arr[0]["time"], "1700000000000");

    let (s, j) = get(
        router(state(false)),
        "/api/cpu/history?bucket_ms=",
        Some("secret"),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(
        j.as_array().unwrap().len(),
        2,
        "empty bucket_ms means raw rows"
    );
}

#[tokio::test]
async fn history_rejects_bad_bucket_ms() {
    for uri in [
        "/api/cpu/history?bucket_ms=0",
        "/api/memory/history?bucket_ms=-5",
        "/api/disk/history?bucket_ms=abc",
    ] {
        let (s, j) = get(router(state(false)), uri, Some("secret")).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{uri}");
        assert!(j["error"].as_str().unwrap().contains("bucket_ms"));
    }
}

#[tokio::test]
async fn disk_history_filters_by_mount() {
    let st = state(false);
    let disk = |mount: &str| store::DiskSample {
        mount: mount.into(),
        total: 100,
        used: 60,
        available: 40,
        used_percent: 60.0,
    };
    st.store
        .insert_disk_batch(
            1_700_000_000_000,
            &[disk("/"), disk("/data"), disk("/boot")],
        )
        .unwrap();
    let mounts = |j: serde_json::Value| -> Vec<String> {
        j.as_array()
            .unwrap()
            .iter()
            .map(|r| r["mount"].as_str().unwrap().to_owned())
            .collect()
    };

    for uri in [
        "/api/disk/history?mount=%2F,%2Fdata",
        "/api/disk/history?mount=%2F,,%2Fdata&bucket_ms=60000",
        // Coolify encodes the commas.
        "/api/disk/history?bucket_ms=60000&mount=%2F%2C%2Fapp%2Fdb%2C%2Fdata%2Fcoolify%2C%2Fdata",
    ] {
        let (s, j) = get(router(st.clone()), uri, Some("secret")).await;
        assert_eq!(s, StatusCode::OK, "{uri}");
        assert_eq!(mounts(j), vec!["/", "/data"], "{uri}");
    }

    for uri in ["/api/disk/history", "/api/disk/history?mount="] {
        let (s, j) = get(router(st.clone()), uri, Some("secret")).await;
        assert_eq!(s, StatusCode::OK, "{uri}");
        assert_eq!(mounts(j), vec!["/", "/boot", "/data"], "{uri}");
    }
}

#[tokio::test]
async fn disk_history_limits_mount_count() {
    let list = |n: usize| {
        (0..n)
            .map(|i| format!("%2Fm{i}"))
            .collect::<Vec<_>>()
            .join(",")
    };

    // Duplicates collapse, so they never count against the limit.
    let dupes = vec!["%2F"; 5000].join(",");
    let (s, _) = get(
        router(state(false)),
        &format!("/api/disk/history?mount={dupes}"),
        Some("secret"),
    )
    .await;
    assert_eq!(s, StatusCode::OK);

    let (s, _) = get(
        router(state(false)),
        &format!("/api/disk/history?mount={}", list(1000)),
        Some("secret"),
    )
    .await;
    assert_eq!(s, StatusCode::OK);

    let (s, j) = get(
        router(state(false)),
        &format!("/api/disk/history?mount={}", list(1001)),
        Some("secret"),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    assert!(j["error"].as_str().unwrap().contains("mount"));
}

#[tokio::test]
async fn cpu_history_returns_empty_array_not_null() {
    let store = store::Store::open_in_memory().unwrap();
    let mut config = config::Config::load_for_test();
    config.token = "secret".into();
    let st = Arc::new(AppState {
        auth_header: format!("Bearer {}", config.token),
        config: Arc::new(config),
        store: store.clone(),
        sampler: Arc::new(tokio::sync::Mutex::new(collector::HostSampler::new())),
        memory: Arc::new(api::CachedMemory::new(
            collector::HostSampler::new().sample_memory(),
        )),
        history_queries: Arc::new(tokio::sync::Semaphore::new(
            api::MAX_CONCURRENT_HISTORY_QUERIES,
        )),
        analytics_queries: Arc::new(tokio::sync::Semaphore::new(
            api::MAX_CONCURRENT_ANALYTICS_QUERIES,
        )),
        analytics: None,
        geoip_attribution: std::sync::Arc::new(std::sync::RwLock::new(None)),
        push_status: Default::default(),
        payload: push::PayloadBuilder::new(
            docker::DockerClient::new().unwrap(),
            store,
            api::routes::summary::host_summary_json,
        ),
    });
    let (s, j) = get(router(st), "/api/cpu/history", Some("secret")).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(j, serde_json::json!([]), "must be [] never null");
}

#[tokio::test]
async fn cpu_current_returns_percent_as_a_number() {
    let (s, j) = get(router(state(false)), "/api/cpu/current", Some("secret")).await;
    assert_eq!(s, StatusCode::OK);
    assert!(j["time"].is_string());
    assert!(
        j["percent"].is_number(),
        "/api/cpu/current returns a NUMBER, unlike /api/cpu/history"
    );
}

#[tokio::test]
async fn memory_history_uses_numeric_fields_and_camel_case() {
    let (s, j) = get(router(state(false)), "/api/memory/history", Some("secret")).await;
    assert_eq!(s, StatusCode::OK);
    let row = &j.as_array().unwrap()[0];
    assert_eq!(row["time"], "1700000000000");
    assert_eq!(row["total"], 16_000_000_000u64);
    assert_eq!(row["usedPercent"], 43.75);
    assert!(row.get("used_percent").is_none());
}

#[tokio::test]
async fn memory_current_is_internally_consistent() {
    let (s, j) = get(router(state(false)), "/api/memory/current", Some("secret")).await;
    assert_eq!(s, StatusCode::OK);
    assert!(j["time"].is_string());
    assert!(j["total"].as_u64().unwrap() > 0);
    assert!(j["usedPercent"].is_number());
}

#[tokio::test]
async fn debug_mode_adds_human_friendly_time() {
    let (s, j) = get(router(state(true)), "/api/cpu/history", Some("secret")).await;
    assert_eq!(s, StatusCode::OK);
    let row = &j.as_array().unwrap()[0];
    assert_eq!(row["human_friendly_time"], "2023-11-14T22:13:20Z");
}

#[tokio::test]
async fn push_status_requires_the_bearer_token() {
    let (s, _) = get(router(state(false)), "/api/push-status", None).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);

    let (s, _) = get(router(state(false)), "/api/push-status", Some("wrong")).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn push_payload_requires_the_bearer_token() {
    let (s, _) = get(router(state(false)), "/api/push-payload", None).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);

    let (s, _) = get(router(state(false)), "/api/push-payload", Some("wrong")).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn push_status_is_empty_before_any_attempt() {
    let (s, j) = get(router(state(false)), "/api/push-status", Some("secret")).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(
        j,
        serde_json::json!({
            "last_attempt_at": null,
            "last_success_at": null,
            "last_error": null,
            "last_status": null,
            "consecutive_failures": 0,
        })
    );
}

#[tokio::test]
async fn push_status_reports_the_last_attempt() {
    let st = state(false);
    let ok_at = time::macros::datetime!(2026-10-04 12:00:00.123456789 UTC);
    let failed_at = time::macros::datetime!(2026-10-04 12:01:00 UTC);
    push::record_attempt(&st.push_status, ok_at, &Ok(()));
    push::record_attempt(
        &st.push_status,
        failed_at,
        &Err(push::PushError::Status {
            url: "https://coolify.example/api/v1/sentinel/push".into(),
            status: 401,
            body: "Unauthenticated.".into(),
            retry_after: None,
        }),
    );

    let (s, j) = get(router(st), "/api/push-status", Some("secret")).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(
        j,
        serde_json::json!({
            "last_attempt_at": "2026-10-04T12:01:00Z",
            "last_success_at": "2026-10-04T12:00:00Z",
            "last_error": "push to https://coolify.example/api/v1/sentinel/push returned 401: Unauthenticated.",
            "last_status": 401,
            "consecutive_failures": 1,
        })
    );
}
