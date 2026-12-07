#![forbid(unsafe_code)]

use std::net::SocketAddr;
use std::sync::Arc;

use clap::{Parser, Subcommand};
use tokio::sync::{Mutex, Semaphore, watch};

mod discovery_dns;

const SHUTDOWN_GRACE: std::time::Duration = std::time::Duration::from_secs(5);

#[derive(Parser)]
#[command(version = config::VERSION, about = "Collect and push server metrics")]
struct Cli {
    #[command(subcommand)]
    command: Option<CliCommand>,
}

#[derive(Subcommand)]
enum CliCommand {
    /// Serve private workload discovery records from the local Corrosion view.
    DiscoveryDns {
        #[arg(long)]
        bind: SocketAddr,
        #[arg(long, default_value = "coolify.internal")]
        zone: String,
        #[arg(long, default_value = "/etc/corrosion/config.toml")]
        corrosion_config: std::path::PathBuf,
    },
}

/// Log filter when `RUST_LOG` is unset. `DEBUG=true` enables debug logs for
/// Sentinel's own crates only: dependencies such as bollard, hyper and reqwest
/// log full Docker API responses at debug, and those include container
/// commands and environments that can hold secrets.
const DEBUG_LOG_FILTER: &str = "info,sentinel=debug,api=debug,collector=debug,config=debug,\
control=debug,docker=debug,logarchive=debug,push=debug,store=debug,traffic=debug";

fn default_log_filter(debug: bool) -> &'static str {
    if debug { DEBUG_LOG_FILTER } else { "info" }
}

fn unexpected_service_exit(
    result: Option<Result<Result<(), String>, tokio::task::JoinError>>,
) -> Result<(), Box<dyn std::error::Error>> {
    match result {
        Some(Ok(Ok(()))) => Err("required service stopped unexpectedly".into()),
        Some(Ok(Err(error))) => Err(error.into()),
        Some(Err(error)) => Err(format!("required service task failed: {error}").into()),
        None => Err("all required services stopped unexpectedly".into()),
    }
}

fn assignment_client(
    enabled: bool,
    endpoint: Option<&str>,
    token: &str,
    version: &str,
    control_tls: Option<&config::ControlTlsConfig>,
    endpoint_ca: &[reqwest::Certificate],
    command_journal: store::CommandJournal,
) -> Option<control::AssignmentClient> {
    if !enabled {
        return None;
    }
    let Some(control_tls) = control_tls else {
        tracing::error!("Sentinel control task could not start; TLS configuration is missing");
        return None;
    };
    let Some(endpoint) = endpoint else {
        tracing::error!("Sentinel control task could not start; PUSH_ENDPOINT is missing");
        return None;
    };

    match control::AssignmentClient::new(endpoint, token, version, control_tls.clone(), endpoint_ca)
    {
        Ok(client) => Some(client.with_command_journal(command_journal)),
        Err(error) => {
            tracing::error!(%error, "Sentinel control task could not start; existing services remain active");
            None
        }
    }
}

/// Bind the API listener. `addr` is config's dual-stack `[::]`; if IPv6 is
/// disabled the bind fails, so fall back to `0.0.0.0` (mirrors Go's dual-stack
/// `net.Listen`).
async fn bind_listener(addr: SocketAddr) -> std::io::Result<tokio::net::TcpListener> {
    match tokio::net::TcpListener::bind(addr).await {
        Ok(listener) => Ok(listener),
        Err(e) if addr.is_ipv6() && addr.ip().is_unspecified() => {
            let v4 = SocketAddr::from(([0, 0, 0, 0], addr.port()));
            tracing::warn!(error = %e, %v4, "IPv6 bind failed, falling back to IPv4");
            tokio::net::TcpListener::bind(v4).await
        }
        Err(e) => Err(e),
    }
}

#[tokio::main]
async fn main() -> std::process::ExitCode {
    let cli = Cli::parse();

    if let Some(CliCommand::DiscoveryDns {
        bind,
        zone,
        corrosion_config,
    }) = cli.command
    {
        return match discovery_dns::run(bind, &zone, &corrosion_config) {
            Ok(()) => std::process::ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("sentinel discovery-dns: {error}");
                std::process::ExitCode::FAILURE
            }
        };
    }

    match run().await {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("sentinel: {e}");
            std::process::ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<(), Box<dyn std::error::Error>> {
    // Load ".env" from the exact cwd if present (from_path, not dotenv() which
    // walks parents) — matching Go. tracing isn't up yet, so use eprintln/println.
    if std::path::Path::new(".env").exists() {
        if let Err(e) = dotenvy::from_path(".env") {
            eprintln!("sentinel: error loading .env file: {e}");
        }
    } else {
        println!("sentinel: no .env file found, skipping load");
    }

    // Runtime signal, not cfg!(debug_assertions): a build-profile tie would make
    // every `cargo test` binary silently take the dev PUSH_ENDPOINT fallback.
    // SENTINEL_DEVELOPMENT overrides; unset, it defaults to the build profile.
    let development = match std::env::var("SENTINEL_DEVELOPMENT") {
        Ok(v) => v != "0" && !v.eq_ignore_ascii_case("false"),
        Err(_) => cfg!(debug_assertions),
    };
    let config = Arc::new(config::Config::load(development)?);

    // One global filter feeds both stdout and the redacted in-memory buffer
    // behind `logs.read.v1`, so the buffer holds exactly what is printed.
    {
        use tracing_subscriber::layer::SubscriberExt;
        use tracing_subscriber::util::SubscriberInitExt;

        tracing_subscriber::registry()
            .with(
                tracing_subscriber::EnvFilter::try_from_default_env()
                    .unwrap_or_else(|_| default_log_filter(config.debug).into()),
            )
            .with(tracing_subscriber::fmt::layer().log_internal_errors(true))
            .with(control::log_layer())
            .init();
    }

    tracing::info!(version = %config.version, "Sentinel is starting");

    // An unreadable or invalid CA file stops startup: pushes would fail
    // anyway, and the error names the file.
    let endpoint_ca = match &config.push_endpoint_ca_path {
        Some(path) => {
            let certificates = push::load_endpoint_ca(path)?;
            tracing::info!(path = %path.display(), count = certificates.len(), "trusting extra CA certificates for PUSH_ENDPOINT");
            certificates
        }
        None => Vec::new(),
    };

    // Bind eagerly: a bind failure surfaces via `?` here, and health checks
    // answer as soon as the process is up. The startup API answers until the
    // full API accepts on a clone of the same socket below, because opening
    // the store can run a legacy schema migration that takes minutes.
    let listener = bind_listener(config.bind_addr).await?.into_std()?;
    let addr = listener.local_addr().unwrap_or(config.bind_addr);
    tracing::info!(%addr, "api listening");
    let (api_ready_tx, api_ready_rx) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(
        axum::serve(
            tokio::net::TcpListener::from_std(listener.try_clone()?)?,
            api::startup_router(config.version.clone()),
        )
        .with_graceful_shutdown(async move {
            let _ = api_ready_rx.await;
        })
        .into_future(),
    );

    // Store + sampler are required by the API. Docker is only needed by the
    // collector and pusher, so it is opened *after* the full API starts.
    let metrics_file = config.metrics_file.clone();
    let store = tokio::task::spawn_blocking(move || store::Store::open(&metrics_file)).await??;
    let command_journal = if config.control_plane_enabled {
        store::CommandJournal::open(
            &config.command_journal_file,
            config.command_retention_days,
            config.command_max_records,
        )?
    } else {
        store::CommandJournal::open_in_memory(
            config.command_retention_days,
            config.command_max_records,
        )?
    };

    // Traffic analytics DB, opened early (AppState carries it) but cheap — the
    // GeoIP download and log tail are deferred to the end of this function. A
    // failure here degrades traffic to "off", not the whole agent.
    //
    // The warning below is not cfg-gated: `config.traffic.enabled` is parsed
    // unconditionally, so a stock (no-`traffic`-feature) binary with
    // TRAFFIC_ENABLED=true would otherwise be silent. Say so once, at startup.
    if !cfg!(feature = "traffic") && config.traffic.enabled {
        tracing::warn!(
            "TRAFFIC_ENABLED=true but this binary was built without the `traffic` \
             Cargo feature: no traffic will be collected and every /api/traffic \
             endpoint will return 404. Rebuild with `cargo build --features traffic` \
             (the published Docker images already do)."
        );
    }

    #[cfg(feature = "traffic")]
    let analytics: Option<store::traffic::AnalyticsStore> = if config.traffic.enabled {
        match store::traffic::AnalyticsStore::open(&config.traffic.analytics_file) {
            Ok(analytics) => Some(analytics),
            Err(e) => {
                tracing::error!(
                    error = %e,
                    path = %config.traffic.analytics_file.display(),
                    "failed to open analytics database, traffic analytics disabled"
                );
                None
            }
        }
    } else {
        tracing::info!("traffic analytics disabled");
        None
    };

    let mut host_sampler = collector::HostSampler::new();
    let memory = Arc::new(api::CachedMemory::new(host_sampler.sample_memory()));
    let sampler = Arc::new(Mutex::new(host_sampler));

    // Published once a GeoIP database is loaded (late; see the traffic block
    // below) and re-published on every refresh swap. Unconditional so `AppState`
    // needs no cfg gate — it holds a plain string, not a `traffic` type.
    let geoip_attribution: Arc<std::sync::RwLock<Option<String>>> =
        Arc::new(std::sync::RwLock::new(None));

    // Written by the pusher after each attempt, served by `/api/push-status`.
    // Stays at its default (all null / 0) when push is disabled.
    let push_status = push::SharedPushStatus::default();

    let docker = docker::DockerClient::new()?;
    let payload = push::PayloadBuilder::new(
        docker.clone(),
        store.clone(),
        api::routes::summary::host_summary_json,
    );

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let mut services = tokio::task::JoinSet::new();
    let mut control_services = tokio::task::JoinSet::new();

    // Full HTTP API, on the socket bound before the store opened.
    {
        let listener = tokio::net::TcpListener::from_std(listener)?;
        let state = Arc::new(api::AppState {
            auth_header: format!("Bearer {}", config.token),
            config: config.clone(),
            store: store.clone(),
            sampler: sampler.clone(),
            memory: memory.clone(),
            history_queries: Arc::new(Semaphore::new(api::MAX_CONCURRENT_HISTORY_QUERIES)),
            analytics_queries: Arc::new(Semaphore::new(api::MAX_CONCURRENT_ANALYTICS_QUERIES)),
            #[cfg(feature = "traffic")]
            analytics: analytics.clone(),
            #[cfg(not(feature = "traffic"))]
            analytics: None,
            geoip_attribution: geoip_attribution.clone(),
            push_status: push_status.clone(),
            payload: payload.clone(),
        });
        let app = api::router(state);
        let mut rx = shutdown_rx.clone();
        services.spawn(async move {
            axum::serve(listener, app)
                .with_graceful_shutdown(async move {
                    let _ = rx.changed().await;
                })
                .await
                .map_err(|error| format!("API service failed: {error}"))
        });
    }
    // The full API accepts now. The startup API stops accepting and finishes
    // its open connections.
    let _ = api_ready_tx.send(());

    // Refresh the in-memory host snapshot independently of request volume.
    // /proc/meminfo can be a comparatively expensive FUSE read inside LXC,
    // so current-memory requests only copy this cached value.
    {
        let sampler = sampler.clone();
        let memory = memory.clone();
        let mut rx = shutdown_rx.clone();
        services.spawn(async move {
            let mut ticker = tokio::time::interval(std::time::Duration::from_millis(500));
            loop {
                tokio::select! {
                    _ = rx.changed() => return Ok::<(), String>(()),
                    _ = ticker.tick() => {
                        let row = sampler.lock().await.sample_memory();
                        memory.set(row);
                    }
                }
            }
        });
    }

    // Collector
    if config.collector_enabled {
        let c = collector::Collector::new(config.clone(), store.clone(), docker.clone());
        let rx = shutdown_rx.clone();
        services.spawn(async move {
            c.run(rx).await;
            Ok::<(), String>(())
        });
    } else {
        tracing::info!("collector disabled");
    }

    // Storage collector (disk usage + per-container storage)
    if config.storage_enabled {
        let c = collector::StorageCollector::new(config.clone(), store.clone(), docker.clone());
        let rx = shutdown_rx.clone();
        services.spawn(async move {
            c.run(rx).await;
            Ok::<(), String>(())
        });
    } else {
        tracing::info!("storage collector disabled");
    }

    // Pusher
    if let Some(url) = &config.push_url {
        let pusher = push::Pusher::new(
            config.clone(),
            url.clone(),
            payload,
            push_status.clone(),
            &endpoint_ca,
        )?;
        let rx = shutdown_rx.clone();
        services.spawn(async move {
            pusher.run(rx).await;
            Ok::<(), String>(())
        });
    } else {
        tracing::info!("push disabled, Coolify pulls /api/push-payload");
    }

    // Container log archive. A failure here leaves the other services running.
    if config.log_archive.enabled {
        match logarchive::LogArchive::new(&config.log_archive) {
            Ok(archive) => {
                let rx = shutdown_rx.clone();
                services.spawn(async move {
                    archive.run(rx).await;
                    Ok::<(), String>(())
                });
            }
            Err(error) => tracing::warn!(%error, "container log archive disabled"),
        }
    } else {
        tracing::info!("container log archive disabled");
    }

    // V5 control assignment discovery. This remains fully dormant unless the
    // explicit gate is enabled and does not affect metrics or push services.
    if let Some(client) = assignment_client(
        config.control_plane_enabled,
        config.endpoint.as_deref(),
        &config.token,
        &config.version,
        config.control_tls.as_ref(),
        &endpoint_ca,
        command_journal.clone(),
    ) {
        let rx = shutdown_rx.clone();
        control_services.spawn(async move {
            client.run(rx).await;
        });
    }

    // Retention: cleanup + downsample, daily, with one pass at startup.
    {
        let store = store.clone();
        let command_journal = command_journal.clone();
        let days = config.collector_retention_period_days;
        let mut rx = shutdown_rx.clone();
        services.spawn(async move {
            let mut ticker = tokio::time::interval(std::time::Duration::from_secs(24 * 60 * 60));
            loop {
                tokio::select! {
                    _ = rx.changed() => return Ok::<(), String>(()),
                    _ = ticker.tick() => {
                        let s = store.clone();
                        let command_journal = command_journal.clone();
                        let result = tokio::task::spawn_blocking(move || {
                            let now = collector::now_millis();
                            let deleted = s.cleanup(days, now)?;
                            let collapsed = s.downsample(now)?;
                            let pages_released = s.release_free_pages()?;
                            let commands_deleted = command_journal.cleanup(now)?;
                            Ok::<_, store::StoreError>((deleted, collapsed, pages_released, commands_deleted))
                        })
                        .await;
                        match result {
                            Ok(Ok((deleted, collapsed, pages_released, commands_deleted))) => tracing::info!(
                                deleted, collapsed, pages_released, commands_deleted, retention_days = days, "retention pass complete"
                            ),
                            Ok(Err(e)) => tracing::warn!(error = %e, "retention pass failed"),
                            Err(e) => tracing::warn!(error = %e, "retention task panicked"),
                        }
                    }
                }
            }
        });
    }

    // Traffic analytics: access-log ingest, tier compaction, retention, and
    // periodic GeoIP refresh. `analytics` is `Some` only when the subsystem is
    // both enabled and its database opened, so this one binding gates the whole
    // section.
    //
    #[cfg(feature = "traffic")]
    if let Some(analytics) = analytics {
        // GeoIP databases live next to analytics.sqlite (spec §6). `parent()`
        // is `Some("")` for a bare filename and `None` only for a root path;
        // neither is a directory to write into, so both degrade to the current
        // directory rather than panicking.
        let db_dir = config
            .traffic
            .analytics_file
            .parent()
            .filter(|dir| !dir.as_os_str().is_empty())
            .map(std::path::Path::to_path_buf)
            .unwrap_or_else(|| std::path::PathBuf::from("."));

        // GeoIP never delays startup: a database left by a previous run is
        // mapped as it is, and with none the lookup starts empty. The refresh
        // task below downloads in the background, so the tailer opens at once
        // and no log line is lost while a download runs. Enrichment is
        // optional: until a database is loaded, the country and city
        // breakdowns are simply empty.
        let geoip = if config.traffic.geoip_enabled {
            let cached = traffic::geoip::GeoIp::open_cached(&config.traffic, &db_dir);
            Some(cached.unwrap_or_else(traffic::geoip::GeoIp::empty))
        } else {
            tracing::info!("geoip disabled");
            None
        };
        let lookup: Arc<dyn traffic::enrich::GeoLookup> = match &geoip {
            Some(geoip) => geoip.clone(),
            None => Arc::new(traffic::enrich::NoGeo),
        };

        // License attribution (spec §6): both DB-IP (CC-BY 4.0) and MaxMind
        // (their EULA) require it when their data is in use, and the winning
        // source is only known at runtime. Logged once here, and published to
        // `AppState` so `/api/traffic/attribution` can answer it too. `None`
        // (no source resolved, or an unrecognized `GEOIP_DB_URL` override)
        // means nothing to log or publish.
        if let Some(geoip) = &geoip
            && let Some(attribution) = geoip.attribution()
        {
            tracing::info!(attribution = %attribution, "geoip attribution");
            *geoip_attribution.write().unwrap_or_else(|e| e.into_inner()) = Some(attribution);
        }

        // Ingest. `build` does not fail: if the access log cannot be opened
        // yet (deleted before this container started, log directory not
        // mounted, proxy not on JSON access logging yet), it logs a warning
        // and `run` retries the open with a backoff until it succeeds or
        // shutdown arrives. The tasks below run either way.
        {
            let service =
                traffic::service::TrafficService::build(&config, analytics.clone(), lookup).await;
            let rx = shutdown_rx.clone();
            services.spawn(async move {
                service.run(rx).await;
                Ok::<(), String>(())
            });
        }

        // 1m -> 1h compaction, hourly, with one pass at startup. Compaction
        // only ever touches *closed* coarse buckets, so an off-boundary cadence
        // (and this immediate first pass) is safe by construction.
        {
            let analytics = analytics.clone();
            let topn = config.traffic.topn as usize;
            let mut rx = shutdown_rx.clone();
            services.spawn(async move {
                let mut ticker = tokio::time::interval(std::time::Duration::from_secs(60 * 60));
                loop {
                    tokio::select! {
                        _ = rx.changed() => return Ok::<(), String>(()),
                        _ = ticker.tick() => {
                            let s = analytics.clone();
                            let result = tokio::task::spawn_blocking(move || {
                                let written = traffic::compaction::compact_1m_to_1h(&s, collector::now_millis(), topn);
                                // Checkpoint regardless of the compaction result:
                                // `wal_checkpoint(TRUNCATE)` shrinks the -wal file,
                                // which the automatic checkpoint never does.
                                let checkpointed = s.checkpoint();
                                (written, checkpointed)
                            })
                            .await;
                            match result {
                                Ok((written, checkpointed)) => {
                                    match written {
                                        Ok(written) => tracing::info!(written, "traffic 1m->1h compaction complete"),
                                        Err(e) => tracing::warn!(error = %e, "traffic 1m->1h compaction failed"),
                                    }
                                    if let Err(e) = checkpointed {
                                        tracing::warn!(error = %e, "traffic WAL checkpoint failed");
                                    }
                                }
                                Err(e) => tracing::warn!(error = %e, "traffic compaction task panicked"),
                            }
                        }
                    }
                }
            });
        }

        // 1h -> 1d compaction plus per-tier retention, daily, with one pass at
        // startup. Both are cheap SQLite work on the same connection, so they
        // share one blocking task rather than racing for the writer mutex.
        {
            let analytics = analytics.clone();
            let topn = config.traffic.topn as usize;
            let m1_hours = config.traffic.retention_1m_hours;
            let h1_days = config.traffic.retention_1h_days;
            let d1_days = config.traffic.retention_1d_days;
            let mut rx = shutdown_rx.clone();
            services.spawn(async move {
                let mut ticker = tokio::time::interval(std::time::Duration::from_secs(24 * 60 * 60));
                loop {
                    tokio::select! {
                        _ = rx.changed() => return Ok::<(), String>(()),
                        _ = ticker.tick() => {
                            let s = analytics.clone();
                            let result = tokio::task::spawn_blocking(move || {
                                let now = collector::now_millis();
                                let written = traffic::compaction::compact_1h_to_1d(&s, now, topn)?;
                                let deleted = s.retention(now, m1_hours, h1_days, d1_days)?;
                                Ok::<_, traffic::TrafficError>((written, deleted))
                            })
                            .await;
                            match result {
                                Ok(Ok((written, deleted))) => tracing::info!(
                                    written, deleted, "traffic 1h->1d compaction and retention complete"
                                ),
                                Ok(Err(e)) => tracing::warn!(error = %e, "traffic daily compaction/retention failed"),
                                Err(e) => tracing::warn!(error = %e, "traffic daily task panicked"),
                            }
                        }
                    }
                }
            });
        }

        // GeoIP refresh, every GEOIP_REFRESH_DAYS. The first pass runs at
        // once: with no database it is the first download, and a database
        // reused from disk can be any age (the request is conditional, so an
        // unchanged one costs a `304`). While no database is loaded, the
        // download is retried with backoff (`traffic::geoip::retry_delay`).
        if let Some(geoip) = geoip {
            let settings = config.traffic.clone();
            let period = std::time::Duration::from_secs(
                config.traffic.geoip_refresh_days as u64 * 24 * 60 * 60,
            );
            let geoip_attribution = geoip_attribution.clone();
            let mut rx = shutdown_rx.clone();
            services.spawn(async move {
                let mut wait = std::time::Duration::ZERO;
                let mut failures = 0u32;
                loop {
                    tokio::select! {
                        _ = rx.changed() => return Ok::<(), String>(()),
                        _ = tokio::time::sleep(wait) => {}
                    }
                    // Raced against shutdown so a download in flight does not
                    // hold up exit; `refresh` removes the partial file it
                    // leaves on its next run.
                    let result = tokio::select! {
                        _ = rx.changed() => return Ok::<(), String>(()),
                        result = geoip.refresh(&settings, &db_dir) => result,
                    };
                    // `Err` means every candidate source failed, which
                    // `refresh` documents as leaving the currently mapped
                    // database untouched and still serving lookups. Log it
                    // and wait for the next pass — returning would trip
                    // `unexpected_service_exit` and take the whole agent
                    // down over a failed background download.
                    match &result {
                        Ok(true) => {
                            tracing::info!("geoip database refreshed");
                            // A refresh can swap which source is active (e.g.
                            // the mirror recovering after having fallen back
                            // to DB-IP at boot, or vice versa), so republish
                            // attribution to match — otherwise the API would
                            // keep answering with whatever license string was
                            // true at startup.
                            let attribution = geoip.attribution();
                            if let Some(attribution) = &attribution {
                                tracing::info!(attribution = %attribution, "geoip attribution");
                            }
                            *geoip_attribution
                                .write()
                                .unwrap_or_else(|e| e.into_inner()) = attribution;
                        }
                        Ok(false) => tracing::debug!("geoip database already current"),
                        Err(_) => {}
                    }
                    failures = if result.is_ok() {
                        0
                    } else {
                        failures.saturating_add(1)
                    };
                    wait = if geoip.is_loaded() {
                        period
                    } else {
                        traffic::geoip::retry_delay(failures, period)
                    };
                    // While no database is loaded, only the first failure in
                    // a row is a warning; the retries would otherwise log the
                    // same error all day. A failed periodic refresh warns.
                    if let Err(e) = &result {
                        let message = if geoip.is_loaded() {
                            "geoip refresh failed, keeping the current database"
                        } else {
                            "geoip download failed, continuing without country and city enrichment"
                        };
                        if failures == 1 || geoip.is_loaded() {
                            tracing::warn!(error = %e, failures, retry_secs = wait.as_secs(), "{message}");
                        } else {
                            tracing::debug!(error = %e, failures, retry_secs = wait.as_secs(), "{message}");
                        }
                    }
                }
            });
        }
    }

    tokio::select! {
        _ = wait_for_signal() => {}
        result = services.join_next() => return unexpected_service_exit(result),
        // A running control task only stops at shutdown. If it stops or
        // panics before that, the Node is unmanageable, so exit non-zero
        // and let the service manager restart Sentinel.
        result = control_services.join_next(), if !control_services.is_empty() => {
            return Err(match result {
                Some(Err(error)) => format!("Sentinel control task failed: {error}"),
                _ => "Sentinel control task stopped unexpectedly".to_string(),
            }
            .into());
        }
    }
    tracing::info!("shutdown signal received");
    let _ = shutdown_tx.send(true);

    match tokio::time::timeout(SHUTDOWN_GRACE, async {
        while services.join_next().await.is_some() {}
        while control_services.join_next().await.is_some() {}
    })
    .await
    {
        Ok(()) => tracing::info!("all services stopped"),
        Err(_) => tracing::warn!("shutdown grace period elapsed, exiting anyway"),
    }
    Ok(())
}

#[cfg(unix)]
async fn wait_for_signal() {
    use tokio::signal::unix::{SignalKind, signal};
    let mut term = match signal(SignalKind::terminate()) {
        Ok(s) => s,
        Err(e) => {
            tracing::error!(error = %e, "failed to install SIGTERM handler");
            return;
        }
    };
    tokio::select! {
        _ = tokio::signal::ctrl_c() => tracing::info!("received interrupt"),
        _ = term.recv() => tracing::info!("received SIGTERM"),
    }
}

#[cfg(test)]
mod tests;

#[cfg(not(unix))]
async fn wait_for_signal() {
    let _ = tokio::signal::ctrl_c().await;
}
