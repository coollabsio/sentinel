use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::{Signer, SigningKey};
use rcgen::{CertificateParams, KeyPair};
use sentinel_protocol::{
    CAPABILITY_CORROSION_RECONCILE, CAPABILITY_LOGS_READ, CAPABILITY_SYSTEM_PING, PROTOCOL_MAX,
    PROTOCOL_MIN,
};
use tonic::transport::Server;

use super::*;

fn token(
    signing_key: &SigningKey,
    kid: &str,
    subject: &str,
    expires_delta: i64,
    not_before_delta: i64,
) -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let header = URL_SAFE_NO_PAD.encode(
        serde_json::to_vec(&serde_json::json!({
            "alg": "EdDSA", "typ": "JWT", "kid": kid
        }))
        .unwrap(),
    );
    let claims = URL_SAFE_NO_PAD.encode(
        serde_json::to_vec(&serde_json::json!({
            "iss": "coolify-dev", "aud": "flux", "purpose": "node-control-channel",
            "sub": subject, "jti": "token-id", "iat": now, "nbf": now + not_before_delta,
            "exp": now + expires_delta, "caps": [CAPABILITY_SYSTEM_PING],
            "pmin": PROTOCOL_MIN, "pmax": PROTOCOL_MAX
        }))
        .unwrap(),
    );
    let input = format!("{header}.{claims}");
    let signature = signing_key.sign(input.as_bytes());
    format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature.to_bytes()))
}

#[test]
fn verifies_bound_short_lived_eddsa_credentials() {
    let signing_key = SigningKey::from_bytes(&[7; 32]);
    let verifier = CredentialVerifier::new(
        "dev-key",
        signing_key.verifying_key().to_bytes(),
        "coolify-dev",
        Duration::from_secs(15 * 60),
    );
    let credential = token(&signing_key, "dev-key", "server-1", 15 * 60, -1);

    let claims = verifier.verify(&credential).unwrap();

    assert_eq!(claims.subject, "server-1");
    assert_eq!(claims.capabilities, vec![CAPABILITY_SYSTEM_PING]);
}

#[test]
fn rejects_wrong_key_id_subject_and_excessive_lifetime() {
    let signing_key = SigningKey::from_bytes(&[7; 32]);
    let verifier = CredentialVerifier::new(
        "dev-key",
        signing_key.verifying_key().to_bytes(),
        "coolify-dev",
        Duration::from_secs(15 * 60),
    );

    assert_eq!(
        verifier
            .verify(&token(&signing_key, "other", "server-1", 60, -1))
            .unwrap_err()
            .kind(),
        CredentialErrorKind::KeyId
    );
    assert_eq!(
        verifier
            .verify(&token(&signing_key, "dev-key", "server-1", 16 * 60, -1))
            .unwrap_err()
            .kind(),
        CredentialErrorKind::Lifetime
    );
    assert_eq!(
        verifier
            .verify(&token(&signing_key, "dev-key", "server-1", 60, 30))
            .unwrap_err()
            .kind(),
        CredentialErrorKind::Claims
    );
}

#[test]
fn selects_protocol_and_capabilities_for_valid_hello() {
    let claims = CredentialClaims {
        subject: "server-1".into(),
        capabilities: vec![
            CAPABILITY_SYSTEM_PING.into(),
            CAPABILITY_CORROSION_RECONCILE.into(),
        ],
        protocol_min: 1,
        protocol_max: 1,
        issued_at: 0,
        expires_at: i64::MAX,
    };
    let hello = sentinel_protocol::control::v1::Hello {
        server_id: "server-1".into(),
        sentinel_version: "main".into(),
        protocol_min: 1,
        protocol_max: 1,
        capabilities: vec![
            CAPABILITY_SYSTEM_PING.into(),
            CAPABILITY_CORROSION_RECONCILE.into(),
        ],
        boot_id: "boot-1".into(),
        trust_bundle_version: 1,
        ..Default::default()
    };

    let negotiated = negotiate(&claims, &hello).unwrap();

    assert_eq!(negotiated.protocol_version, 1);
    assert_eq!(
        negotiated.capabilities,
        vec![CAPABILITY_SYSTEM_PING, CAPABILITY_CORROSION_RECONCILE]
    );
}

#[tokio::test]
async fn accepts_a_hello_with_unknown_or_ungranted_capabilities_without_granting_them() {
    let claims = CredentialClaims {
        subject: "server-1".into(),
        capabilities: vec![CAPABILITY_SYSTEM_PING.into()],
        protocol_min: 1,
        protocol_max: 1,
        issued_at: 0,
        expires_at: i64::MAX,
    };
    let hello = sentinel_protocol::control::v1::Hello {
        server_id: "server-1".into(),
        sentinel_version: "9.9.9".into(),
        protocol_min: 1,
        protocol_max: 1,
        capabilities: vec![
            CAPABILITY_SYSTEM_PING.into(),
            CAPABILITY_LOGS_READ.into(),
            "future.capability.v7".into(),
        ],
        boot_id: "boot-1".into(),
        trust_bundle_version: 1,
        ..Default::default()
    };

    let negotiated = negotiate(&claims, &hello).unwrap();
    assert_eq!(negotiated.capabilities, vec![CAPABILITY_SYSTEM_PING]);

    let registry = ConnectionRegistry::default();
    let (sender, _receiver) = tokio::sync::mpsc::channel(1);
    registry
        .insert(
            "server-1",
            "connection-1",
            sender,
            negotiated.protocol_version,
            negotiated.capabilities,
        )
        .await;
    let result = registry
        .dispatch(
            "server-1",
            sentinel_protocol::control::v1::Command {
                command_id: "logs-1".into(),
                command_type: CAPABILITY_LOGS_READ.into(),
                ..Default::default()
            },
            Duration::from_secs(1),
        )
        .await;
    assert_eq!(result.unwrap_err(), CommandDispatchError::Unsupported);
}

#[test]
fn still_refuses_a_hello_with_an_invalid_identity_or_protocol() {
    let claims = CredentialClaims {
        subject: "server-1".into(),
        capabilities: vec![CAPABILITY_SYSTEM_PING.into()],
        protocol_min: 1,
        protocol_max: 1,
        issued_at: 0,
        expires_at: i64::MAX,
    };
    let hello = sentinel_protocol::control::v1::Hello {
        server_id: "server-1".into(),
        sentinel_version: "main".into(),
        protocol_min: 1,
        protocol_max: 1,
        capabilities: vec![CAPABILITY_SYSTEM_PING.into()],
        boot_id: "boot-1".into(),
        trust_bundle_version: 1,
        ..Default::default()
    };

    for invalid in [
        sentinel_protocol::control::v1::Hello {
            sentinel_version: String::new(),
            ..hello.clone()
        },
        sentinel_protocol::control::v1::Hello {
            server_id: "server-2".into(),
            ..hello.clone()
        },
        sentinel_protocol::control::v1::Hello {
            protocol_min: 2,
            protocol_max: 2,
            ..hello.clone()
        },
    ] {
        assert!(negotiate(&claims, &invalid).is_err());
    }
}

#[tokio::test]
async fn logs_read_route_returns_sentinel_log_events() {
    let registry = ConnectionRegistry::default();
    let (sender, mut receiver) = tokio::sync::mpsc::channel(1);
    registry
        .insert(
            "server-1",
            "connection-1",
            sender,
            1,
            vec![CAPABILITY_LOGS_READ.into()],
        )
        .await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(serve_internal_api(
        listener,
        registry.clone(),
        "internal-secret".into(),
    ));
    let request = tokio::spawn(
        reqwest::Client::new()
            .post(format!("http://{address}/v1/commands/logs.read"))
            .bearer_auth("internal-secret")
            .json(&serde_json::json!({
                "server_id": "server-1",
                "source": "discovery_dns",
                "limit": 50,
            }))
            .send(),
    );

    let message = receiver.recv().await.unwrap();
    let Some(sentinel_protocol::control::v1::control_message::Message::Command(command)) =
        message.message
    else {
        panic!("expected a command");
    };
    assert_eq!(command.command_type, CAPABILITY_LOGS_READ);
    assert!(matches!(
        command.payload,
        Some(sentinel_protocol::control::v1::command::Payload::LogsRead(
            sentinel_protocol::control::v1::LogsReadRequest { source, limit: 50 }
        )) if source == sentinel_protocol::control::v1::LogSource::DiscoveryDns as i32
    ));
    registry
        .complete(
            "server-1",
            sentinel_protocol::control::v1::CommandResult {
                event_id: format!("{}:result", command.command_id),
                command_id: command.command_id.clone(),
                status: sentinel_protocol::control::v1::CommandStatus::Succeeded.into(),
                observed_at_unix_ms: 1_700_000_000_500,
                payload: Some(
                    sentinel_protocol::control::v1::command_result::Payload::LogsRead(
                        sentinel_protocol::control::v1::LogsReadResult {
                            source: sentinel_protocol::control::v1::LogSource::DiscoveryDns.into(),
                            events: vec![sentinel_protocol::control::v1::LogEvent {
                                timestamp_unix_ms: 1_700_000_000_000,
                                level: "warn".into(),
                                component: "coolify-discovery-dns".into(),
                                message: "query failed".into(),
                                fields: [("_PID".to_string(), "42".to_string())].into(),
                            }],
                            truncated: true,
                        },
                    ),
                ),
            },
        )
        .await;

    let response = request.await.unwrap().unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    assert_eq!(
        response.json::<serde_json::Value>().await.unwrap(),
        serde_json::json!({
            "command_id": command.command_id,
            "observed_at_unix_ms": 1_700_000_000_500_i64,
            "source": "discovery_dns",
            "truncated": true,
            "events": [{
                "timestamp_unix_ms": 1_700_000_000_000_i64,
                "level": "warn",
                "component": "coolify-discovery-dns",
                "message": "query failed",
                "fields": {"_PID": "42"}
            }]
        })
    );
    server.abort();
}

#[tokio::test]
async fn logs_read_route_validates_the_request_and_capability() {
    let registry = ConnectionRegistry::default();
    let (sender, _receiver) = tokio::sync::mpsc::channel(1);
    registry
        .insert(
            "server-1",
            "connection-1",
            sender,
            1,
            vec![CAPABILITY_SYSTEM_PING.into()],
        )
        .await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(serve_internal_api(
        listener,
        registry,
        "internal-secret".into(),
    ));
    let send = |token: &str, body: serde_json::Value| {
        reqwest::Client::new()
            .post(format!("http://{address}/v1/commands/logs.read"))
            .bearer_auth(token)
            .json(&body)
            .send()
    };
    let valid = |server_id: &str| serde_json::json!({"server_id": server_id, "source": "sentinel", "limit": 10});

    for (token, body, status) in [
        (
            "wrong",
            valid("server-1"),
            reqwest::StatusCode::UNAUTHORIZED,
        ),
        (
            "internal-secret",
            serde_json::json!({"server_id": "server-1", "source": "sentinel", "limit": 0}),
            reqwest::StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            "internal-secret",
            serde_json::json!({"server_id": "server-1", "source": "sentinel", "limit": 501}),
            reqwest::StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            "internal-secret",
            serde_json::json!({"server_id": "server-1", "source": "syslog", "limit": 10}),
            reqwest::StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            "internal-secret",
            valid("offline"),
            reqwest::StatusCode::NOT_FOUND,
        ),
        (
            "internal-secret",
            valid("server-1"),
            reqwest::StatusCode::CONFLICT,
        ),
    ] {
        assert_eq!(
            send(token, body.clone()).await.unwrap().status(),
            status,
            "{body}"
        );
    }
    server.abort();
}

#[tokio::test]
async fn registry_replaces_the_previous_connection() {
    let registry = ConnectionRegistry::default();
    let (first_tx, mut first_rx) = tokio::sync::mpsc::channel(1);
    let (second_tx, _) = tokio::sync::mpsc::channel(1);
    registry
        .insert("server-1", "connection-1", first_tx, 1, vec![])
        .await;
    registry
        .insert("server-1", "connection-2", second_tx, 1, vec![])
        .await;

    let message = first_rx.recv().await.unwrap();
    assert!(matches!(
        message.message,
        Some(sentinel_protocol::control::v1::control_message::Message::ShutdownHint(_))
    ));
    assert_eq!(
        registry.get("server-1").await.unwrap().connection_id,
        "connection-2"
    );
}

#[tokio::test]
async fn revoking_a_server_refuses_its_earlier_credentials_and_closes_its_connection() {
    let registry = ConnectionRegistry::default();
    let (sender, mut receiver) = tokio::sync::mpsc::channel(1);
    registry
        .insert("server-1", "connection-1", sender, 1, vec![])
        .await;
    let now = now_millis() / 1_000;
    assert!(!registry.is_revoked("server-1", now));

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(serve_internal_api(
        listener,
        registry.clone(),
        "internal-secret".into(),
    ));
    let revoke = |token: &'static str| {
        reqwest::Client::new()
            .post(format!("http://{address}/v1/servers/revoke"))
            .bearer_auth(token)
            .json(&serde_json::json!({ "server_id": "server-1" }))
            .send()
    };
    assert_eq!(
        revoke("wrong").await.unwrap().status(),
        reqwest::StatusCode::UNAUTHORIZED
    );
    assert!(registry.get("server-1").await.is_some());
    assert_eq!(
        revoke("internal-secret").await.unwrap().status(),
        reqwest::StatusCode::NO_CONTENT
    );

    let message = receiver.recv().await.unwrap();
    assert!(matches!(
        message.message,
        Some(sentinel_protocol::control::v1::control_message::Message::ShutdownHint(_))
    ));
    assert!(registry.get("server-1").await.is_none());
    // The revoke reads its own clock, which can be a second after `now`.
    let after = now_millis() / 1_000;
    assert!(registry.is_revoked("server-1", now));
    assert!(!registry.is_revoked("server-1", after + 1));
    assert!(!registry.is_revoked("server-2", now));
    server.abort();
}

#[tokio::test]
async fn registry_routes_a_ping_result_to_the_waiting_request() {
    let registry = ConnectionRegistry::default();
    let (sender, mut receiver) = tokio::sync::mpsc::channel(1);
    registry
        .insert(
            "server-1",
            "connection-1",
            sender,
            1,
            vec![CAPABILITY_SYSTEM_PING.into()],
        )
        .await;
    let command = sentinel_protocol::control::v1::Command {
        command_id: "command-1".into(),
        command_type: CAPABILITY_SYSTEM_PING.into(),
        payload_version: 1,
        created_at_unix_ms: now_millis(),
        payload: Some(
            sentinel_protocol::control::v1::command::Payload::SystemPing(
                sentinel_protocol::control::v1::SystemPingRequest {
                    nonce: "nonce-1".into(),
                },
            ),
        ),
        expires_at_unix_ms: now_millis() + 10_000,
    };
    let pending_registry = registry.clone();
    let waiter = tokio::spawn(async move {
        pending_registry
            .dispatch("server-1", command, Duration::from_secs(1))
            .await
    });
    receiver.recv().await.unwrap();
    registry
        .complete(
            "server-1",
            sentinel_protocol::control::v1::CommandResult {
                event_id: "event-1".into(),
                command_id: "command-1".into(),
                status: sentinel_protocol::control::v1::CommandStatus::Succeeded.into(),
                observed_at_unix_ms: now_millis(),
                payload: None,
            },
        )
        .await;

    assert_eq!(waiter.await.unwrap().unwrap().command_id, "command-1");
}

#[tokio::test]
async fn registry_reports_an_offline_server_without_waiting() {
    let result = ConnectionRegistry::default()
        .dispatch(
            "offline",
            sentinel_protocol::control::v1::Command::default(),
            Duration::from_secs(1),
        )
        .await;

    assert_eq!(result.unwrap_err(), CommandDispatchError::Offline);
}

#[tokio::test]
async fn registry_times_out_when_sentinel_does_not_return_a_result() {
    let registry = ConnectionRegistry::default();
    let (sender, mut receiver) = tokio::sync::mpsc::channel(1);
    registry
        .insert(
            "server-1",
            "connection-1",
            sender,
            1,
            vec![CAPABILITY_SYSTEM_PING.into()],
        )
        .await;
    let command = sentinel_protocol::control::v1::Command {
        command_id: "command-timeout".into(),
        command_type: CAPABILITY_SYSTEM_PING.into(),
        ..Default::default()
    };

    let result = registry
        .dispatch("server-1", command, Duration::from_millis(1))
        .await;
    assert!(receiver.recv().await.is_some());
    assert_eq!(result.unwrap_err(), CommandDispatchError::Timeout);
}

#[tokio::test]
async fn coolify_driven_endpoint_reconcile_route_is_removed() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(serve_internal_api(
        listener,
        ConnectionRegistry::default(),
        "internal-secret".into(),
    ));

    let response = reqwest::Client::new()
        .post(format!(
            "http://{address}/v1/commands/discovery.corrosion.endpoints.reconcile"
        ))
        .bearer_auth("internal-secret")
        .json(&serde_json::json!({
            "server_id": "server-1",
            "command_id": "endpoint-1",
            "owner_node_ip": "10.240.0.2",
            "endpoints": []
        }))
        .send()
        .await
        .unwrap();

    assert_eq!(response.status(), reqwest::StatusCode::NOT_FOUND);
    server.abort();
}

#[tokio::test]
async fn corrosion_reconcile_route_forwards_the_node_dns_name() {
    let registry = ConnectionRegistry::default();
    let (sender, mut receiver) = tokio::sync::mpsc::channel(1);
    registry
        .insert(
            "server-1",
            "connection-1",
            sender,
            1,
            vec![CAPABILITY_CORROSION_RECONCILE.into()],
        )
        .await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(serve_internal_api(
        listener,
        registry.clone(),
        "internal-secret".into(),
    ));
    let request = tokio::spawn(
        reqwest::Client::new()
            .post(format!(
                "http://{address}/v1/commands/discovery.corrosion.reconcile"
            ))
            .bearer_auth("internal-secret")
            .json(&serde_json::json!({
                "server_id": "server-1",
                "command_id": "corrosion-1",
                "version": "v1.0.0",
                "cluster_id": "cluster-one",
                "bind_address": "10.240.0.2",
                "peers": ["10.240.0.3:8787"],
                "node_dns_name": "worker-1",
            }))
            .send(),
    );

    let message = receiver.recv().await.unwrap();
    let Some(sentinel_protocol::control::v1::control_message::Message::Command(command)) =
        message.message
    else {
        panic!("expected a command");
    };
    let Some(sentinel_protocol::control::v1::command::Payload::CorrosionReconcile(payload)) =
        command.payload
    else {
        panic!("expected a Corrosion reconcile payload");
    };
    assert_eq!(payload.node_dns_name, "worker-1");
    assert_eq!(payload.bind_address, "10.240.0.2");
    registry
        .complete(
            "server-1",
            sentinel_protocol::control::v1::CommandResult {
                event_id: "corrosion-1:result".into(),
                command_id: "corrosion-1".into(),
                status: sentinel_protocol::control::v1::CommandStatus::Succeeded.into(),
                observed_at_unix_ms: now_millis(),
                payload: Some(
                    sentinel_protocol::control::v1::command_result::Payload::CorrosionReconcile(
                        sentinel_protocol::control::v1::CorrosionReconcileResult {
                            state: Some(sentinel_protocol::control::v1::CorrosionInspectResult {
                                version: "v1.0.0".into(),
                                member_state: "joining".into(),
                                endpoint_count: 0,
                                last_convergence_unix_seconds: None,
                                alive_member_count: Some(1),
                            }),
                            changed: true,
                        },
                    ),
                ),
            },
        )
        .await;

    let response = request.await.unwrap().unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    let body: serde_json::Value = response.json().await.unwrap();
    assert_eq!(body["member_state"], "joining");
    assert_eq!(body["alive_member_count"], 1);
    server.abort();
}

#[tokio::test]
async fn corrosion_reconcile_route_requires_the_node_dns_name() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(serve_internal_api(
        listener,
        ConnectionRegistry::default(),
        "internal-secret".into(),
    ));

    let response = reqwest::Client::new()
        .post(format!(
            "http://{address}/v1/commands/discovery.corrosion.reconcile"
        ))
        .bearer_auth("internal-secret")
        .json(&serde_json::json!({
            "server_id": "server-1",
            "command_id": "corrosion-1",
            "version": "v1.0.0",
            "cluster_id": "cluster-one",
            "bind_address": "10.240.0.2",
        }))
        .send()
        .await
        .unwrap();

    assert_eq!(response.status(), reqwest::StatusCode::UNPROCESSABLE_ENTITY);
    server.abort();
}

#[test]
fn validates_and_canonicalizes_workload_pull_policy() {
    use crate::internal_api::workload_pull_policy;

    assert_eq!(workload_pull_policy("").unwrap(), "");
    assert_eq!(workload_pull_policy("missing").unwrap(), "");
    assert_eq!(workload_pull_policy("newer").unwrap(), "newer");
    assert_eq!(workload_pull_policy("always").unwrap(), "always");
    for invalid in ["never", "Newer", "newer --privileged", " always"] {
        assert_eq!(
            workload_pull_policy(invalid).unwrap_err().0,
            axum::http::StatusCode::UNPROCESSABLE_ENTITY
        );
    }
}

#[tokio::test]
async fn workload_deploy_route_rejects_an_invalid_pull_policy() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(serve_internal_api(
        listener,
        ConnectionRegistry::default(),
        "internal-secret".into(),
    ));
    let deploy = |pull_policy: Option<&str>| {
        let mut body = serde_json::json!({
            "server_id": "server-1",
            "command_id": "deploy-1",
            "name": "coolify-test-web",
            "image": "docker.io/library/nginx:latest",
            "restart_policy": "unless-stopped",
        });
        if let Some(pull_policy) = pull_policy {
            body["pull_policy"] = pull_policy.into();
        }
        reqwest::Client::new()
            .post(format!("http://{address}/v1/commands/workload.deploy"))
            .bearer_auth("internal-secret")
            .json(&body)
            .send()
    };

    assert_eq!(
        deploy(Some("never")).await.unwrap().status(),
        reqwest::StatusCode::UNPROCESSABLE_ENTITY
    );
    for accepted in [
        None,
        Some(""),
        Some("missing"),
        Some("newer"),
        Some("always"),
    ] {
        assert_eq!(
            deploy(accepted).await.unwrap().status(),
            reqwest::StatusCode::NOT_FOUND,
            "{accepted:?} should pass validation and reach dispatch"
        );
    }
    server.abort();
}

#[tokio::test]
async fn workload_deploy_route_sends_files_and_dns_search_to_a_sentinel_that_supports_them() {
    use base64::Engine;

    let registry = ConnectionRegistry::default();
    let (sender, mut receiver) = tokio::sync::mpsc::channel(1);
    registry
        .insert(
            "server-1",
            "connection-1",
            sender,
            1,
            vec![
                sentinel_protocol::CAPABILITY_WORKLOAD_DEPLOY.into(),
                sentinel_protocol::CAPABILITY_WORKLOAD_DNS_SEARCH.into(),
                sentinel_protocol::CAPABILITY_WORKLOAD_FILES.into(),
                sentinel_protocol::CAPABILITY_WORKLOAD_CONTAINER_SOCKET.into(),
                sentinel_protocol::CAPABILITY_WORKLOAD_USER.into(),
                sentinel_protocol::CAPABILITY_WORKLOAD_RUNTIME_OPTIONS.into(),
            ],
        )
        .await;
    let (old_sender, _old_receiver) = tokio::sync::mpsc::channel(1);
    registry
        .insert(
            "server-old",
            "connection-2",
            old_sender,
            1,
            vec![sentinel_protocol::CAPABILITY_WORKLOAD_DEPLOY.into()],
        )
        .await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(serve_internal_api(
        listener,
        registry.clone(),
        "internal-secret".into(),
    ));
    let encoded = base64::engine::general_purpose::STANDARD.encode(b"listen 80;");
    let body = |server_id: &str, files: serde_json::Value| {
        serde_json::json!({
            "server_id": server_id,
            "command_id": "deploy-1",
            "name": "coolify-p1test-main",
            "image": "docker.io/library/nginx:latest",
            "restart_policy": "no",
            "dns_search": ["shop.coolify.internal"],
            "files": files,
            "container_socket_paths": ["/var/run/docker.sock"],
            "user": "0:0",
            "shm_size_bytes": 268435456,
            "ulimits": [{"name": "nofile", "soft": 1024, "hard": 65535}],
            "tmpfs": [{"path": "/tmp"}, {"path": "/cache", "size_bytes": 1048576}],
            "stop_timeout_seconds": 90,
            "tty": true,
            "stdin_open": true,
        })
    };
    let post = |body: serde_json::Value| {
        reqwest::Client::new()
            .post(format!("http://{address}/v1/commands/workload.deploy"))
            .bearer_auth("internal-secret")
            .json(&body)
            .send()
    };

    // A Sentinel without the capabilities would drop the fields.
    let response = post(body(
        "server-old",
        serde_json::json!([{"path": "/etc/nginx.conf", "content_base64": encoded}]),
    ))
    .await
    .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::CONFLICT);
    let response = post(serde_json::json!({
        "server_id": "server-old",
        "command_id": "deploy-1",
        "name": "coolify-p1test-main",
        "image": "docker.io/library/nginx:latest",
        "restart_policy": "no",
        "container_socket_paths": ["/var/run/docker.sock"],
    }))
    .await
    .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::CONFLICT);
    let response = post(serde_json::json!({
        "server_id": "server-old",
        "command_id": "deploy-1",
        "name": "coolify-p1test-main",
        "image": "docker.io/library/nginx:latest",
        "restart_policy": "no",
        "user": "1000:1000",
    }))
    .await
    .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::CONFLICT);
    for (key, value) in [
        ("shm_size_bytes", serde_json::json!(1024)),
        (
            "ulimits",
            serde_json::json!([{"name": "nofile", "soft": 1, "hard": 1}]),
        ),
        ("tmpfs", serde_json::json!([{"path": "/tmp"}])),
        ("stop_timeout_seconds", serde_json::json!(30)),
        ("tty", serde_json::json!(true)),
        ("stdin_open", serde_json::json!(true)),
    ] {
        let mut request = serde_json::json!({
            "server_id": "server-old",
            "command_id": "deploy-1",
            "name": "coolify-p1test-main",
            "image": "docker.io/library/nginx:latest",
            "restart_policy": "no",
        });
        request[key] = value;
        let response = post(request).await.unwrap();
        assert_eq!(response.status(), reqwest::StatusCode::CONFLICT, "{key}");
    }
    let response = post(body(
        "server-1",
        serde_json::json!([{"path": "/etc/nginx.conf", "content_base64": "not base64!"}]),
    ))
    .await
    .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::UNPROCESSABLE_ENTITY);
    let too_large = "A".repeat(1_398_108);
    let response = post(body(
        "server-1",
        serde_json::json!([{"path": "/big", "content_base64": too_large}]),
    ))
    .await
    .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::UNPROCESSABLE_ENTITY);

    // Four files of 1 MiB fit in the body limit.
    let mib = base64::engine::general_purpose::STANDARD.encode(vec![0u8; 1024 * 1024]);
    let mut files: Vec<_> = (0..4)
        .map(|index| serde_json::json!({"path": format!("/f{index}"), "content_base64": mib}))
        .collect();
    files.push(serde_json::json!({
        "path": "/etc/nginx.conf",
        "content_base64": encoded,
        "mode": "0600",
    }));
    files.push(serde_json::json!({"path": "/data", "directory": true}));
    let mut request = tokio::spawn(post(body("server-1", serde_json::Value::Array(files))));

    let message = tokio::select! {
        message = receiver.recv() => message.unwrap(),
        response = &mut request => panic!("no dispatch: {:?}", response.unwrap().unwrap().text().await),
    };
    let Some(sentinel_protocol::control::v1::control_message::Message::Command(command)) =
        message.message
    else {
        panic!("expected a command");
    };
    let Some(sentinel_protocol::control::v1::command::Payload::WorkloadDeploy(deploy)) =
        command.payload
    else {
        panic!("expected a deploy");
    };
    assert_eq!(deploy.dns_search, ["shop.coolify.internal"]);
    assert_eq!(deploy.container_socket_paths, ["/var/run/docker.sock"]);
    assert_eq!(deploy.user, "0:0");
    assert_eq!(deploy.shm_size_bytes, Some(268_435_456));
    assert_eq!(deploy.ulimits.len(), 1);
    assert_eq!(
        (
            deploy.ulimits[0].name.as_str(),
            deploy.ulimits[0].soft,
            deploy.ulimits[0].hard
        ),
        ("nofile", 1024, 65_535)
    );
    assert_eq!(deploy.tmpfs.len(), 2);
    assert_eq!(
        (deploy.tmpfs[0].path.as_str(), deploy.tmpfs[0].size_bytes),
        ("/tmp", 0)
    );
    assert_eq!(
        (deploy.tmpfs[1].path.as_str(), deploy.tmpfs[1].size_bytes),
        ("/cache", 1_048_576)
    );
    assert_eq!(deploy.stop_timeout_seconds, Some(90));
    assert!(deploy.tty && deploy.stdin_open);
    assert_eq!(deploy.files.len(), 6);
    assert_eq!(deploy.files[0].content.len(), 1024 * 1024);
    assert_eq!(deploy.files[4].path, "/etc/nginx.conf");
    assert_eq!(deploy.files[4].content, b"listen 80;");
    assert_eq!(deploy.files[4].mode, "0600");
    assert!(!deploy.files[4].directory);
    assert!(deploy.files[5].directory);
    assert!(deploy.files[5].content.is_empty());
    // The debug output never holds file contents.
    assert!(!format!("{deploy:?}").contains("listen"));

    registry
        .complete(
            "server-1",
            sentinel_protocol::control::v1::CommandResult {
                event_id: "deploy-1:result".into(),
                command_id: "deploy-1".into(),
                status: sentinel_protocol::control::v1::CommandStatus::Succeeded.into(),
                observed_at_unix_ms: now_millis(),
                payload: Some(
                    sentinel_protocol::control::v1::command_result::Payload::WorkloadDeploy(
                        sentinel_protocol::control::v1::WorkloadDeployResult {
                            runtime_id: "0123abcd".into(),
                            name: "coolify-p1test-main".into(),
                            image: "docker.io/library/nginx:latest".into(),
                        },
                    ),
                ),
            },
        )
        .await;
    let response = request.await.unwrap().unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    server.abort();
}

#[tokio::test]
async fn workload_deploy_route_sends_secret_owners_only_to_a_sentinel_that_supports_them() {
    let registry = ConnectionRegistry::default();
    let (sender, mut receiver) = tokio::sync::mpsc::channel(1);
    registry
        .insert(
            "server-1",
            "connection-1",
            sender,
            1,
            vec![
                sentinel_protocol::CAPABILITY_WORKLOAD_DEPLOY.into(),
                sentinel_protocol::CAPABILITY_WORKLOAD_SECRETS.into(),
                sentinel_protocol::CAPABILITY_WORKLOAD_SECRETS_OWNER.into(),
            ],
        )
        .await;
    let (old_sender, _old_receiver) = tokio::sync::mpsc::channel(1);
    registry
        .insert(
            "server-old",
            "connection-2",
            old_sender,
            1,
            vec![
                sentinel_protocol::CAPABILITY_WORKLOAD_DEPLOY.into(),
                sentinel_protocol::CAPABILITY_WORKLOAD_SECRETS.into(),
            ],
        )
        .await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(serve_internal_api(
        listener,
        registry.clone(),
        "internal-secret".into(),
    ));
    let body = |server_id: &str, secrets: serde_json::Value| {
        serde_json::json!({
            "server_id": server_id,
            "command_id": "deploy-1",
            "name": "coolify-p1test-main",
            "image": "docker.io/library/nginx:latest",
            "restart_policy": "no",
            "secrets": secrets,
        })
    };
    let post = |body: serde_json::Value| {
        reqwest::Client::new()
            .post(format!("http://{address}/v1/commands/workload.deploy"))
            .bearer_auth("internal-secret")
            .json(&body)
            .send()
    };

    let owned = serde_json::json!({
        "db_password": {"value": "hunter2", "uid": 1000, "gid": 1001, "mode": 256},
        "api_key": "plain",
        "token": {"value": "t", "uid": null},
    });
    let response = post(body("server-old", owned.clone())).await.unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::CONFLICT);
    let response = post(body(
        "server-1",
        serde_json::json!({"db_password": {"value": "x", "mode": -1}}),
    ))
    .await
    .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::UNPROCESSABLE_ENTITY);

    let request = tokio::spawn(post(body("server-1", owned)));
    let message = receiver.recv().await.unwrap();
    let Some(sentinel_protocol::control::v1::control_message::Message::Command(command)) =
        message.message
    else {
        panic!("expected a command");
    };
    let Some(sentinel_protocol::control::v1::command::Payload::WorkloadDeploy(deploy)) =
        command.payload
    else {
        panic!("expected a deploy");
    };
    let secret =
        |key: &str, value: &str, uid, gid, mode| sentinel_protocol::control::v1::WorkloadSecret {
            key: key.into(),
            value: value.into(),
            uid,
            gid,
            mode,
        };
    assert_eq!(
        deploy.secrets,
        [
            secret("api_key", "plain", None, None, None),
            secret(
                "db_password",
                "hunter2",
                Some(1000),
                Some(1001),
                Some(0o400)
            ),
            secret("token", "t", None, None, None),
        ]
    );
    request.abort();
    server.abort();
}

#[tokio::test]
async fn workload_deploy_route_returns_the_sentinel_failure_message() {
    let registry = ConnectionRegistry::default();
    let (sender, mut receiver) = tokio::sync::mpsc::channel(1);
    registry
        .insert(
            "server-1",
            "connection-1",
            sender,
            1,
            vec![sentinel_protocol::CAPABILITY_WORKLOAD_DEPLOY.into()],
        )
        .await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(serve_internal_api(
        listener,
        registry.clone(),
        "internal-secret".into(),
    ));
    let request = tokio::spawn(
        reqwest::Client::new()
            .post(format!("http://{address}/v1/commands/workload.deploy"))
            .bearer_auth("internal-secret")
            .json(&serde_json::json!({
                "server_id": "server-1",
                "command_id": "deploy-1",
                "name": "coolify-test-web",
                "image": "docker.io/library/nginx:latest",
                "restart_policy": "unless-stopped",
            }))
            .send(),
    );

    receiver.recv().await.unwrap();
    registry
        .complete(
            "server-1",
            sentinel_protocol::control::v1::CommandResult {
                event_id: "deploy-1:result".into(),
                command_id: "deploy-1".into(),
                status: sentinel_protocol::control::v1::CommandStatus::Failed.into(),
                observed_at_unix_ms: now_millis(),
                payload: Some(
                    sentinel_protocol::control::v1::command_result::Payload::Error(
                        sentinel_protocol::control::v1::CommandError {
                            code: "workload_deploy_failed".into(),
                            message: "listen tcp4 10.240.0.2:8080: bind: address already in use"
                                .into(),
                        },
                    ),
                ),
            },
        )
        .await;

    let response = request.await.unwrap().unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::BAD_GATEWAY);
    assert_eq!(
        response.text().await.unwrap(),
        "listen tcp4 10.240.0.2:8080: bind: address already in use"
    );
    server.abort();
}

struct TestTlsMaterial {
    certificate: String,
    private_key: String,
}

fn test_tls_material(expired: bool) -> TestTlsMaterial {
    let now = time::OffsetDateTime::now_utc();
    let mut parameters = CertificateParams::new(vec!["localhost".into()]).unwrap();
    parameters.not_before = now - time::Duration::minutes(1);
    parameters.not_after = if expired {
        now - time::Duration::seconds(1)
    } else {
        now + time::Duration::hours(1)
    };
    let private_key = KeyPair::generate().unwrap();
    let certificate = parameters.self_signed(&private_key).unwrap();

    TestTlsMaterial {
        certificate: certificate.pem(),
        private_key: private_key.serialize_pem(),
    }
}

struct TestTlsFiles {
    certificate_path: PathBuf,
    private_key_path: PathBuf,
}

impl TestTlsFiles {
    fn new(certificate: &str, private_key: &str) -> Self {
        static NEXT_FILE_ID: AtomicUsize = AtomicUsize::new(0);
        let id = NEXT_FILE_ID.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let certificate_path = std::env::temp_dir().join(format!("flux-tls-{nanos}-{id}.crt"));
        let private_key_path = std::env::temp_dir().join(format!("flux-tls-{nanos}-{id}.key"));
        std::fs::write(&certificate_path, certificate).unwrap();
        std::fs::write(&private_key_path, private_key).unwrap();

        Self {
            certificate_path,
            private_key_path,
        }
    }
}

impl Drop for TestTlsFiles {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.certificate_path);
        let _ = std::fs::remove_file(&self.private_key_path);
    }
}

#[test]
fn loads_valid_flux_tls_files() {
    let material = test_tls_material(false);
    let files = TestTlsFiles::new(&material.certificate, &material.private_key);

    assert!(
        load_server_tls(
            Some(files.certificate_path.clone()),
            Some(files.private_key_path.clone()),
            false,
        )
        .unwrap()
        .is_some()
    );
}

#[test]
fn configures_tonic_with_validated_flux_tls() {
    let material = test_tls_material(false);
    let files = TestTlsFiles::new(&material.certificate, &material.private_key);
    let tls_config = load_server_tls(
        Some(files.certificate_path.clone()),
        Some(files.private_key_path.clone()),
        false,
    )
    .unwrap()
    .unwrap();

    assert!(Server::builder().tls_config(tls_config).is_ok());
}

#[test]
fn rejects_incomplete_flux_tls_configuration() {
    let material = test_tls_material(false);
    let files = TestTlsFiles::new(&material.certificate, &material.private_key);

    let error = load_server_tls(Some(files.certificate_path.clone()), None, false).unwrap_err();

    assert_eq!(
        error.to_string(),
        "FLUX_TLS_CERT_PATH and FLUX_TLS_KEY_PATH must both be set"
    );
}

#[test]
fn rejects_unreadable_flux_tls_files_without_exposing_the_path() {
    let missing = PathBuf::from("/tmp/flux-tls-does-not-exist.pem");

    let error =
        load_server_tls(Some(missing), Some(PathBuf::from("/tmp/key.pem")), false).unwrap_err();

    assert_eq!(error.to_string(), "cannot read Flux TLS certificate");
}

#[test]
fn rejects_invalid_flux_tls_pem() {
    let files = TestTlsFiles::new("not a certificate", "not a private key");

    let error = load_server_tls(
        Some(files.certificate_path.clone()),
        Some(files.private_key_path.clone()),
        false,
    )
    .unwrap_err();

    assert_eq!(error.to_string(), "Flux TLS certificate is invalid");
}

#[test]
fn rejects_flux_tls_certificate_and_private_key_mismatch() {
    let certificate = test_tls_material(false);
    let private_key = test_tls_material(false);
    let files = TestTlsFiles::new(&certificate.certificate, &private_key.private_key);

    let error = load_server_tls(
        Some(files.certificate_path.clone()),
        Some(files.private_key_path.clone()),
        false,
    )
    .unwrap_err();

    assert_eq!(
        error.to_string(),
        "Flux TLS certificate and private key do not match"
    );
}

#[test]
fn rejects_an_expired_flux_tls_leaf_certificate() {
    let material = test_tls_material(true);
    let files = TestTlsFiles::new(&material.certificate, &material.private_key);

    let error = load_server_tls(
        Some(files.certificate_path.clone()),
        Some(files.private_key_path.clone()),
        false,
    )
    .unwrap_err();

    assert_eq!(
        error.to_string(),
        "Flux TLS certificate is not currently valid"
    );
}

#[test]
fn permits_plaintext_only_with_the_explicit_development_opt_in() {
    let error = load_server_tls(None, None, false).unwrap_err();

    assert_eq!(
        error.to_string(),
        "Flux TLS is required unless FLUX_DEVELOPMENT_ALLOW_PLAINTEXT=true"
    );
    assert!(load_server_tls(None, None, true).unwrap().is_none());
}

#[tokio::test]
async fn trust_bundle_update_route_forwards_the_bundle_and_returns_the_installed_version() {
    let registry = ConnectionRegistry::default();
    let (sender, mut receiver) = tokio::sync::mpsc::channel(1);
    registry
        .insert(
            "server-1",
            "connection-1",
            sender,
            1,
            vec![sentinel_protocol::CAPABILITY_TRUST_BUNDLE_UPDATE.into()],
        )
        .await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(serve_internal_api(
        listener,
        registry.clone(),
        "internal-secret".into(),
    ));
    let bundle = "-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n";
    let request = tokio::spawn(
        reqwest::Client::new()
            .post(format!("http://{address}/v1/commands/trust.bundle.update"))
            .bearer_auth("internal-secret")
            .json(&serde_json::json!({
                "server_id": "server-1",
                "command_id": "trust-bundle-3",
                "version": 3,
                "bundle_pem": bundle,
            }))
            .send(),
    );

    let message = receiver.recv().await.unwrap();
    let Some(sentinel_protocol::control::v1::control_message::Message::Command(command)) =
        message.message
    else {
        panic!("expected a command");
    };
    assert_eq!(command.command_id, "trust-bundle-3");
    assert_eq!(
        command.command_type,
        sentinel_protocol::CAPABILITY_TRUST_BUNDLE_UPDATE
    );
    assert!(matches!(
        &command.payload,
        Some(sentinel_protocol::control::v1::command::Payload::TrustBundleUpdate(
            sentinel_protocol::control::v1::TrustBundleUpdateRequest { version: 3, bundle_pem }
        )) if bundle_pem == bundle
    ));
    registry
        .complete(
            "server-1",
            sentinel_protocol::control::v1::CommandResult {
                event_id: "trust-bundle-3:result".into(),
                command_id: "trust-bundle-3".into(),
                status: sentinel_protocol::control::v1::CommandStatus::Succeeded.into(),
                observed_at_unix_ms: 1_700_000_000_500,
                payload: Some(
                    sentinel_protocol::control::v1::command_result::Payload::TrustBundleUpdate(
                        sentinel_protocol::control::v1::TrustBundleUpdateResult {
                            installed_version: 3,
                            changed: true,
                        },
                    ),
                ),
            },
        )
        .await;

    let response = request.await.unwrap().unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    assert_eq!(
        response.json::<serde_json::Value>().await.unwrap(),
        serde_json::json!({
            "command_id": "trust-bundle-3",
            "observed_at_unix_ms": 1_700_000_000_500_i64,
            "installed_version": 3,
            "changed": true,
        })
    );
    server.abort();
}

#[tokio::test]
async fn trust_bundle_update_route_validates_the_request_and_capability() {
    let registry = ConnectionRegistry::default();
    let (sender, _receiver) = tokio::sync::mpsc::channel(1);
    registry
        .insert(
            "server-1",
            "connection-1",
            sender,
            1,
            vec![CAPABILITY_SYSTEM_PING.into()],
        )
        .await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(serve_internal_api(
        listener,
        registry,
        "internal-secret".into(),
    ));
    let send = |token: &str, body: serde_json::Value| {
        reqwest::Client::new()
            .post(format!("http://{address}/v1/commands/trust.bundle.update"))
            .bearer_auth(token)
            .json(&body)
            .send()
    };
    let body = |server_id: &str, command_id: &str, version: u64, bundle: &str| serde_json::json!({"server_id": server_id, "command_id": command_id, "version": version, "bundle_pem": bundle});
    let pem = "-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n";

    for (token, request, status) in [
        (
            "wrong",
            body("server-1", "trust-1", 2, pem),
            reqwest::StatusCode::UNAUTHORIZED,
        ),
        (
            "wrong",
            body("server-1", "trust-1", 0, pem),
            reqwest::StatusCode::UNAUTHORIZED,
        ),
        (
            "internal-secret",
            body("server-1", "trust-1", 0, pem),
            reqwest::StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            "internal-secret",
            body("server-1", "trust-1", 2, " "),
            reqwest::StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            "internal-secret",
            body("server-1", "trust-1", 2, &"A".repeat(64 * 1024 + 1)),
            reqwest::StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            "internal-secret",
            body("server-1", "bad id!", 2, pem),
            reqwest::StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            "internal-secret",
            body("offline", "trust-1", 2, pem),
            reqwest::StatusCode::NOT_FOUND,
        ),
        (
            "internal-secret",
            body("server-1", "trust-1", 2, pem),
            reqwest::StatusCode::CONFLICT,
        ),
    ] {
        assert_eq!(send(token, request.clone()).await.unwrap().status(), status);
    }
    server.abort();
}

#[test]
fn negotiates_the_trust_bundle_update_capability_when_granted() {
    let claims = CredentialClaims {
        subject: "server-1".into(),
        capabilities: vec![sentinel_protocol::CAPABILITY_TRUST_BUNDLE_UPDATE.into()],
        protocol_min: 1,
        protocol_max: 1,
        issued_at: 0,
        expires_at: i64::MAX,
    };
    let hello = sentinel_protocol::control::v1::Hello {
        server_id: "server-1".into(),
        sentinel_version: "main".into(),
        protocol_min: 1,
        protocol_max: 1,
        capabilities: vec![sentinel_protocol::CAPABILITY_TRUST_BUNDLE_UPDATE.into()],
        boot_id: "boot-1".into(),
        trust_bundle_version: 2,
        ..Default::default()
    };

    assert_eq!(
        negotiate(&claims, &hello).unwrap().capabilities,
        vec![sentinel_protocol::CAPABILITY_TRUST_BUNDLE_UPDATE]
    );
}

#[tokio::test]
async fn ingress_reconcile_route_forwards_routes_and_names_and_returns_the_ingress_state() {
    use sentinel_protocol::control::v1::{
        CommandResult, CommandStatus, IngressReconcileRequest, IngressReconcileResult,
        IngressRoute, WorkloadName, command::Payload, command_result, control_message::Message,
    };

    let registry = ConnectionRegistry::default();
    let (sender, mut receiver) = tokio::sync::mpsc::channel(1);
    registry
        .insert(
            "server-1",
            "connection-1",
            sender,
            1,
            vec![sentinel_protocol::CAPABILITY_INGRESS_RECONCILE.into()],
        )
        .await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(serve_internal_api(
        listener,
        registry.clone(),
        "internal-secret".into(),
    ));
    let request = tokio::spawn(
        reqwest::Client::new()
            .post(format!("http://{address}/v1/commands/ingress.reconcile"))
            .bearer_auth("internal-secret")
            .json(&serde_json::json!({
                "server_id": "server-1",
                "command_id": "ingress-7",
                "enabled": true,
                "caddy_version": "v2.11.7",
                "revision": 7,
                "routes": [
                    {"host": "app.example.com", "workload_id": "web", "namespace": "default", "port": 3000},
                    {"host": "api.example.com", "workload_id": "api", "namespace": "default", "port": 8080}
                ],
                "names": [
                    {"name": "frontend", "workload_id": "web", "namespace": "default"}
                ],
            }))
            .send(),
    );

    let message = receiver.recv().await.unwrap();
    let Some(Message::Command(command)) = message.message else {
        panic!("expected a command");
    };
    assert_eq!(command.command_id, "ingress-7");
    assert_eq!(
        command.command_type,
        sentinel_protocol::CAPABILITY_INGRESS_RECONCILE
    );
    assert_eq!(
        command.payload,
        Some(Payload::IngressReconcile(IngressReconcileRequest {
            enabled: true,
            caddy_version: "v2.11.7".into(),
            revision: 7,
            routes: vec![
                IngressRoute {
                    host: "app.example.com".into(),
                    workload_id: "web".into(),
                    namespace: "default".into(),
                    port: 3000,
                    ..Default::default()
                },
                IngressRoute {
                    host: "api.example.com".into(),
                    workload_id: "api".into(),
                    namespace: "default".into(),
                    port: 8080,
                    ..Default::default()
                },
            ],
            names: vec![WorkloadName {
                name: "frontend".into(),
                workload_id: "web".into(),
                namespace: "default".into(),
            }],
            ..Default::default()
        }))
    );
    registry
        .complete(
            "server-1",
            CommandResult {
                event_id: "ingress-7:result".into(),
                command_id: "ingress-7".into(),
                status: CommandStatus::Succeeded.into(),
                observed_at_unix_ms: 1_700_000_000_500,
                payload: Some(command_result::Payload::IngressReconcile(
                    IngressReconcileResult {
                        enabled: true,
                        caddy_version: "v2.11.7".into(),
                        active: true,
                        revision: 7,
                        route_count: 2,
                        name_count: 1,
                        tls_enabled: false,
                    },
                )),
            },
        )
        .await;

    let response = request.await.unwrap().unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    assert_eq!(
        response.json::<serde_json::Value>().await.unwrap(),
        serde_json::json!({
            "command_id": "ingress-7",
            "observed_at_unix_ms": 1_700_000_000_500_i64,
            "enabled": true,
            "caddy_version": "v2.11.7",
            "active": true,
            "revision": 7,
            "route_count": 2,
            "name_count": 1,
            "tls_enabled": false,
        })
    );
    server.abort();
}

#[tokio::test]
async fn ingress_reconcile_route_requires_auth_a_valid_request_and_the_capability() {
    let registry = ConnectionRegistry::default();
    let (sender, _receiver) = tokio::sync::mpsc::channel(1);
    registry
        .insert(
            "server-1",
            "connection-1",
            sender,
            1,
            vec![CAPABILITY_SYSTEM_PING.into()],
        )
        .await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(serve_internal_api(
        listener,
        registry,
        "internal-secret".into(),
    ));
    let body = |server_id: &str, command_id: &str| {
        serde_json::json!({
            "server_id": server_id,
            "command_id": command_id,
            "enabled": false,
        })
    };

    for (token, request, status) in [
        (
            "wrong",
            body("server-1", "ingress-1"),
            reqwest::StatusCode::UNAUTHORIZED,
        ),
        (
            "internal-secret",
            body("server-1", "bad id!"),
            reqwest::StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            "internal-secret",
            serde_json::json!({"server_id": "server-1", "command_id": "ingress-1"}),
            reqwest::StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            "internal-secret",
            body("offline", "ingress-1"),
            reqwest::StatusCode::NOT_FOUND,
        ),
        (
            "internal-secret",
            body("server-1", "ingress-1"),
            reqwest::StatusCode::CONFLICT,
        ),
    ] {
        let response = reqwest::Client::new()
            .post(format!("http://{address}/v1/commands/ingress.reconcile"))
            .bearer_auth(token)
            .json(&request)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), status, "{request}");
    }
    server.abort();
}

#[test]
fn negotiates_the_ingress_reconcile_capability_when_granted() {
    let claims = CredentialClaims {
        subject: "server-1".into(),
        capabilities: vec![sentinel_protocol::CAPABILITY_INGRESS_RECONCILE.into()],
        protocol_min: 1,
        protocol_max: 1,
        issued_at: 0,
        expires_at: i64::MAX,
    };
    let hello = sentinel_protocol::control::v1::Hello {
        server_id: "server-1".into(),
        sentinel_version: "main".into(),
        protocol_min: 1,
        protocol_max: 1,
        capabilities: vec![sentinel_protocol::CAPABILITY_INGRESS_RECONCILE.into()],
        boot_id: "boot-1".into(),
        trust_bundle_version: 2,
        ..Default::default()
    };

    assert_eq!(
        negotiate(&claims, &hello).unwrap().capabilities,
        vec![sentinel_protocol::CAPABILITY_INGRESS_RECONCILE]
    );
    let ungranted = CredentialClaims {
        capabilities: vec![],
        ..claims
    };
    assert!(
        negotiate(&ungranted, &hello)
            .unwrap()
            .capabilities
            .is_empty()
    );
}

#[tokio::test]
async fn container_logs_route_returns_the_container_output() {
    let registry = ConnectionRegistry::default();
    let (sender, mut receiver) = tokio::sync::mpsc::channel(1);
    registry
        .insert(
            "server-1",
            "connection-1",
            sender,
            1,
            vec![sentinel_protocol::CAPABILITY_CONTAINER_LOGS.into()],
        )
        .await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(serve_internal_api(
        listener,
        registry.clone(),
        "internal-secret".into(),
    ));
    let request = tokio::spawn(
        reqwest::Client::new()
            .post(format!("http://{address}/v1/commands/container.logs"))
            .bearer_auth("internal-secret")
            .json(&serde_json::json!({
                "server_id": "server-1",
                "command_id": "container-logs-1",
                "name": "coolify-app",
                "lines": 200,
                "since_unix_seconds": 1_700_000_000,
            }))
            .send(),
    );

    let message = receiver.recv().await.unwrap();
    let Some(sentinel_protocol::control::v1::control_message::Message::Command(command)) =
        message.message
    else {
        panic!("expected a command");
    };
    assert_eq!(command.command_id, "container-logs-1");
    assert_eq!(
        command.command_type,
        sentinel_protocol::CAPABILITY_CONTAINER_LOGS
    );
    assert_eq!(command.payload_version, 1);
    assert_eq!(
        command.payload,
        Some(
            sentinel_protocol::control::v1::command::Payload::ContainerLogs(
                sentinel_protocol::control::v1::ContainerLogsRequest {
                    name: "coolify-app".into(),
                    lines: 200,
                    since_unix_seconds: Some(1_700_000_000),
                }
            )
        )
    );
    registry
        .complete(
            "server-1",
            sentinel_protocol::control::v1::CommandResult {
                event_id: "container-logs-1:result".into(),
                command_id: "container-logs-1".into(),
                status: sentinel_protocol::control::v1::CommandStatus::Succeeded.into(),
                observed_at_unix_ms: 1_700_000_000_500,
                payload: Some(
                    sentinel_protocol::control::v1::command_result::Payload::ContainerLogs(
                        sentinel_protocol::control::v1::ContainerLogsResult {
                            name: "coolify-app".into(),
                            logs: "2026-10-06T10:00:00.000000001Z ready\n".into(),
                            truncated: true,
                        },
                    ),
                ),
            },
        )
        .await;

    let response = request.await.unwrap().unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    assert_eq!(
        response.json::<serde_json::Value>().await.unwrap(),
        serde_json::json!({
            "command_id": "container-logs-1",
            "observed_at_unix_ms": 1_700_000_000_500_i64,
            "name": "coolify-app",
            "logs": "2026-10-06T10:00:00.000000001Z ready\n",
            "truncated": true,
        })
    );
    server.abort();
}

#[tokio::test]
async fn container_logs_route_omits_since_and_reports_sentinel_errors() {
    let registry = ConnectionRegistry::default();
    let (sender, mut receiver) = tokio::sync::mpsc::channel(1);
    registry
        .insert(
            "server-1",
            "connection-1",
            sender,
            1,
            vec![sentinel_protocol::CAPABILITY_CONTAINER_LOGS.into()],
        )
        .await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(serve_internal_api(
        listener,
        registry.clone(),
        "internal-secret".into(),
    ));
    let request = tokio::spawn(
        reqwest::Client::new()
            .post(format!("http://{address}/v1/commands/container.logs"))
            .bearer_auth("internal-secret")
            .json(&serde_json::json!({
                "server_id": "server-1",
                "command_id": "container-logs-2",
                "name": "unmanaged",
                "lines": 10,
            }))
            .send(),
    );

    let message = receiver.recv().await.unwrap();
    let Some(sentinel_protocol::control::v1::control_message::Message::Command(command)) =
        message.message
    else {
        panic!("expected a command");
    };
    assert!(matches!(
        command.payload,
        Some(
            sentinel_protocol::control::v1::command::Payload::ContainerLogs(
                sentinel_protocol::control::v1::ContainerLogsRequest {
                    since_unix_seconds: None,
                    lines: 10,
                    ..
                }
            )
        )
    ));
    registry
        .complete(
            "server-1",
            sentinel_protocol::control::v1::CommandResult {
                event_id: "container-logs-2:result".into(),
                command_id: "container-logs-2".into(),
                status: sentinel_protocol::control::v1::CommandStatus::Failed.into(),
                observed_at_unix_ms: 1,
                payload: Some(
                    sentinel_protocol::control::v1::command_result::Payload::Error(
                        sentinel_protocol::control::v1::CommandError {
                            code: "container_logs_failed".into(),
                            message: "The container is not managed by Coolify.".into(),
                        },
                    ),
                ),
            },
        )
        .await;

    let response = request.await.unwrap().unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::BAD_GATEWAY);
    assert_eq!(
        response.text().await.unwrap(),
        "The container is not managed by Coolify."
    );
    server.abort();
}

#[tokio::test]
async fn container_logs_route_validates_auth_the_request_and_the_capability() {
    let registry = ConnectionRegistry::default();
    let (sender, _receiver) = tokio::sync::mpsc::channel(1);
    registry
        .insert(
            "server-1",
            "connection-1",
            sender,
            1,
            vec![CAPABILITY_SYSTEM_PING.into()],
        )
        .await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(serve_internal_api(
        listener,
        registry,
        "internal-secret".into(),
    ));
    let valid = serde_json::json!({
        "server_id": "server-1",
        "command_id": "container-logs-1",
        "name": "coolify-app",
        "lines": 100,
    });
    let with = |field: &str, value: serde_json::Value| {
        let mut body = valid.clone();
        body[field] = value;
        body
    };

    for (token, body, status) in [
        ("wrong", valid.clone(), reqwest::StatusCode::UNAUTHORIZED),
        (
            "internal-secret",
            with("name", "".into()),
            reqwest::StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            "internal-secret",
            with("name", ".hidden".into()),
            reqwest::StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            "internal-secret",
            with("name", "a;rm -rf /".into()),
            reqwest::StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            "internal-secret",
            with("name", "a".repeat(129).into()),
            reqwest::StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            "internal-secret",
            with("lines", 0.into()),
            reqwest::StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            "internal-secret",
            with("lines", 10_001.into()),
            reqwest::StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            "internal-secret",
            with("since_unix_seconds", 0.into()),
            reqwest::StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            "internal-secret",
            with("since_unix_seconds", (-5).into()),
            reqwest::StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            "internal-secret",
            with("command_id", "bad id!".into()),
            reqwest::StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            "internal-secret",
            with("server_id", "offline".into()),
            reqwest::StatusCode::NOT_FOUND,
        ),
        (
            "internal-secret",
            valid.clone(),
            reqwest::StatusCode::CONFLICT,
        ),
    ] {
        let response = reqwest::Client::new()
            .post(format!("http://{address}/v1/commands/container.logs"))
            .bearer_auth(token)
            .json(&body)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), status, "{token} {body}");
    }
    server.abort();
}

#[test]
fn negotiates_the_container_logs_capability_when_granted() {
    let claims = CredentialClaims {
        subject: "server-1".into(),
        capabilities: vec![sentinel_protocol::CAPABILITY_CONTAINER_LOGS.into()],
        protocol_min: 1,
        protocol_max: 1,
        issued_at: 0,
        expires_at: i64::MAX,
    };
    let hello = sentinel_protocol::control::v1::Hello {
        server_id: "server-1".into(),
        sentinel_version: "main".into(),
        protocol_min: 1,
        protocol_max: 1,
        capabilities: vec![sentinel_protocol::CAPABILITY_CONTAINER_LOGS.into()],
        boot_id: "boot-1".into(),
        trust_bundle_version: 2,
        ..Default::default()
    };

    assert_eq!(
        negotiate(&claims, &hello).unwrap().capabilities,
        vec![sentinel_protocol::CAPABILITY_CONTAINER_LOGS]
    );
    let ungranted = CredentialClaims {
        capabilities: vec![],
        ..claims
    };
    assert!(
        negotiate(&ungranted, &hello)
            .unwrap()
            .capabilities
            .is_empty()
    );
}

#[tokio::test]
async fn firewall_reconcile_route_passes_stack_rules_and_published_ports_to_sentinel() {
    let registry = ConnectionRegistry::default();
    let (sender, mut receiver) = tokio::sync::mpsc::channel(1);
    registry
        .insert(
            "server-1",
            "connection-1",
            sender,
            1,
            vec![sentinel_protocol::CAPABILITY_FIREWALL_RECONCILE.into()],
        )
        .await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(serve_internal_api(
        listener,
        registry.clone(),
        "internal-secret".into(),
    ));
    let _request = tokio::spawn(
        reqwest::Client::new()
            .post(format!(
                "http://{address}/v1/commands/network.firewall.reconcile"
            ))
            .bearer_auth("internal-secret")
            .json(&serde_json::json!({
                "server_id": "server-1",
                "command_id": "firewall-1",
                "revision": 4,
                "wireguard_port": 51820,
                "cluster_cidr": "10.240.0.0/24",
                "local_node_ip": "10.240.0.2",
                "wireguard_interface": "coolify0",
                "workload_cidrs": ["100.64.0.0/24"],
                "stack_rules": [{"source_ip": "100.64.0.2", "destination_ip": "100.64.0.3"}],
                "published_ports": [
                    {"protocol": "tcp", "host_port": 22222, "destination_ip": "100.64.0.3", "container_port": 22, "source_cidrs": ["203.0.113.0/24"]},
                    {"protocol": "udp", "host_port": 5353, "destination_ip": "100.64.0.2", "container_port": 5353},
                ],
            }))
            .send(),
    );

    let message = receiver.recv().await.unwrap();
    let Some(sentinel_protocol::control::v1::control_message::Message::Command(command)) =
        message.message
    else {
        panic!("expected a command");
    };
    let Some(sentinel_protocol::control::v1::command::Payload::FirewallReconcile(firewall)) =
        command.payload
    else {
        panic!("expected a firewall reconcile");
    };
    assert_eq!(
        firewall.stack_rules,
        [sentinel_protocol::control::v1::FirewallStackRule {
            source_ip: "100.64.0.2".into(),
            destination_ip: "100.64.0.3".into(),
        }]
    );
    assert_eq!(
        firewall.published_ports,
        [
            sentinel_protocol::control::v1::FirewallPublishedPort {
                protocol: "tcp".into(),
                host_port: 22222,
                destination_ip: "100.64.0.3".into(),
                container_port: 22,
                source_cidrs: vec!["203.0.113.0/24".into()],
            },
            sentinel_protocol::control::v1::FirewallPublishedPort {
                protocol: "udp".into(),
                host_port: 5353,
                destination_ip: "100.64.0.2".into(),
                container_port: 5353,
                source_cidrs: vec![],
            },
        ]
    );
    server.abort();
}

#[tokio::test]
async fn image_prune_route_sends_the_keep_list_and_returns_the_result() {
    let registry = ConnectionRegistry::default();
    let (sender, mut receiver) = tokio::sync::mpsc::channel(1);
    registry
        .insert(
            "server-1",
            "connection-1",
            sender,
            1,
            vec![sentinel_protocol::CAPABILITY_IMAGE_PRUNE.into()],
        )
        .await;
    let (old_sender, _old_receiver) = tokio::sync::mpsc::channel(1);
    registry
        .insert(
            "server-old",
            "connection-2",
            old_sender,
            1,
            vec![CAPABILITY_SYSTEM_PING.into()],
        )
        .await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(serve_internal_api(
        listener,
        registry.clone(),
        "internal-secret".into(),
    ));
    let post = |body: serde_json::Value| {
        reqwest::Client::new()
            .post(format!("http://{address}/v1/commands/image.prune"))
            .bearer_auth("internal-secret")
            .json(&body)
            .send()
    };
    let response = post(serde_json::json!({
        "server_id": "server-old",
        "command_id": "prune-1",
        "keep": ["nginx:alpine"],
    }))
    .await
    .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::CONFLICT);

    let request = tokio::spawn(post(serde_json::json!({
        "server_id": "server-1",
        "command_id": "prune-2",
        "keep": ["nginx:alpine", "sha256:abc"],
        "running_build_containers": ["coolify-build-b1"],
    })));
    let message = receiver.recv().await.unwrap();
    let Some(sentinel_protocol::control::v1::control_message::Message::Command(command)) =
        message.message
    else {
        panic!("expected a command");
    };
    assert_eq!(
        command.command_type,
        sentinel_protocol::CAPABILITY_IMAGE_PRUNE
    );
    let Some(sentinel_protocol::control::v1::command::Payload::ImagePrune(prune)) =
        &command.payload
    else {
        panic!("expected an image prune");
    };
    assert_eq!(prune.keep, ["nginx:alpine", "sha256:abc"]);
    assert_eq!(prune.running_build_containers, ["coolify-build-b1"]);
    registry
        .complete(
            "server-1",
            sentinel_protocol::control::v1::CommandResult {
                event_id: "prune-2:result".into(),
                command_id: "prune-2".into(),
                status: sentinel_protocol::control::v1::CommandStatus::Succeeded.into(),
                observed_at_unix_ms: 1_700_000_000_500,
                payload: Some(
                    sentinel_protocol::control::v1::command_result::Payload::ImagePrune(
                        sentinel_protocol::control::v1::ImagePruneResult {
                            freed_bytes: 1024,
                            removed_images: vec!["docker.io/library/nginx:1".into()],
                            removed_containers: vec!["coolify-build-a1".into()],
                            kept_images: 3,
                            skipped: vec![],
                            disk_available_bytes: Some(4096),
                        },
                    ),
                ),
            },
        )
        .await;
    let response = request.await.unwrap().unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    assert_eq!(
        response.json::<serde_json::Value>().await.unwrap(),
        serde_json::json!({
            "command_id": "prune-2",
            "observed_at_unix_ms": 1_700_000_000_500_i64,
            "freed_bytes": 1024,
            "removed_images": ["docker.io/library/nginx:1"],
            "removed_containers": ["coolify-build-a1"],
            "kept_images": 3,
            "skipped": [],
            "disk_available_bytes": 4096,
        })
    );
    server.abort();
}

#[tokio::test]
async fn workload_reconcile_route_sends_the_set_change_and_returns_the_state() {
    use sentinel_protocol::control::v1::{
        WorkloadDesiredState, WorkloadReconcileResult, WorkloadStatus, WorkloadStatusValue,
    };
    let registry = ConnectionRegistry::default();
    let (sender, mut receiver) = tokio::sync::mpsc::channel(1);
    registry
        .insert(
            "server-1",
            "connection-1",
            sender,
            1,
            vec![sentinel_protocol::CAPABILITY_WORKLOAD_RECONCILE.into()],
        )
        .await;
    let (old_sender, _old_receiver) = tokio::sync::mpsc::channel(1);
    registry
        .insert(
            "server-old",
            "connection-2",
            old_sender,
            1,
            vec![CAPABILITY_SYSTEM_PING.into()],
        )
        .await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(serve_internal_api(
        listener,
        registry.clone(),
        "internal-secret".into(),
    ));
    let post = |body: serde_json::Value| {
        reqwest::Client::new()
            .post(format!("http://{address}/v1/commands/workload.reconcile"))
            .bearer_auth("internal-secret")
            .json(&body)
            .send()
    };
    let hash = "a".repeat(64);
    let body = |server_id: &str, command_id: &str| {
        serde_json::json!({
            "server_id": server_id,
            "command_id": command_id,
            "generation": 4,
            "set_hash": hash,
            "puts": [{
                "workload_id": "workload-1",
                "revision_id": "revision-2",
                "configuration_hash": "config",
                "desired_state": "running",
                "network_revision": 9,
                "replaces": "coolify-workload-1",
                "operation_id": "operation-1",
                "entry_hash": "entry",
                "deploy": {
                    "name": "coolify-workload-1-b",
                    "image": "nginx:alpine",
                    "restart_policy": "unless-stopped",
                    "environment": {"B": "2", "A": "1"},
                    "secrets": {"token": "secret-value"},
                },
            }],
            "removes": ["workload-old"],
        })
    };
    let response = post(body("server-old", "reconcile-1")).await.unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::CONFLICT);

    let mut invalid = body("server-1", "reconcile-2");
    invalid["puts"][0]["desired_state"] = "removed".into();
    let response = post(invalid).await.unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::UNPROCESSABLE_ENTITY);

    let request = tokio::spawn(post(body("server-1", "reconcile-3")));
    let message = receiver.recv().await.unwrap();
    let Some(sentinel_protocol::control::v1::control_message::Message::Command(command)) =
        message.message
    else {
        panic!("expected a command");
    };
    assert_eq!(
        command.command_type,
        sentinel_protocol::CAPABILITY_WORKLOAD_RECONCILE
    );
    let Some(sentinel_protocol::control::v1::command::Payload::WorkloadReconcile(change)) =
        &command.payload
    else {
        panic!("expected a workload reconcile");
    };
    assert_eq!(change.generation, 4);
    assert!(!change.full);
    assert_eq!(change.removes, ["workload-old"]);
    let entry = &change.puts[0];
    assert_eq!(entry.desired_state, WorkloadDesiredState::Running as i32);
    assert_eq!(entry.network_revision, 9);
    assert_eq!(entry.replaces, "coolify-workload-1");
    let deploy = entry.deploy.as_ref().unwrap();
    assert_eq!(deploy.name, "coolify-workload-1-b");
    assert_eq!(deploy.environment[0].key, "A");
    assert_eq!(deploy.secrets[0].value, "secret-value");
    registry
        .complete(
            "server-1",
            sentinel_protocol::control::v1::CommandResult {
                event_id: "reconcile-3:result".into(),
                command_id: "reconcile-3".into(),
                status: sentinel_protocol::control::v1::CommandStatus::Succeeded.into(),
                observed_at_unix_ms: 1_700_000_000_500,
                payload: Some(
                    sentinel_protocol::control::v1::command_result::Payload::WorkloadReconcile(
                        WorkloadReconcileResult {
                            generation: 4,
                            set_hash: "a".repeat(64),
                            accepted: true,
                            statuses: vec![WorkloadStatus {
                                workload_id: "workload-1".into(),
                                revision_id: "revision-2".into(),
                                status: WorkloadStatusValue::Progressing as i32,
                                ..Default::default()
                            }],
                        },
                    ),
                ),
            },
        )
        .await;
    let response = request.await.unwrap().unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    let value = response.json::<serde_json::Value>().await.unwrap();
    assert_eq!(value["accepted"], true);
    assert_eq!(value["generation"], 4);
    assert_eq!(value["statuses"][0]["status"], "progressing");
    server.abort();
}

#[tokio::test]
async fn image_build_route_refuses_an_untrusted_source_without_the_capability() {
    let registry = ConnectionRegistry::default();
    let (old_sender, _old_receiver) = tokio::sync::mpsc::channel(1);
    registry
        .insert(
            "server-old",
            "connection-1",
            old_sender,
            1,
            vec![sentinel_protocol::CAPABILITY_IMAGE_BUILD.into()],
        )
        .await;
    let (sender, mut receiver) = tokio::sync::mpsc::channel(1);
    registry
        .insert(
            "server-1",
            "connection-2",
            sender,
            1,
            vec![
                sentinel_protocol::CAPABILITY_IMAGE_BUILD.into(),
                sentinel_protocol::CAPABILITY_IMAGE_BUILD_UNTRUSTED_SOURCE.into(),
            ],
        )
        .await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(serve_internal_api(
        listener,
        registry.clone(),
        "internal-secret".into(),
    ));
    let body = |server_id: &str| {
        serde_json::json!({
            "server_id": server_id,
            "command_id": "build-1",
            "build_id": "b1",
            "builder_image": "ghcr.io/coollabsio/coolify-builder:1.0.0",
            "repository_url": "https://github.com/acme/api.git",
            "commit_sha": "a".repeat(40),
            "source_type": "dockerfile",
            "image": "localhost/api:1",
            "git_https_token": "token",
            "untrusted_source": true,
        })
    };
    let post = |body: serde_json::Value| {
        reqwest::Client::new()
            .post(format!("http://{address}/v1/commands/image.build"))
            .bearer_auth("internal-secret")
            .json(&body)
            .send()
    };

    // An older Sentinel would give the token to every repository of the host.
    let response = post(body("server-old")).await.unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::CONFLICT);

    let request = tokio::spawn(post(body("server-1")));
    let command = tokio::time::timeout(std::time::Duration::from_secs(5), receiver.recv())
        .await
        .unwrap()
        .unwrap();
    let Some(sentinel_protocol::control::v1::control_message::Message::Command(command)) =
        command.message
    else {
        panic!("expected a command");
    };
    let Some(sentinel_protocol::control::v1::command::Payload::ImageBuild(build)) = command.payload
    else {
        panic!("expected an image build");
    };
    assert!(build.untrusted_source);
    request.abort();
    server.abort();
}

#[tokio::test]
async fn image_build_route_passes_the_git_https_username_only_to_a_sentinel_with_the_capability() {
    let registry = ConnectionRegistry::default();
    let (old_sender, _old_receiver) = tokio::sync::mpsc::channel(1);
    registry
        .insert(
            "server-old",
            "connection-1",
            old_sender,
            1,
            vec![sentinel_protocol::CAPABILITY_IMAGE_BUILD.into()],
        )
        .await;
    let (sender, mut receiver) = tokio::sync::mpsc::channel(1);
    registry
        .insert(
            "server-1",
            "connection-2",
            sender,
            1,
            vec![
                sentinel_protocol::CAPABILITY_IMAGE_BUILD.into(),
                sentinel_protocol::CAPABILITY_IMAGE_BUILD_GIT_HTTPS_USERNAME.into(),
            ],
        )
        .await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(serve_internal_api(
        listener,
        registry.clone(),
        "internal-secret".into(),
    ));
    let post = |server_id: &str| {
        reqwest::Client::new()
            .post(format!("http://{address}/v1/commands/image.build"))
            .bearer_auth("internal-secret")
            .json(&serde_json::json!({
                "server_id": server_id,
                "command_id": "build-1",
                "build_id": "b1",
                "builder_image": "ghcr.io/coollabsio/coolify-builder:1.0.0",
                "repository_url": "https://gitlab.com/acme/api.git",
                "commit_sha": "a".repeat(40),
                "source_type": "dockerfile",
                "image": "localhost/api:1",
                "git_https_token": "token",
                "git_https_username": "oauth2",
            }))
            .send()
    };

    // An older Sentinel would send the token as `x-access-token`.
    let response = post("server-old").await.unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::CONFLICT);

    let request = tokio::spawn(post("server-1"));
    let command = tokio::time::timeout(std::time::Duration::from_secs(5), receiver.recv())
        .await
        .unwrap()
        .unwrap();
    let Some(sentinel_protocol::control::v1::control_message::Message::Command(command)) =
        command.message
    else {
        panic!("expected a command");
    };
    let Some(sentinel_protocol::control::v1::command::Payload::ImageBuild(build)) = command.payload
    else {
        panic!("expected an image build");
    };
    assert_eq!(build.git_https_username, "oauth2");
    assert_eq!(build.git_https_token, "token");
    request.abort();
    server.abort();
}

#[tokio::test]
async fn ingress_reconcile_route_sends_route_options_only_to_a_sentinel_with_the_capability() {
    use sentinel_protocol::control::v1::{
        IngressHeader, command::Payload, control_message::Message,
    };

    let registry = ConnectionRegistry::default();
    let (old_sender, _old_receiver) = tokio::sync::mpsc::channel(1);
    registry
        .insert(
            "server-old",
            "connection-1",
            old_sender,
            1,
            vec![sentinel_protocol::CAPABILITY_INGRESS_RECONCILE.into()],
        )
        .await;
    let (sender, mut receiver) = tokio::sync::mpsc::channel(1);
    registry
        .insert(
            "server-1",
            "connection-2",
            sender,
            1,
            vec![
                sentinel_protocol::CAPABILITY_INGRESS_RECONCILE.into(),
                sentinel_protocol::CAPABILITY_INGRESS_ROUTE_OPTIONS.into(),
            ],
        )
        .await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(serve_internal_api(
        listener,
        registry.clone(),
        "internal-secret".into(),
    ));
    let body = |server_id: &str, route: serde_json::Value| {
        serde_json::json!({
            "server_id": server_id,
            "command_id": "ingress-8",
            "enabled": true,
            "caddy_version": "v2.11.7",
            "revision": 8,
            "routes": [route],
        })
    };
    let post = |body: serde_json::Value| {
        reqwest::Client::new()
            .post(format!("http://{address}/v1/commands/ingress.reconcile"))
            .bearer_auth("internal-secret")
            .json(&body)
            .send()
    };
    let base = serde_json::json!({"host": "app.example.com", "workload_id": "web", "namespace": "default", "port": 3000});

    // An older Sentinel would serve the route without its protection.
    for (key, value) in [
        ("basic_auth_username", serde_json::json!("admin")),
        ("allowed_ips", serde_json::json!(["203.0.113.0/24"])),
        (
            "request_headers",
            serde_json::json!([{"name": "X-A", "value": "1"}]),
        ),
        (
            "response_headers",
            serde_json::json!([{"name": "X-A", "value": "1"}]),
        ),
        ("compress", serde_json::json!(true)),
    ] {
        let mut route = base.clone();
        route[key] = value;
        let response = post(body("server-old", route)).await.unwrap();
        assert_eq!(response.status(), reqwest::StatusCode::CONFLICT, "{key}");
    }

    let mut route = base.clone();
    route["basic_auth_username"] = serde_json::json!("admin");
    route["basic_auth_password_hash"] = serde_json::json!("hash");
    route["allowed_ips"] = serde_json::json!(["203.0.113.0/24"]);
    route["response_headers"] = serde_json::json!([{"name": "X-Frame-Options", "value": "DENY"}]);
    route["compress"] = serde_json::json!(true);
    let request = tokio::spawn(post(body("server-1", route)));
    let message = tokio::time::timeout(std::time::Duration::from_secs(5), receiver.recv())
        .await
        .unwrap()
        .unwrap();
    let Some(Message::Command(command)) = message.message else {
        panic!("expected a command");
    };
    let Some(Payload::IngressReconcile(ingress)) = command.payload else {
        panic!("expected an ingress reconcile");
    };
    let route = &ingress.routes[0];
    assert_eq!(route.basic_auth_username, "admin");
    assert_eq!(route.basic_auth_password_hash, "hash");
    assert_eq!(route.allowed_ips, ["203.0.113.0/24"]);
    assert_eq!(
        route.response_headers,
        [IngressHeader {
            name: "X-Frame-Options".into(),
            value: "DENY".into()
        }]
    );
    assert!(route.compress);
    request.abort();
    server.abort();
}

#[tokio::test]
async fn workload_deploy_route_needs_runtime_options_v2_and_gpu_for_the_new_fields() {
    let registry = ConnectionRegistry::default();
    let insert = |server: &'static str, capabilities: Vec<&'static str>| {
        let registry = registry.clone();
        async move {
            let (sender, receiver) = tokio::sync::mpsc::channel(1);
            registry
                .insert(
                    server,
                    &format!("connection-{server}"),
                    sender,
                    1,
                    capabilities.into_iter().map(String::from).collect(),
                )
                .await;
            receiver
        }
    };
    let _v1 = insert(
        "server-v1",
        vec![
            sentinel_protocol::CAPABILITY_WORKLOAD_DEPLOY,
            sentinel_protocol::CAPABILITY_WORKLOAD_RUNTIME_OPTIONS,
        ],
    )
    .await;
    let _v2 = insert(
        "server-v2",
        vec![
            sentinel_protocol::CAPABILITY_WORKLOAD_DEPLOY,
            sentinel_protocol::CAPABILITY_WORKLOAD_RUNTIME_OPTIONS_V2,
        ],
    )
    .await;
    let mut gpu = insert(
        "server-gpu",
        vec![
            sentinel_protocol::CAPABILITY_WORKLOAD_DEPLOY,
            sentinel_protocol::CAPABILITY_WORKLOAD_RUNTIME_OPTIONS_V2,
            sentinel_protocol::CAPABILITY_WORKLOAD_GPU,
        ],
    )
    .await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(serve_internal_api(
        listener,
        registry.clone(),
        "internal-secret".into(),
    ));
    let request = |server_id: &str, key: &str, value: serde_json::Value| {
        let mut body = serde_json::json!({
            "server_id": server_id,
            "command_id": "deploy-1",
            "name": "coolify-p1test-main",
            "image": "docker.io/library/nginx:latest",
            "restart_policy": "no",
        });
        body[key] = value;
        reqwest::Client::new()
            .post(format!("http://{address}/v1/commands/workload.deploy"))
            .bearer_auth("internal-secret")
            .json(&body)
            .send()
    };
    let fields = [
        (
            "user_labels",
            serde_json::json!([{"key": "com.example/app", "value": "web"}]),
        ),
        ("init", serde_json::json!(true)),
        ("read_only", serde_json::json!(true)),
        ("pids_limit", serde_json::json!(-1)),
        ("hostname", serde_json::json!("web")),
        ("entrypoint", serde_json::json!(["tini", "--"])),
        (
            "extra_hosts",
            serde_json::json!([{"name": "db", "ip": "2001:db8::1"}]),
        ),
        ("cap_add", serde_json::json!(["NET_ADMIN"])),
        ("cap_drop", serde_json::json!(["ALL"])),
        ("no_new_privileges", serde_json::json!(true)),
        (
            "sysctls",
            serde_json::json!([{"name": "net.core.somaxconn", "value": "1024"}]),
        ),
    ];
    for (key, value) in fields.clone() {
        let response = request("server-v1", key, value).await.unwrap();
        assert_eq!(response.status(), reqwest::StatusCode::CONFLICT, "{key}");
    }
    let response = request(
        "server-v2",
        "cdi_devices",
        serde_json::json!(["nvidia.com/gpu=0"]),
    )
    .await
    .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::CONFLICT);

    let mut body = serde_json::json!({
        "server_id": "server-gpu",
        "command_id": "deploy-1",
        "name": "coolify-p1test-main",
        "image": "docker.io/library/nginx:latest",
        "restart_policy": "no",
        "cdi_devices": ["nvidia.com/gpu=0"],
    });
    for (key, value) in fields {
        body[key] = value;
    }
    let mut pending = tokio::spawn(
        reqwest::Client::new()
            .post(format!("http://{address}/v1/commands/workload.deploy"))
            .bearer_auth("internal-secret")
            .json(&body)
            .send(),
    );
    let message = tokio::select! {
        message = gpu.recv() => message.unwrap(),
        response = &mut pending => panic!("no dispatch: {:?}", response.unwrap().unwrap().text().await),
    };
    let Some(sentinel_protocol::control::v1::control_message::Message::Command(command)) =
        message.message
    else {
        panic!("expected a command");
    };
    let Some(sentinel_protocol::control::v1::command::Payload::WorkloadDeploy(deploy)) =
        command.payload
    else {
        panic!("expected a deploy");
    };
    assert_eq!(deploy.cdi_devices, ["nvidia.com/gpu=0"]);
    assert_eq!(
        deploy.user_labels,
        [sentinel_protocol::control::v1::WorkloadLabel {
            key: "com.example/app".into(),
            value: "web".into(),
        }]
    );
    assert!(deploy.init && deploy.read_only && deploy.no_new_privileges);
    assert_eq!(deploy.pids_limit, Some(-1));
    assert_eq!(deploy.hostname, "web");
    assert_eq!(deploy.entrypoint, ["tini", "--"]);
    assert_eq!(
        deploy.extra_hosts,
        [sentinel_protocol::control::v1::WorkloadHost {
            name: "db".into(),
            ip: "2001:db8::1".into(),
        }]
    );
    assert_eq!(deploy.cap_add, ["NET_ADMIN"]);
    assert_eq!(deploy.cap_drop, ["ALL"]);
    assert_eq!(
        deploy.sysctls,
        [sentinel_protocol::control::v1::WorkloadSysctl {
            name: "net.core.somaxconn".into(),
            value: "1024".into(),
        }]
    );
    pending.abort();
    server.abort();
}

#[tokio::test]
async fn system_info_route_returns_the_gpu_inventory() {
    let registry = ConnectionRegistry::default();
    let (sender, mut receiver) = tokio::sync::mpsc::channel(1);
    registry
        .insert(
            "server-1",
            "connection-1",
            sender,
            1,
            vec![sentinel_protocol::CAPABILITY_SYSTEM_INFO.into()],
        )
        .await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(serve_internal_api(
        listener,
        registry.clone(),
        "internal-secret".into(),
    ));
    let request = tokio::spawn(
        reqwest::Client::new()
            .post(format!("http://{address}/v1/commands/system.info"))
            .bearer_auth("internal-secret")
            .json(&serde_json::json!({"server_id": "server-1"}))
            .send(),
    );
    let message = receiver.recv().await.unwrap();
    let Some(sentinel_protocol::control::v1::control_message::Message::Command(command)) =
        message.message
    else {
        panic!("expected a command");
    };
    registry
        .complete(
            "server-1",
            sentinel_protocol::control::v1::CommandResult {
                event_id: format!("{}:result", command.command_id),
                command_id: command.command_id.clone(),
                status: sentinel_protocol::control::v1::CommandStatus::Succeeded.into(),
                observed_at_unix_ms: 1_700_000_000_500,
                payload: Some(
                    sentinel_protocol::control::v1::command_result::Payload::SystemInfo(
                        sentinel_protocol::control::v1::SystemInfoResult {
                            sentinel_version: "1.0.0".into(),
                            gpu_cdi_devices: vec![
                                "nvidia.com/gpu=0".into(),
                                "nvidia.com/gpu=all".into(),
                            ],
                            gpu_cdi_check:
                                "Found 1 NVIDIA GPU device (2 CDI names) in /etc/cdi/nvidia.yaml."
                                    .into(),
                            runtime_events: Some("unavailable".into()),
                            ..Default::default()
                        },
                    ),
                ),
            },
        )
        .await;
    let response = request.await.unwrap().unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    let body: serde_json::Value = response.json().await.unwrap();
    assert_eq!(
        body["gpu_cdi_devices"],
        serde_json::json!(["nvidia.com/gpu=0", "nvidia.com/gpu=all"])
    );
    assert_eq!(
        body["gpu_cdi_check"],
        "Found 1 NVIDIA GPU device (2 CDI names) in /etc/cdi/nvidia.yaml."
    );
    assert_eq!(body["runtime_events"], "unavailable");
    server.abort();
}

#[test]
fn transfers_serve_a_confined_file_one_time_to_its_node() {
    let root = std::env::temp_dir().join(format!("flux-transfer-{}", uuid::Uuid::new_v4()));
    let outside = std::env::temp_dir().join(format!("flux-outside-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(root.join("imports")).unwrap();
    std::fs::write(root.join("imports/restore"), b"dump").unwrap();
    std::fs::write(&outside, b"dump").unwrap();
    std::os::unix::fs::symlink(&outside, root.join("imports/link")).unwrap();
    let transfers = crate::Transfers::default();
    let sha256 = "a".repeat(64);
    let register = |transfers: &crate::Transfers, path: &std::path::Path, size: u64| {
        transfers.register(
            "transfer-1",
            "server-1",
            path.to_str().unwrap(),
            size,
            &sha256,
            Duration::from_secs(60),
        )
    };
    let file = root.join("imports/restore");
    assert_eq!(
        register(&transfers, &file, 4),
        Err(crate::transfer::RegisterError::Disabled)
    );
    transfers.set_root(Some(root.clone()));
    assert!(register(&transfers, &file, 5).is_err());
    assert!(register(&transfers, &root.join("imports/link"), 4).is_err());
    assert!(register(&transfers, &root.join("imports/../../etc/passwd"), 4).is_err());
    assert!(register(&transfers, &root.join("imports"), 4).is_err());
    register(&transfers, &file, 4).unwrap();
    assert!(transfers.take("transfer-1", "server-2").is_none());
    let transfer = transfers.take("transfer-1", "server-1").unwrap();
    assert_eq!(transfer.size_bytes, 4);
    assert!(transfers.take("transfer-1", "server-1").is_none());
    register(&transfers, &file, 4).unwrap();
    transfers.remove("transfer-1");
    assert!(transfers.take("transfer-1", "server-1").is_none());
    let _ = std::fs::remove_dir_all(&root);
    let _ = std::fs::remove_file(&outside);
}

#[tokio::test]
async fn download_needs_a_credential_that_grants_imports() {
    use sentinel_protocol::control::v1::agent_server::Agent;
    let signing_key = SigningKey::from_bytes(&[7; 32]);
    let verifier = CredentialVerifier::new(
        "dev-key",
        signing_key.verifying_key().to_bytes(),
        "coolify-dev",
        Duration::from_secs(15 * 60),
    );
    let service = AgentService::new(
        verifier,
        ConnectionRegistry::default(),
        EventReporter::new(None, None),
        "plaintext",
    );
    let mut request = tonic::Request::new(sentinel_protocol::control::v1::DownloadRequest {
        transfer_id: "transfer-1".into(),
    });
    let credential = token(&signing_key, "dev-key", "server-1", 15 * 60, -1);
    request.metadata_mut().insert(
        "authorization",
        format!("Bearer {credential}").parse().unwrap(),
    );
    let Err(status) = service.download(request).await else {
        panic!("a download without database.import.v1 must fail");
    };
    assert_eq!(status.code(), tonic::Code::PermissionDenied);
    let Err(status) = service
        .download(tonic::Request::new(
            sentinel_protocol::control::v1::DownloadRequest {
                transfer_id: "transfer-1".into(),
            },
        ))
        .await
    else {
        panic!("a download without a credential must fail");
    };
    assert_eq!(status.code(), tonic::Code::Unauthenticated);
}
