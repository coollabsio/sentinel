//! The Rust oracle of the Go network unit: `python3 extract.py <network.rs>`
//! copies the pure functions into extracted.rs, `python3 gen_cases.py`
//! writes ../cases.json, and `cargo run --offline --release` writes
//! ../oracle-results.json, which TestRenderingMatchesTheRustOracle reads.

mod extracted;

mod builder {
    pub(crate) const UID_BASE: u32 = 2_000_000_000;
    pub(crate) const UID_COUNT: u32 = 262_144;
}

mod volume_transfer {
    pub(crate) const PORTS: std::ops::RangeInclusive<u16> = 7800..=7899;
}

/// The prost message types the extracted functions use, with their fields.
mod types {
    use serde::Deserialize;

    #[derive(Debug, Clone, Default, Deserialize)]
    #[serde(default)]
    pub struct WireguardPeer {
        pub public_key: String,
        pub endpoint: String,
        pub allowed_ips: Vec<String>,
        pub persistent_keepalive_seconds: u32,
    }
    #[derive(Debug, Clone, Default, Deserialize)]
    #[serde(default)]
    pub struct WireguardReconcileRequest {
        pub interface: String,
        pub address: String,
        pub listen_port: u32,
        pub revision: u64,
        pub peers: Vec<WireguardPeer>,
        pub flux_probe_host: String,
    }
    #[derive(Debug, Clone, Default, serde::Serialize)]
    pub struct WireguardPeerState {
        pub public_key: String,
        pub endpoint: String,
        pub allowed_ips: Vec<String>,
        pub latest_handshake_unix_seconds: i64,
    }
    #[derive(Debug, Clone, Default, serde::Serialize)]
    pub struct WireguardInspectResult {
        pub interface: String,
        pub public_key: String,
        pub listen_port: u32,
        pub peers: Vec<WireguardPeerState>,
        pub applied_revision: u64,
        pub configuration_hash: String,
        pub drifted: bool,
    }
    #[derive(Debug, Clone, Default, Deserialize)]
    #[serde(default)]
    pub struct FirewallRule {
        pub source_ip: String,
        pub destination_ip: String,
        pub protocol: String,
        pub port: u32,
    }
    #[derive(Debug, Clone, Default, Deserialize)]
    #[serde(default)]
    pub struct FirewallIngressRule {
        pub destination_ip: String,
        pub protocol: String,
        pub port: u32,
    }
    #[derive(Debug, Clone, Default, Deserialize)]
    #[serde(default)]
    pub struct FirewallStackRule {
        pub source_ip: String,
        pub destination_ip: String,
    }
    #[derive(Debug, Clone, Default, Deserialize)]
    #[serde(default)]
    pub struct FirewallPublishedPort {
        pub protocol: String,
        pub host_port: u32,
        pub destination_ip: String,
        pub container_port: u32,
        pub source_cidrs: Vec<String>,
    }
    #[derive(Debug, Clone, Default, Deserialize)]
    #[serde(default)]
    pub struct FirewallReconcileRequest {
        pub revision: u64,
        pub wireguard_port: u32,
        pub cluster_cidr: String,
        pub local_node_ip: String,
        pub rules: Vec<FirewallRule>,
        pub wireguard_interface: String,
        pub flux_probe_host: String,
        pub workload_cidrs: Vec<String>,
        pub ingress_rules: Vec<FirewallIngressRule>,
        pub stack_rules: Vec<FirewallStackRule>,
        pub published_ports: Vec<FirewallPublishedPort>,
        pub ingress_process_rules: Vec<FirewallIngressRule>,
        pub outbound_blocked_ips: Vec<String>,
    }
    #[derive(Debug, Clone, Default, Deserialize)]
    #[serde(default)]
    pub struct CorrosionReconcileRequest {
        pub version: String,
        pub cluster_id: String,
        pub bind_address: String,
        pub peers: Vec<String>,
        pub node_dns_name: String,
    }
}

use extracted::*;
use serde_json::{Value, json};
use types::*;

fn result<T: serde::Serialize>(value: Result<T, String>) -> Value {
    match value {
        Ok(value) => json!({ "ok": value }),
        Err(error) => json!({ "err": error }),
    }
}

fn text(input: &Value, key: &str) -> String {
    input[key].as_str().unwrap_or_default().to_string()
}

fn texts(input: &Value, key: &str) -> Vec<String> {
    serde_json::from_value(input[key].clone()).unwrap_or_default()
}

fn run(kind: &str, input: &Value) -> Value {
    match kind {
        "firewall" => result(render_firewall(&serde_json::from_value(input.clone()).unwrap())),
        "wireguard" => result(render_wireguard(
            &serde_json::from_value(input["request"].clone()).unwrap(),
            &text(input, "private_key"),
        )),
        "corrosion" => result(render_corrosion(&serde_json::from_value(input.clone()).unwrap())),
        "dns_unit" => result(corrosion_dns_unit(input.as_str().unwrap())),
        "cluster_id" => result(corrosion_cluster_id(input.as_str().unwrap())),
        "local_ports" => {
            let ports = input["ports"]
                .as_array()
                .unwrap()
                .iter()
                .map(|port| LocalPort {
                    protocol: text(port, "protocol"),
                    host_port: port["host_port"].as_u64().unwrap() as u32,
                    container_ip: text(port, "container_ip"),
                    container_port: port["container_port"].as_u64().unwrap() as u32,
                    source_cidrs: texts(port, "source_cidrs"),
                    network_subnet: text(port, "network_subnet"),
                })
                .collect::<Vec<_>>();
            let mesh = texts(input, "mesh");
            let mesh = (mesh.len() == 2).then(|| (mesh[0].as_str(), mesh[1].as_str()));
            json!({ "ok": render_local_ports(&ports, mesh) })
        }
        "transaction" => json!({ "ok": nft_transaction(
            &text(input, "snapshot"),
            input["inet"].as_bool().unwrap(),
            input["bridge"].as_bool().unwrap(),
        ) }),
        "reverse_zones" => {
            let peers = texts(input, "peers");
            let peers = peers.iter().map(String::as_str).collect::<Vec<_>>();
            json!({ "ok": discovery_reverse_zones(&text(input, "address"), &peers, &texts(input, "workload")) })
        }
        "resolver" => result(discovery_resolver_commands(
            &text(input, "interface"),
            &text(input, "address"),
            &texts(input, "zones"),
        )),
        "snapshot" => json!({ "ok": parse_firewall_snapshot(input.as_str().unwrap()).map(|firewall| json!({
            "interface": firewall.wireguard_interface,
            "workload_cidrs": firewall.workload_cidrs,
        })) }),
        "wg_config" => result(parse_wireguard_config(input.as_str().unwrap())),
        "stale" => json!({ "ok": stale_port_entries(&text(input, "listing"), &text(input, "protocol"), &text(input, "destination"))
            .into_iter()
            .map(|entry| vec![entry.source, entry.destination, entry.source_port, entry.destination_port])
            .collect::<Vec<_>>() }),
        "alive" => json!({ "ok": corrosion_alive_member_count(
            text(input, "output").as_bytes(),
            input["cluster"].as_u64().unwrap() as u16,
        ) }),
        "dump" => result(parse_wireguard_dump("coolify0", input.as_str().unwrap().as_bytes())),
        other => panic!("unknown case kind {other}"),
    }
}

fn main() {
    let cases: Vec<Value> =
        serde_json::from_str(&std::fs::read_to_string("../cases.json").unwrap()).unwrap();
    let results = cases
        .iter()
        .map(|case| run(case["kind"].as_str().unwrap(), &case["input"]))
        .collect::<Vec<_>>();
    let lines = results.iter().map(Value::to_string).collect::<Vec<_>>();
    let out = format!("[\n{}\n]\n", lines.join(",\n"));
    std::fs::write("../oracle-results.json", out).unwrap();
}
