//! Pushes testdata/pipeline_input.jsonl.gz (decompressed, on stdin) through
//! the Rust traffic crate: parse -> enrich (a fixed fake GeoIP) -> aggregate
//! -> store -> compaction, and prints one JSON value per step. The Go test
//! pipeline_test.go runs the same steps and must print the same lines.
//! Usage: pipeline <full|anonymized|off> <topn>

use std::io::{BufRead, Write};
use std::net::IpAddr;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use store::traffic::{AnalyticsStore, Tier};
use traffic::aggregator::{Aggregator, ip_value_allowed};
use traffic::compaction::{compact_1h_to_1d, compact_1m_to_1h};
use traffic::enrich::{Enricher, GeoLocation, GeoLookup};
use traffic::parser::{ProxyType, parse_line};
use traffic::sketches::{LatencyDigest, Uniques};

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn bits(f: f64) -> String {
    format!("{:016x}", f.to_bits())
}

#[derive(Serialize, Deserialize)]
struct HllMirror {
    builder: (),
    precision: u8,
    counts: (usize, usize, usize),
    tmpset: Vec<u32>,
    sparse: (usize, u32, Vec<u8>),
    registers: Option<(Vec<u32>, usize, usize)>,
    phantom: (),
}

/// HLL bytes with tmpset sorted: Rust writes it in random hash order.
fn canon_hll(b: &[u8]) -> String {
    let mut m: HllMirror = postcard::from_bytes(b).unwrap();
    m.tmpset.sort();
    hex(&postcard::to_stdvec(&m).unwrap())
}

/// Fixed fake GeoIP keyed on the last address byte (IPv4-mapped unmapped).
struct FakeGeo;

impl GeoLookup for FakeGeo {
    fn locate(&self, ip: IpAddr) -> Option<GeoLocation> {
        let last = match ip.to_canonical() {
            IpAddr::V4(v4) => v4.octets()[3],
            IpAddr::V6(v6) => v6.octets()[15],
        };
        let s = |v: &str| Some(v.to_string());
        match last % 5 {
            0 => Some(GeoLocation { country: s("DE"), subdivision: s("BE"), city: s("Berlin"), lat: Some(52.52), lon: Some(13.405) }),
            1 => Some(GeoLocation { country: s("FR"), subdivision: None, city: s("Paris"), lat: Some(48.8566), lon: Some(2.3522) }),
            2 => Some(GeoLocation { country: s("US"), ..GeoLocation::default() }),
            3 => None,
            _ => Some(GeoLocation { country: s("XX"), subdivision: s("A|B"), city: s("C|D"), lat: Some(91.0), lon: Some(0.0) }),
        }
    }

    fn generation(&self) -> u64 {
        1
    }
}

fn digest_json(b: &[u8]) -> Value {
    let d = LatencyDigest::from_bytes(b).unwrap();
    json!([hex(b), bits(d.quantile(0.5)), bits(d.quantile(0.95)), bits(d.quantile(0.99))])
}

fn count(b: &[u8]) -> u64 {
    Uniques::from_bytes(b).unwrap().count()
}

fn sorted(mut v: Vec<Value>) -> Value {
    v.sort_by_key(|x| x.to_string());
    Value::Array(v)
}

fn stats_json(rows: &[store::traffic::StatsRow]) -> Value {
    sorted(rows.iter().map(|r| json!([r.bucket, r.app, r.host, r.requests, r.bytes_in, r.bytes_out,
        r.s2xx, r.s3xx, r.s4xx, r.s5xx, digest_json(&r.latency_tdigest),
        canon_hll(&r.uniques_hll), count(&r.uniques_hll)])).collect())
}

fn paths_json(rows: &[store::traffic::PathRow]) -> Value {
    sorted(rows.iter().map(|r| json!([r.bucket, r.app, r.path, r.requests, r.bytes_out,
        r.s4xx, r.s5xx, digest_json(&r.latency_tdigest)])).collect())
}

fn breakdown_json(rows: &[store::traffic::BreakdownRow]) -> Value {
    sorted(rows.iter().map(|r| json!([r.bucket, r.app, r.dimension, r.value, r.requests, r.bytes_out])).collect())
}

fn tiers_json(s: &AnalyticsStore) -> Value {
    let mut out = serde_json::Map::new();
    for (name, tier) in [("1m", Tier::M1), ("1h", Tier::H1), ("1d", Tier::D1)] {
        out.insert(name.into(), json!({
            "stats": stats_json(&s.stats_rows_between(tier, i64::MIN, i64::MAX).unwrap()),
            "paths": paths_json(&s.paths_rows_between(tier, i64::MIN, i64::MAX).unwrap()),
            "breakdown": breakdown_json(&s.breakdown_rows_between(tier, i64::MIN, i64::MAX).unwrap()),
        }));
    }
    Value::Object(out)
}

fn opt(s: &Option<String>) -> Value {
    s.as_ref().map_or(Value::Null, |v| json!(v))
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mode = match args[1].as_str() {
        "full" => config::IpMode::Full,
        "anonymized" => config::IpMode::Anonymized,
        _ => config::IpMode::Off,
    };
    let topn: usize = args[2].parse().unwrap();
    let mut out = std::io::BufWriter::new(std::io::stdout());
    let enricher = Enricher::new(Arc::new(FakeGeo), 1024);
    let mut agg = Aggregator::new(topn).with_ip_mode(mode);
    let store = AnalyticsStore::open_in_memory().unwrap();
    let mut current: Option<i64> = None;

    let flush = |agg: &mut Aggregator, bucket: i64, out: &mut dyn Write| {
        let r = agg.take_rollup(bucket);
        let coords = sorted(r.city_coords.iter().map(|c| json!([c.value, bits(c.lat), bits(c.lon)])).collect());
        writeln!(out, "{}", json!({"rollup": bucket, "stats": stats_json(&r.stats), "paths": paths_json(&r.paths),
            "breakdown": breakdown_json(&r.breakdown), "city_coords": coords})).unwrap();
        store.flush_window_with_coords(&r.stats, &r.paths, &r.breakdown, &r.city_coords).unwrap();
    };

    let stdin = std::io::stdin();
    for line in stdin.lock().split(b'\n') {
        let line = line.unwrap();
        let Some(ev) = parse_line(ProxyType::Auto, &line) else {
            writeln!(out, "null").unwrap();
            continue;
        };
        let bucket = Aggregator::bucket_of(ev.ts_ms);
        if current != Some(bucket) {
            if let Some(c) = current {
                flush(&mut agg, c, &mut out);
            }
            current = Some(bucket);
        }
        let en = enricher.enrich(&ev);
        let city = en.city.as_ref().map_or(Value::Null, |c| {
            json!([c.key, c.coords.map_or(Value::Null, |(lat, lon)| json!([bits(lat), bits(lon)]))])
        });
        writeln!(out, "{}", json!({"ev": [en.client_ip.map(|ip| ip.to_string()), opt(&en.country), city,
            en.ua.browser, en.ua.os, en.ua.device, en.ua.is_bot, opt(&en.cache), en.bot, opt(&en.agent_name)]})).unwrap();
        agg.record(&ev, &en);
    }
    let last = current.unwrap();
    flush(&mut agg, last, &mut out);

    let n1 = compact_1m_to_1h(&store, last + 2 * 3_600_000, topn).unwrap();
    writeln!(out, "{}", json!({"compact_1m_1h": n1, "tiers": tiers_json(&store)})).unwrap();
    let n2 = compact_1h_to_1d(&store, last + 3 * 86_400_000, topn).unwrap();
    writeln!(out, "{}", json!({"compact_1h_1d": n2, "tiers": tiers_json(&store)})).unwrap();

    let values = ["203.0.113.0/24", "2001:db8:1::/48", "__other__", "203.0.113.7", "203.0.113.0",
        "203.0.113.7/24", "203.0.113.0/16", "2001:db8:1:2::5", "2001:db8:1::/64", "::ffff:203.0.113.0/24",
        "not-an-ip", "2001:DB8:1::/48", "2001:db8:1:0::/48", "0.0.0.0/24", " 1.2.3.0/24", "1.2.3.0/24 ",
        "::/48", "fe80::%eth0/48", "1.2.3.0/24/24", "/24", "01.2.3.0/24"];
    writeln!(out, "{}", json!({"ip_value_allowed": values.iter().map(|v| json!([v,
        ip_value_allowed(config::IpMode::Anonymized, v)])).collect::<Vec<_>>()})).unwrap();
}
