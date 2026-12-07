//! Writes the sketch goldens (JSON on stdout) that internal/traffic/sketches
//! compares against: blobs, f64 bits of quantiles and counts, for fixed inputs.
//! HLL tmpsets and TopN maps serialize in hash order, so every blob is also
//! given in canonical form (tmpset and map keys sorted), re-encoded by postcard.

use std::hash::{BuildHasher, BuildHasherDefault};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use hyperloglogplus::{HyperLogLog, HyperLogLogPlus};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::{Value, json};
use siphasher::sip::SipHasher13;
use traffic::sketches::{LatencyDigest, TopN, Uniques};

const QS: [f64; 12] = [
    0.0, 0.001, 0.01, 0.1, 0.25, 0.5, 0.75, 0.9, 0.95, 0.99, 0.999, 1.0,
];

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn bits(f: f64) -> String {
    format!("{:016x}", f.to_bits())
}

/// Same LCG as crates/traffic/src/sketches/tests.rs.
fn fixed_latencies(n: usize, seed: u64) -> Vec<f64> {
    let mut x = seed;
    (0..n)
        .map(|_| {
            x = x
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            let u = (x >> 11) as f64 / (1u64 << 53) as f64;
            1.0 + u * u * u * 2000.0
        })
        .collect()
}

fn build_latency(mode: &str, n: usize, seed: u64) -> LatencyDigest {
    let values = fixed_latencies(n, seed);
    let mut d = LatencyDigest::new();
    match mode {
        "single" => values.iter().for_each(|v| d.add(&[*v])),
        "batch" => d.add(&values),
        "chunks100" => values.chunks(100).for_each(|c| d.add(c)),
        "dirty" => values
            .iter()
            .for_each(|v| d.add(&[*v, f64::NAN, -*v, f64::INFINITY, f64::NEG_INFINITY])),
        _ => unreachable!(),
    }
    d
}

fn latency_json(d: &LatencyDigest) -> Value {
    json!({
        "bytes": hex(&d.to_bytes()),
        "quantiles": QS.iter().map(|q| bits(d.quantile(*q))).collect::<Vec<_>>(),
    })
}

#[derive(Clone, Default)]
struct HllHasher(BuildHasherDefault<SipHasher13>);

impl BuildHasher for HllHasher {
    type Hasher = SipHasher13;
    fn build_hasher(&self) -> SipHasher13 {
        self.0.build_hasher()
    }
}

impl Serialize for HllHasher {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_unit()
    }
}

impl<'de> Deserialize<'de> for HllHasher {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        <()>::deserialize(d)?;
        Ok(Self::default())
    }
}

/// The same postcard layout as `HyperLogLogPlus`, with tmpset as a Vec.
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

fn canon_hll(b: &[u8]) -> Vec<u8> {
    let mut m: HllMirror = postcard::from_bytes(b).unwrap();
    assert_eq!(postcard::to_stdvec(&m).unwrap(), b, "mirror layout drifted");
    m.tmpset.sort();
    postcard::to_stdvec(&m).unwrap()
}

/// The unrounded `count()` of a blob, via the crate the sketch wraps.
fn float_count(b: &[u8]) -> f64 {
    let mut h: HyperLogLogPlus<[u8; 16], HllHasher> = postcard::from_bytes(b).unwrap();
    h.count()
}

type TopNMirror = (Vec<(String, (u64, u64))>, (u64, u64));

fn canon_topn(b: &[u8]) -> Vec<u8> {
    let mut m: TopNMirror = postcard::from_bytes(b).unwrap();
    m.0.sort();
    postcard::to_stdvec(&m).unwrap()
}

fn ip(kind: &str, i: u64) -> IpAddr {
    let v4 = IpAddr::V4(Ipv4Addr::from(0x0a00_0000u32.wrapping_add(i as u32)));
    let v6 = IpAddr::V6(Ipv6Addr::from(
        0x2001_0db8_0000_0000_0000_0000_0000_0000u128 + (i as u128) * 0x1_0000_0001,
    ));
    match kind {
        "v4" => v4,
        "v6" => v6,
        "mix" if i % 2 == 0 => v4,
        "mix" => v6,
        _ => unreachable!(),
    }
}

fn hll_json(mut u: Uniques) -> Value {
    let raw = u.to_bytes();
    let fcount = float_count(&raw);
    let count = u.count();
    assert_eq!(fcount.round() as u64, count);
    json!({
        "raw": hex(&raw),
        "canon": hex(&canon_hll(&raw)),
        "count_bits": bits(fcount),
        "count": count,
        "counted": hex(&canon_hll(&u.to_bytes())),
    })
}

/// `linear_count(m, z)` rounded, as hyperloglogplus computes it, for every
/// zero count the sketch can reach in that mode, as deltas.
fn linear_counts(m: usize, zeros: impl Iterator<Item = usize>) -> Value {
    let (mut prev, mut deltas) = (0i64, Vec::new());
    for z in zeros {
        let r = (m as f64 * (m as f64 / z as f64).ln()).round() as i64;
        deltas.push(r - prev);
        prev = r;
    }
    json!({ "m": m, "deltas": deltas })
}

fn main() {
    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../../../..");

    let siphash: Vec<Value> = [ip("v4", 0), ip("v4", 1), ip("v6", 5), ip("mix", 7)]
        .iter()
        .map(|a| match a {
            IpAddr::V4(a) => a.to_ipv6_mapped().octets(),
            IpAddr::V6(a) => a.octets(),
        })
        .chain([[0u8; 16], [0xff; 16]])
        .map(|o| {
            let h = BuildHasherDefault::<SipHasher13>::default().hash_one(o);
            json!({ "octets": hex(&o), "hash": format!("{h:016x}") })
        })
        .collect();

    let latency_specs: Vec<(&str, usize, u64)> = [0, 1, 2, 3, 6, 100, 255, 256, 257, 511, 512, 1000, 10_007]
        .iter()
        .map(|n| ("single", *n, 7))
        .chain([
            ("single", 50_000, 11),
            ("single", 500, 3),
            ("batch", 300, 5),
            ("batch", 1000, 5),
            ("chunks100", 1000, 9),
            ("dirty", 300, 13),
        ])
        .collect();
    let mut latency = Vec::new();
    let mut blobs = Vec::new();
    for (mode, n, seed) in &latency_specs {
        let d = build_latency(mode, *n, *seed);
        blobs.push(d.to_bytes());
        let mut v = latency_json(&d);
        v["mode"] = json!(mode);
        v["n"] = json!(n);
        v["seed"] = json!(seed);
        latency.push(v);
    }

    let decoded = || {
        blobs
            .iter()
            .map(|b| LatencyDigest::from_bytes(b).unwrap())
            .collect::<Vec<_>>()
    };
    let live = LatencyDigest::merge(&[
        build_latency("single", 10_007, 7),
        build_latency("single", 6, 7),
        LatencyDigest::new(),
        build_latency("batch", 300, 5),
        build_latency("single", 255, 7),
    ]);
    let mut chain = LatencyDigest::new();
    for d in decoded() {
        chain = LatencyDigest::merge(&[chain, d]);
    }
    let fixture =
        std::fs::read_to_string(format!("{root}/crates/traffic/tests/fixtures/latency_pre_buffer_1000.hex"))
            .unwrap();
    let with_fixture = LatencyDigest::merge(&[
        LatencyDigest::from_bytes(&unhex(fixture.trim())).unwrap(),
        build_latency("single", 500, 3),
    ]);
    let latency_merges = json!({
        "live": latency_json(&live),
        "decoded_all": latency_json(&LatencyDigest::merge(&decoded())),
        "chain": latency_json(&chain),
        "fixture_plus_single_500_3": latency_json(&with_fixture),
    });

    let hll_specs: Vec<(&str, u64)> = vec![
        ("v4", 0),
        ("v4", 1),
        ("v4", 50),
        ("v4", 131),
        ("v4", 132),
        ("v4", 250),
        ("v4", 1000),
        ("v4", 3000),
        ("v4", 6000),
        ("v4", 12_000),
        ("v4", 30_000),
        ("v4", 100_000),
        ("v6", 100),
        ("v6", 5000),
        ("v6", 100_000),
        ("mix", 20_000),
    ];
    let build_uniques = |kind: &str, n: u64| {
        let mut u = Uniques::new();
        (0..n).for_each(|i| u.add_ip(ip(kind, i)));
        u
    };
    let mut hll = Vec::new();
    let mut hll_raw = Vec::new();
    for (kind, n) in &hll_specs {
        let u = build_uniques(kind, *n);
        hll_raw.push(u.to_bytes());
        let mut v = hll_json(u);
        v["kind"] = json!(kind);
        v["n"] = json!(n);
        hll.push(v);
    }

    let pairs = [(2, 6), (6, 2), (3, 4), (6, 11), (11, 6), (11, 14), (14, 9), (9, 12)];
    let mut hll_merges: Vec<Value> = pairs
        .iter()
        .map(|(a, b)| {
            let mut x = Uniques::from_bytes(&hll_raw[*a]).unwrap();
            x.merge_from(&Uniques::from_bytes(&hll_raw[*b]).unwrap());
            let mut v = hll_json(x);
            v["a"] = json!(a);
            v["b"] = json!(b);
            v
        })
        .collect();
    let mut all = Uniques::new();
    for b in &hll_raw {
        all.merge_bytes(b).unwrap();
    }
    let mut v = hll_json(all);
    v["all"] = json!(true);
    hll_merges.push(v);

    let mut mapped_v4 = Uniques::new();
    mapped_v4.add_ip("1.2.3.4".parse().unwrap());
    let mapped: IpAddr = "::ffff:1.2.3.4".parse().unwrap();
    assert!(mapped.is_ipv6());
    let mut mapped_v6 = Uniques::new();
    mapped_v6.add_ip(mapped);
    assert_eq!(mapped_v4.to_bytes(), mapped_v6.to_bytes());

    let m = 1usize << 14;
    let sparse_m = 1usize << 24;
    let linear_count = json!({
        "normal": linear_counts(m, 1..=m),
        "sparse": linear_counts(sparse_m, (0..=14_000).map(|k| sparse_m - k)),
    });

    let mut topn_cases: Vec<(&str, TopN)> = Vec::new();
    let mut simple = TopN::default();
    simple.add("/a", 3, 30);
    simple.add("/b", 1, 10);
    simple.add(&"€".repeat(300), 2, 5);
    simple.add(&"a".repeat(600), 1, 1);
    simple.add("/a", 1, 1);
    simple.add("ü/ß", 7, 70);
    topn_cases.push(("simple", simple));
    let mut cap = TopN::default();
    for i in 1..=20u64 {
        cap.add(&format!("/k{i}"), i, i * 10);
    }
    cap.cap(5);
    topn_cases.push(("cap", cap));
    let mut bounded = TopN::default();
    for i in 0..100u64 {
        bounded.add_bounded(&format!("/k{i}"), i + 1, i, 3);
    }
    topn_cases.push(("bounded", bounded));
    topn_cases.push(("empty", TopN::default()));

    let mut merged = TopN::default();
    let topn: Vec<Value> = topn_cases
        .iter()
        .map(|(name, t)| {
            let raw = t.to_bytes();
            merged.merge(&TopN::from_bytes(&raw).unwrap());
            json!({ "name": name, "raw": hex(&raw), "canon": hex(&canon_topn(&raw)) })
        })
        .collect();
    let uncapped = canon_topn(&merged.to_bytes());
    merged.cap(4);
    let topn_merges = json!({
        "uncapped": hex(&uncapped),
        "cap4": hex(&canon_topn(&merged.to_bytes())),
    });

    let out = json!({
        "siphash": siphash,
        "quantiles": QS,
        "latency": latency,
        "latency_merges": latency_merges,
        "hll": hll,
        "hll_merges": hll_merges,
        "hll_4in6": hex(&mapped_v4.to_bytes()),
        "linear_count": linear_count,
        "topn": topn,
        "topn_merges": topn_merges,
    });
    println!("{out}");
}
