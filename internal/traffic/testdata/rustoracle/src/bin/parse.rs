//! Reads access-log lines on stdin (split on `\n`; a line starting with `hex:`
//! is hex-decoded first) and writes one JSON object per line with the Rust
//! parser's results.
use std::io::{BufRead, Write};

use serde_json::{Value, json};
use traffic::event::RequestEvent;
use traffic::parser::{ProxyType, detect, parse_line};

fn event(ev: Option<RequestEvent<'_>>) -> Value {
    let Some(ev) = ev else { return Value::Null };
    let opt = |s: &Option<std::borrow::Cow<'_, str>>| s.as_deref().map(str::to_owned);
    json!({
        "ts_ms": ev.ts_ms,
        "app": ev.app,
        "host": ev.host,
        "method": ev.method,
        "path": ev.path,
        "status": ev.status,
        "bytes_in": ev.bytes_in,
        "bytes_out": ev.bytes_out,
        "duration_ms_bits": ev.duration_ms.to_bits(),
        "protocol": ev.protocol,
        "scheme": ev.scheme,
        "tls_version": opt(&ev.tls_version),
        "client_ip": opt(&ev.client_ip),
        "forwarded_ip": opt(&ev.forwarded_ip),
        "user_agent": opt(&ev.user_agent),
        "referer": opt(&ev.referer),
        "cf_connecting_ip": opt(&ev.cf_connecting_ip),
        "cf_country": opt(&ev.cf_country),
        "cf_cache_status": opt(&ev.cf_cache_status),
        "cf_verified_bot": opt(&ev.cf_verified_bot),
    })
}

fn unhex(s: &[u8]) -> Vec<u8> {
    let digit = |c: u8| (c as char).to_digit(16).expect("hex digit") as u8;
    s.chunks(2).map(|p| digit(p[0]) << 4 | digit(p[1])).collect()
}

fn main() {
    let mut out = std::io::BufWriter::new(std::io::stdout());
    for line in std::io::stdin().lock().split(b'\n') {
        let mut line = line.unwrap();
        if let Some(rest) = line.strip_prefix(b"hex:") {
            line = unhex(rest);
        }
        let v = json!({
            "detect": detect(&line).map(|p| format!("{p:?}")),
            "traefik": event(parse_line(ProxyType::Traefik, &line)),
            "caddy": event(parse_line(ProxyType::Caddy, &line)),
            "auto": event(parse_line(ProxyType::Auto, &line)),
        });
        writeln!(out, "{v}").unwrap();
    }
}
