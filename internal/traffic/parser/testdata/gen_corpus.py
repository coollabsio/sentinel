#!/usr/bin/env python3
"""Writes corpus.txt.gz: access-log lines for the Rust-vs-Go parser parity test.

One line per case, raw bytes. A line that must contain a newline byte is
written as `hex:<hex bytes>`. Regenerate the Rust results afterwards with
internal/traffic/testdata/rustoracle/gen.sh.
"""
import gzip
import os

here = os.path.dirname(os.path.abspath(__file__))
lines = []


def add(line):
    if isinstance(line, str):
        line = line.encode()
    lines.append(b"hex:" + line.hex().encode() if b"\n" in line or line.startswith(b"hex:") else line)


def q(s):
    """A JSON string literal; s is bytes or str and is inserted verbatim."""
    if isinstance(s, str):
        s = s.encode()
    return b'"' + s + b'"'


def obj(pairs):
    return b"{" + b",".join(q(k) + b":" + v for k, v in pairs) + b"}"


def arr(items):
    return b"[" + b",".join(items) + b"]"


def b(v):
    return v if isinstance(v, bytes) else str(v).encode()


TRAEFIK = [
    ("ClientAddr", q("10.0.0.5:54321")),
    ("ClientHost", q("10.0.0.5")),
    ("DownstreamContentSize", b"512"),
    ("DownstreamStatus", b"200"),
    ("Duration", b"12500000"),
    ("RequestContentSize", b"0"),
    ("RequestHost", q("app.example.com")),
    ("RequestMethod", q("GET")),
    ("RequestPath", q("/api/users?page=2")),
    ("RequestProtocol", q("HTTP/1.1")),
    ("RequestScheme", q("https")),
    ("RouterName", q("https-0-jc4wsgs@docker")),
    ("StartUTC", q("2026-08-09T12:00:00.123456789Z")),
    ("TLSVersion", q("1.3")),
    ("level", q("info")),
    ("msg", q("")),
    ("request_Cf-Cache-Status", q("DYNAMIC")),
    ("request_Cf-Connecting-Ip", q("203.0.113.7")),
    ("request_Cf-Ipcountry", q("US")),
    ("request_Referer", q("https://example.com/")),
    ("request_User-Agent", q("Mozilla/5.0 (X11; Linux x86_64)")),
    ("request_X-Forwarded-For", q("198.51.100.4, 10.0.0.5")),
    ("time", q("2026-08-09T12:00:00Z")),
]


def traefik(set=None, drop=(), extra=()):
    """A Traefik line; set replaces values in place, drop removes keys, extra appends pairs."""
    set = set or {}
    pairs = [(k, b(set[k]) if k in set else v) for k, v in TRAEFIK if k not in drop]
    return obj(pairs + [(k, b(v)) for k, v in extra])


def headers(set=None, drop=(), extra=()):
    base = [
        ("User-Agent", arr([q("Mozilla/5.0 (Windows NT 10.0; Win64; x64)")])),
        ("Referer", arr([q("https://example.com/dashboard")])),
        ("Cf-Connecting-Ip", arr([q("198.51.100.23")])),
        ("Cf-Ipcountry", arr([q("DE")])),
        ("Cf-Cache-Status", arr([q("HIT")])),
        ("Accept", arr([q("*/*")])),
    ]
    set = set or {}
    return obj([(k, b(set[k]) if k in set else v) for k, v in base if k not in drop] + [(k, b(v)) for k, v in extra])


def request(set=None, drop=(), extra=()):
    base = [
        ("remote_ip", q("10.0.0.7")),
        ("remote_port", q("51234")),
        ("client_ip", q("10.0.0.7")),
        ("proto", q("HTTP/2.0")),
        ("method", q("GET")),
        ("host", q("app.example.com")),
        ("uri", q("/api/status?verbose=1")),
        ("headers", headers()),
        ("tls", obj([("resumed", b"false"), ("version", b"772"), ("cipher_suite", b"4865"), ("proto", q("h2"))])),
    ]
    set = set or {}
    return obj([(k, b(set[k]) if k in set else v) for k, v in base if k not in drop] + [(k, b(v)) for k, v in extra])


def caddy(set=None, drop=(), extra=()):
    base = [
        ("level", q("info")),
        ("ts", b"1786363200.987654"),
        ("logger", q("http.log.access.log0")),
        ("msg", q("handled request")),
        ("request", request()),
        ("bytes_read", b"0"),
        ("user_id", q("")),
        ("duration", b"0.001234"),
        ("size", b"256"),
        ("status", b"200"),
        ("resp_headers", obj([("Content-Type", arr([q("application/json")]))])),
    ]
    set = set or {}
    return obj([(k, b(set[k]) if k in set else v) for k, v in base if k not in drop] + [(k, b(v)) for k, v in extra])


# Fixtures from crates/traffic/tests/fixtures.
for name in ("traefik.jsonl", "caddy.jsonl"):
    with open(os.path.join(here, name), "rb") as f:
        for line in f.read().split(b"\n"):
            if line:
                add(line)

# Realistic lines.
add(traefik())
add(caddy())
for method in ("GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS", "PROPFIND", "get", ""):
    add(traefik({"RequestMethod": q(method)}))
    add(caddy({"request": request({"method": q(method)})}))
for proto in ("HTTP/1.0", "HTTP/1.1", "HTTP/2.0", "HTTP/3.0", "h2"):
    add(traefik({"RequestProtocol": q(proto)}))
    add(caddy({"request": request({"proto": q(proto)})}))
for scheme in ("http", "https", "HTTPS", "ws"):
    add(traefik({"RequestScheme": q(scheme)}))
for status in (100, 101, 199, 200, 204, 299, 300, 301, 399, 400, 404, 499, 500, 503, 599, 600, 0, 65535):
    add(traefik({"DownstreamStatus": status}))
    add(caddy({"status": status}))
add(traefik(drop=("TLSVersion", "request_Cf-Cache-Status", "request_Cf-Connecting-Ip", "request_Cf-Ipcountry",
                  "request_Referer", "request_User-Agent", "request_X-Forwarded-For", "ClientHost")))
add(traefik(drop=("RequestContentSize", "DownstreamContentSize")))
add(caddy({"request": request(drop=("tls", "client_ip", "remote_ip"))}, drop=("size", "bytes_read")))
add(caddy({"request": request({"headers": b"{}"})}))
for version in (769, 770, 771, 772, 768, 773, 0, 65535):
    add(caddy({"request": request({"tls": obj([("version", b(version))])})}))
for app_id in (q("jc4wsgs"), q(""), b"null", q("x y"), q("\\u0000")):
    add(caddy(extra=[("coolify_app_id", app_id)]))
add(caddy({"request": request({"headers": headers({"User-Agent": arr([q("a"), q("b")])})})}))
add(caddy({"request": request({"headers": headers({"User-Agent": b"[]"})})}))
add(caddy({"request": request({"headers": headers({"User-Agent": b"null"})})}))
add(caddy({"request": request({"headers": headers({"Referer": arr([q(""), q("x")])})})}))

# Router names.
for router in ("https-0-jc4wsgs@docker", "http-12-abc-def@docker", "api@internal", "dashboard@internal",
               "https-0-@docker", "https-0-", "https-0", "https-", "https", "", "@docker", "-0-x@docker",
               "HTTPS-0-x@docker", "http-x", "http--x", "http---x", "https-0-a@b@c", "https-0-a-b-c",
               "websecure-0-x@file", "https-0-ünïcödé@docker", "https-0-\\u0040x@docker", "https\\u002d0-x",
               "https-0-x\\u0000@docker", "https-\\u00e9-x", "http-0-x?y@docker", "https-0-x@", "@", "-", "--",
               "https-0-jc4wsgs@docker\\/x", "https-0-🦀@docker", "https-0-\\ud83e\\udd80@docker"):
    add(traefik({"RouterName": q(router)}))

# Paths and query strings.
for path in ("/", "", "?", "/?", "/a?b", "/a?b?c", "/a??", "?x", "/a%3Fb", "/a\\u003fb", "/ü?x", "/\\\\?", "/a#b?c",
             "/search?q=cats\\u0026page=2", "/\\\"quoted\\\"?x", "/path/with spaces?q", "/\\t?", "/" + "x" * 3000,
             "/\\ud83d\\ude00?x", "/a?" + "q" * 100):
    add(traefik({"RequestPath": q(path)}))
    add(caddy({"request": request({"uri": q(path)})}))

# Empty strings everywhere.
add(traefik({k: q("") for k in ("RequestHost", "RequestMethod", "RequestPath", "RequestProtocol", "RequestScheme",
                                "TLSVersion", "ClientHost", "request_User-Agent", "request_Referer",
                                "request_X-Forwarded-For", "request_Cf-Connecting-Ip", "request_Cf-Ipcountry",
                                "request_Cf-Cache-Status")}))
add(caddy({"request": request({k: q("") for k in ("method", "uri", "host", "proto", "remote_ip", "client_ip")})}))

# Case-variant and near-miss keys.
for k, alt in (("RouterName", "routername"), ("RouterName", "ROUTERNAME"), ("RequestMethod", "requestMethod"),
               ("StartUTC", "StartUtc"), ("DownstreamStatus", "downstreamstatus"), ("Duration", "duration"),
               ("RequestPath", "RequestPath "), ("RequestHost", " RequestHost"), ("TLSVersion", "TlsVersion"),
               ("request_User-Agent", "request_user-agent"), ("request_Cf-Ipcountry", "request_CF-IPCountry")):
    add(traefik(drop=(k,), extra=[(alt, dict(TRAEFIK)[k])]))
for k, alt in (("status", "Status"), ("ts", "TS"), ("duration", "Duration"), ("request", "Request"),
               ("size", "Size")):
    add(caddy(drop=(k,), extra=[(alt, b"1" if k != "request" else request())]))
for k, alt in (("uri", "URI"), ("method", "Method"), ("host", "Host"), ("headers", "Headers"), ("tls", "TLS")):
    add(caddy({"request": request(drop=(k,), extra=[(alt, dict([("uri", q("/")), ("method", q("GET")),
                                                                 ("host", q("h")), ("headers", b"{}"),
                                                                 ("tls", b'{"version":772}')])[k])])}))
add(caddy({"request": request({"headers": headers(drop=("User-Agent",), extra=[("user-agent", arr([q("x")]))])})}))
add(caddy({"request": request({"tls": b'{"Version":772}'})}))
# Escaped keys decode before matching.
add(traefik(drop=("RouterName",), extra=[("\\u0052outerName", q("https-0-esc@docker"))]))
add(traefik(drop=("StartUTC",), extra=[("Start\\u0055TC", q("2026-01-01T00:00:00Z"))]))
add(caddy(drop=("status",), extra=[("st\\u0061tus", b"201")]))
add(obj([("Router\\u004eame", q("https-0-x@docker"))]))
add(obj([("re\\u0071uest", obj([("ur\\u0069", q("/"))]))]))

# Nulls.
for k in ("StartUTC", "RequestMethod", "RequestPath", "RequestHost", "DownstreamStatus", "RequestContentSize",
          "DownstreamContentSize", "Duration", "RequestProtocol", "RequestScheme", "TLSVersion", "ClientHost",
          "RouterName", "request_User-Agent", "request_Referer", "request_X-Forwarded-For",
          "request_Cf-Connecting-Ip", "request_Cf-Ipcountry", "request_Cf-Cache-Status", "time", "level"):
    add(traefik({k: b"null"}))
for k in ("ts", "status", "size", "bytes_read", "duration", "request", "level", "user_id"):
    add(caddy({k: b"null"}))
for k in ("method", "uri", "host", "proto", "remote_ip", "client_ip", "tls", "headers", "remote_port"):
    add(caddy({"request": request({k: b"null"})}))
for k in ("User-Agent", "Referer", "Cf-Connecting-Ip", "Cf-Ipcountry", "Cf-Cache-Status", "Accept"):
    add(caddy({"request": request({"headers": headers({k: b"null"})})}))
add(caddy({"request": request({"headers": headers({"User-Agent": b"[null]"})})}))
add(caddy({"request": request({"headers": headers({"User-Agent": arr([q("a"), b"null"])})})}))
add(caddy({"request": request({"tls": b'{"version":null}'})}))
add(caddy(extra=[("coolify_app_id", b"null")]))

# Duplicates.
for k, v in (("StartUTC", q("2026-08-09T12:00:01Z")), ("RouterName", q("https-0-other@docker")),
             ("TLSVersion", q("1.2")), ("request_User-Agent", q("dup")), ("DownstreamStatus", b"201"),
             ("RequestContentSize", b"1"), ("ClientHost", b"null"), ("time", q("x")), ("level", b"1"),
             ("unknown", q("a"))):
    add(traefik(extra=[(k, v)]))
add(traefik(extra=[("unknown", q("a")), ("unknown", q("b"))]))
for k, v in (("status", b"201"), ("ts", b"1.0"), ("size", b"1"), ("coolify_app_id", q("x")), ("msg", q("x"))):
    add(caddy(extra=[(k, v)] + ([(k, v)] if k == "coolify_app_id" else [])))
add(caddy(extra=[("request", request())]))
add(caddy({"request": request(extra=[("uri", q("/dup"))])}))
add(caddy({"request": request(extra=[("tls", b"null")])}))
add(caddy({"request": request(extra=[("remote_port", q("1"))])}))
add(caddy({"request": request({"headers": headers(extra=[("User-Agent", arr([q("dup")]))])})}))
add(caddy({"request": request({"headers": headers(extra=[("Accept", arr([q("dup")]))])})}))
add(caddy({"request": request({"tls": b'{"version":772,"version":771}'})}))
add(caddy({"request": request({"tls": b'{"cipher":1,"cipher":2,"version":771}'})}))
# Detect keeps the last duplicate of "request".
add(obj([("request", obj([("uri", q("/"))])), ("request", b"1")]))
add(obj([("request", b"1"), ("request", obj([("uri", q("/"))]))]))
add(obj([("RouterName", b"1"), ("RouterName", b"2")]))
add(caddy(extra=[("request", b"[]")]))

# Invalid UTF-8 and surrogates, in declared, skipped and key positions.
for raw in (b"\xff", b"\xc3", b"\xc3(", b"\xe2\x82", b"\xed\xa0\x80", b"\xf4\x90\x80\x80", b"\xc0\xaf",
            b"\xe0\x80\xaf", b"\x80", b"\xf0\x9f\x98", b"ok\xc3\xa9"):
    add(traefik({"RequestPath": q(b"/p" + raw)}))
    add(traefik({"request_User-Agent": q(raw)}))
    add(traefik(extra=[("unknown", q(raw))]))
    add(traefik(extra=[(raw, q("x"))]))
    add(traefik(extra=[("nested", obj([(raw, q(raw))]))]))
    add(caddy({"request": request({"uri": q(raw)})}))
    add(caddy({"request": request({"headers": headers({"Accept": arr([q(raw)])})})}))
    add(caddy({"request": request({"headers": headers(extra=[(raw, arr([q("x")]))])})}))
    add(caddy({"resp_headers": obj([(raw, q(raw))])}))
for esc in ("\\ud800", "\\udbff", "\\udc00", "\\udfff", "\\ud800\\u0041", "\\ud800x", "\\ud800\\", "\\ud800\\n",
            "\\ud800\\ud800", "\\udc00\\ud800", "\\ud83d\\ude00", "\\uD83D\\uDE00", "\\u12", "\\u12g4", "\\x41",
            "\\'", "\\u0000", "\\/", "\\b\\f\\n\\r\\t", "\\u00e9", "\\uFFFF", "\\uFEFF", "\\"):
    add(traefik({"request_Referer": q(esc)}))
    add(traefik(extra=[("unknown", q(esc))]))
    add(traefik(extra=[(esc, b"1")]))
    add(caddy({"request": request({"headers": headers({"Referer": arr([q(esc)])})})}))
    add(caddy({"request": request({"headers": headers({"Accept": arr([q(esc)])})})}))

# Control characters inside strings (raw), DEL and NUL.
for ctrl in (b"\t", b"\x00", b"\x1f", b"\x7f", b"\r"):
    add(traefik({"RequestPath": q(b"/a" + ctrl)}))
    add(traefik(extra=[("unknown", q(ctrl))]))

# Numbers.
for v in ("200", "200.0", "2e2", "2E2", "1e2", "-200", "-0", "0", "00", "0200", "65535", "65536",
          "99999999999999999999", "200 ", "\"200\"", "true", "[]", "{}", "2.", ".5", "+200", "2e", "2e+", "-",
          "1e400", "0e999999999999"):
    add(traefik({"DownstreamStatus": v}))
    add(caddy({"status": v}))
for v in ("0", "1", "-1", "-0", "1.0", "1.5", "1e3", "18446744073709551615", "18446744073709551616", "1e400",
          "123456789012345678901234567890", "0.0", "null"):
    add(traefik({"RequestContentSize": v}))
    add(traefik({"DownstreamContentSize": v}))
    add(caddy({"size": v}))
    add(caddy({"bytes_read": v}))
for v in ("0", "-5", "1", "999", "1000000", "9223372036854775807", "9223372036854775808", "-9223372036854775808",
          "-9223372036854775809", "18446744073709551615", "1.0", "1e3", "-0", "12500000.0", "123456789"):
    add(traefik({"Duration": v}))
for v in ("0", "-0", "0.0", "-0.0", "1", "1.5", "1786363200.987654", "1786363200.9876543", "1786363200.98765432",
          "1.7976931348623157e308", "1e308", "1e309", "1e400", "-1e300", "1e-400", "4.9e-324", "2.4e-324",
          "2.5e-324", "1e-5000", "9223372036854775.807", "9223372036854775.808", "-9223372036854775.809",
          "123456789012345678901234567890", "1.23456789012345678901234567890", "18446744073709551619.5",
          "18446744073709551615.5", "18446744073709551616.25", "1844674407370955161.9", "0.1e-2147483648",
          "1e2147483648", "0e2147483648", "1e-2147483648", "1e2147483647", "1e-2147483647", "1.5e-5000",
          "0.000000000000000000000000000001786363200", "17863632009876540000000e-13", "1e+2", "1E-2",
          "-1786363200.5", "-9.3e15", "9.3e15", "7e-10", "0.1", "0.3", "2.675", "1e22", "1e23", "8.98846567431158e307",
          "179769313486231580793728971405303415079934132710037826936173778008195652248719384170164000000000000"
          "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
          "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
          "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
          "1" + "0" * 308, "1" + "0" * 309, "0." + "0" * 400 + "1", "1." + "1" * 50 + "e300", "\"1\"", "true"):
    add(caddy({"ts": v}))
    add(caddy({"duration": v}))
# Out-of-range numbers in skipped fields pass the parsers but fail Detect.
for v in ("1e400", "-1e400", "1e99999999999", "0e99999999999", "1" + "0" * 400, "1.5e-99999", "-0"):
    add(traefik(extra=[("unknown", v)]))
    add(caddy(extra=[("unknown", v)]))
for v in ("01", "1.", ".1", "+1", "1e", "--1", "0x1", "NaN", "Infinity", "1.e1", "1e1.5", "tru", "nul", "nulll"):
    add(traefik(extra=[("unknown", v)]))

# Timestamps.
for ts in ("2026-08-09T12:00:00Z", "2026-08-09t12:00:00z", "2026-08-09 12:00:00Z", "2026-08-09X12:00:00Z",
           "2026-08-09_12:00:00Z", "2026-08-0912:00:00Z", "2026-08-09T12:00:00", "2026-08-09T12:00Z",
           "2026-08-09T12:00:00.Z", "2026-08-09T12:00:00.1Z", "2026-08-09T12:00:00.12Z", "2026-08-09T12:00:00.123Z",
           "2026-08-09T12:00:00.1234Z", "2026-08-09T12:00:00.0009Z", "2026-08-09T12:00:00.999999999Z",
           "2026-08-09T12:00:00.9999999999999Z", "2026-08-09T12:00:00.123456789012Z", "2026-08-09T12:00:00,5Z",
           "2026-08-09T12:00:00+00:00", "2026-08-09T12:00:00-00:00", "2026-08-09T12:00:00+05:30",
           "2026-08-09T12:00:00-07:00", "2026-08-09T12:00:00+23:59", "2026-08-09T12:00:00-23:59",
           "2026-08-09T12:00:00+24:00", "2026-08-09T12:00:00+05:60", "2026-08-09T12:00:00+05:99",
           "2026-08-09T12:00:00+0530", "2026-08-09T12:00:00+05", "2026-08-09T12:00:00+5:30",
           "2026-08-09T12:00:00 +05:30", "2026-08-09T12:00:00Z ", " 2026-08-09T12:00:00Z", "2026-08-09T12:00:00ZZ",
           "2026-08-09T12:00:00.5+01:00", "2016-12-31T23:59:60Z", "2016-12-31T23:59:60.5Z", "2016-12-31t23:59:60z",
           "2016-12-30T23:59:60Z", "2016-06-30T23:59:60Z", "2016-02-29T23:59:60Z", "2015-02-28T23:59:60Z",
           "2017-01-01T00:59:60+01:00", "2017-01-01T00:59:60-01:00", "2016-12-31T22:59:60-01:00",
           "9999-12-31T23:59:60Z", "9999-12-31T23:59:60+00:01", "0000-01-01T00:00:60+00:01", "0000-12-31T23:59:60Z",
           "2016-12-31T23:58:60Z", "2016-12-31T12:59:60Z", "2026-02-29T00:00:00Z", "2024-02-29T00:00:00Z",
           "2000-02-29T00:00:00Z", "1900-02-29T00:00:00Z", "2026-04-31T00:00:00Z", "2026-04-30T00:00:00Z",
           "2026-00-10T00:00:00Z", "2026-13-10T00:00:00Z", "2026-01-00T00:00:00Z", "2026-01-32T00:00:00Z",
           "2026-01-01T24:00:00Z", "2026-01-01T23:60:00Z", "2026-01-01T23:59:61Z", "2026-01-01T23:59:99Z",
           "0000-01-01T00:00:00Z", "0000-01-01T00:00:00+23:59", "0000-01-01T00:00:00-23:59",
           "9999-12-31T23:59:59.999999999Z", "9999-12-31T23:59:59-23:59", "1970-01-01T00:00:00Z",
           "1970-01-01T00:00:00.0005Z", "1969-12-31T23:59:59.9999Z", "1969-12-31T23:59:59.0005Z",
           "1969-12-31T23:59:59.001Z", "1969-12-31T23:59:59Z", "1960-06-15T08:30:00.123456Z",
           "0001-01-01T00:00:00Z", "2026-8-09T12:00:00Z", "26-08-09T12:00:00Z", "+2026-08-09T12:00:00Z",
           "20260-08-09T12:00:00Z", "2026/08/09T12:00:00Z", "2026-08-09T12-00-00Z", "2026-08-09T12:00:00z+",
           "2026-08-09é12:00:00Z", "2026-08-09\\u000012:00:00Z", "2026-08-09\\t12:00:00Z",
           "2026-08-09T12:00:00\\u005a", "", "Z", "not a time", "2026-08-09T12:00:00.000000000-00:00",
           "１２３４-08-09T12:00:00Z"):
    add(traefik({"StartUTC": q(ts)}))

# Whitespace and framing.
base_t = traefik()
base_c = caddy()
for pre, post in ((b" ", b""), (b"", b" "), (b"\t", b"\t"), (b"\r", b"\r"), (b"\n", b""), (b"", b"\n"),
                  (b"", b"\r\n"), (b"\xef\xbb\xbf", b""), (b"\x0c", b""), (b"", b"\x0c"), (b"\xc2\xa0", b""),
                  (b"", b"\x00"), (b"", b"x"), (b"", b"{}"), (b"", b","), (b"", b"]"), (b"", b"}"),
                  (b"", b" // comment")):
    add(pre + base_t + post)
    add(pre + base_c + post)
add(base_t.replace(b",", b" ,\t").replace(b":", b"\r: "))
add(base_c.replace(b",", b"\n,").replace(b":", b":\n"))
add(base_t[:-1])
add(base_c[:-1])
add(base_t[: len(base_t) // 2])
add(base_t.replace(b"}", b",}"))
add(base_c.replace(b"]", b",]", 1))
add(b"")
add(b" ")
add(b"{}")
add(b"[]")
add(b"null")
add(b"1")
add(b'"RouterName"')
add(b"not json")
add(b"{")
add(b"{,}")
add(b'{"a":1,}')
add(b'{"a" 1}')
add(b"{'RouterName':1}")
add(b'{"RouterName":1}')
add(b'{"RequestMethod":null}')
add(b'{"RouterName":1,"request":{"uri":1}}')
add(b'{"request":{"uri":null}}')
add(b'{"request":{"URI":null}}')
add(b'{"request":[]}')
add(b'{"request":"uri"}')
add(b'{"request":{"x":{"uri":1}}}')
add(b'{"x":{"RouterName":1}}')
add(b'[{"RouterName":1}]')

# Nesting depth: serde_json::Value (Detect) stops at 128 open containers, skipped fields have no limit.
for depth in (1, 125, 126, 127, 128, 200, 5000):
    add(traefik(extra=[("deep", b"[" * depth + b"]" * depth)]))
    add(caddy(extra=[("deep", b'{"a":' * depth + b"1" + b"}" * depth)]))
add(traefik(extra=[("deep", b"[" * 126 + b"]" * 125)]))
add(traefik(extra=[("deep", b"[" * 3 + b"]" * 4)]))
add(traefik(extra=[("deep", b"[[],[[]],{},{\"a\":[]}]")]))
add(traefik(extra=[("deep", b"[1,]")]))
add(traefik(extra=[("deep", b"[,1]")]))
add(traefik(extra=[("deep", b"{\"a\":1,}")]))
add(traefik(extra=[("deep", b"{\"a\"}")]))
add(traefik(extra=[("deep", b"{1:2}")]))
add(traefik(extra=[("deep", b"[1 2]")]))
add(traefik(extra=[("deep", b'["a" "b"]')]))
add(traefik(extra=[("deep", b"[")]))

# serde_json accepts a struct as an array of its fields in declaration order.
order = ["StartUTC", "RequestMethod", "RequestPath", "RequestHost", "DownstreamStatus", "RequestContentSize",
         "DownstreamContentSize", "Duration", "RequestProtocol", "RequestScheme", "TLSVersion", "ClientHost",
         "RouterName", "request_User-Agent", "request_Referer", "request_X-Forwarded-For",
         "request_Cf-Connecting-Ip", "request_Cf-Ipcountry", "request_Cf-Cache-Status"]
vals = dict(TRAEFIK)
add(arr([vals[k] for k in order]))
add(arr([vals[k] for k in order[:13]]))
add(arr([vals[k] for k in order[:12]]))
add(arr([vals[k] for k in order[:10]] + [b"null", b"null", vals["RouterName"]]))
add(arr([vals[k] for k in order] + [b"1"]))
add(arr([vals[k] for k in order[:5]] + [b"1", b"2", b"3"] + [vals[k] for k in order[8:13]]))
add(arr([vals[k] for k in order[:13]]) + b" ")
add(b" [ " + b" , ".join(vals[k] for k in order) + b" ] ")
add(arr([vals[k] for k in order[:13]]).replace(b"]", b",]"))
req_order = [q("GET"), q("/x?y"), q("h.example.com"), q("HTTP/1.1"), q("1.1.1.1"), q("2.2.2.2"), b"[772]",
             arr([arr([q("ua")]), b"null", arr([q("ip")]), arr([q("NL")]), arr([q("MISS")])])]
add(arr([b"1.5", b"200", b"10", b"20", b"0.5", q("app"), arr(req_order)]))
add(arr([b"1.5", b"200", b"10", b"20", b"0.5", b"null", arr(req_order)]))
add(arr([b"1.5", b"200"]))
add(arr([b"1.5", b"200", b"10", b"20", b"0.5"]))
add(arr([b"1.5", b"200", b"10", b"20", b"0.5", b"null", arr(req_order), b"1"]))
add(arr([b"1.5", b"200", b"10", b"20", b"0.5", b"null", arr(req_order[:7] + [b"[]"])]))
add(arr([b"1.5", b"200", b"10", b"20", b"0.5", b"null", arr(req_order[:6] + [b"null", b"{}"])]))
add(arr([b"1.5", b"200", b"10", b"20", b"0.5", b"null", arr(req_order[:6] + [b"[]", b"{}"])]))
add(arr([b"1.5", b"200", b"10", b"20", b"0.5", b"null", arr(req_order[:7])]))
add(caddy({"request": arr(req_order)}))
add(caddy({"request": request({"headers": arr([arr([q("ua")])])})}))
add(caddy({"request": request({"headers": b"[]"})}))
add(caddy({"request": request({"headers": b"[null,null,null,null,null,null]"})}))
add(caddy({"request": request({"tls": b"[772]"})}))
add(caddy({"request": request({"tls": b"[772,1]"})}))
add(caddy({"request": request({"tls": b"[]"})}))
add(caddy({"request": request({"tls": b"{}"})}))
add(caddy({"request": request({"tls": b"true"})}))
add(caddy({"request": request({"tls": b'{"version":"772"}'})}))
add(caddy({"request": request({"tls": b'{"version":772.0}'})}))

# Wrong types.
for k, v in (("RequestPath", b"1"), ("RequestPath", b"[]"), ("RequestPath", b"{}"), ("RequestHost", b"true"),
             ("TLSVersion", b"13"), ("ClientHost", b"[]"), ("RouterName", b"{}"), ("StartUTC", b"1786363200"),
             ("request_User-Agent", b'["x"]')):
    add(traefik({k: v}))
for v in (b'"x"', b'{"0":"x"}', b"[1]", b'[["x"]]', b"[[]]", b'["a",]', b'["a" "b"]', b"true"):
    add(caddy({"request": request({"headers": headers({"User-Agent": v})})}))
for v in (b'"x"', b"1", b"[1]"):
    add(caddy({"request": request({"headers": v})}))
add(caddy({"request": request({"uri": b"1"})}))
add(caddy({"request": b'"x"'}))
add(caddy({"request": b'{"uri":"/"}'}))
add(caddy(extra=[("coolify_app_id", b"1")]))
add(caddy(extra=[("coolify_app_id", b"[]")]))

# serde_json's RawValue token key: Value parsing (Detect) replaces such an object with the embedded document.
tok = "$serde_json::private::RawValue"
embedded = base_t.replace(b"\\", b"\\\\").replace(b'"', b'\\"')
add(obj([(tok, q(embedded))]))
add(obj([(tok, q(b'{\\"RouterName\\":1}'))]))
add(obj([(tok, q(b' {\\"request\\":{\\"uri\\":1}} '))]))
add(obj([("request", obj([(tok, q(b'{\\"uri\\":1}'))]))]))
add(obj([("x", b"1"), (tok, q(b'{\\"RouterName\\":1}'))]))
add(obj([(tok, q(b'{\\"RouterName\\":1}')), ("y", b"1")]))
add(obj([(tok, b"1")]))
add(obj([(tok, q(b"[1,"))]))
add(obj([(tok, q(b"1e400"))]))
add(obj([(tok, q(b'{\\"RouterName\\":1} x'))]))
add(obj([(tok, q(b"{\\\"" + tok.encode() + b"\\\":\\\"{}\\\"}"))]))
add(obj([("RouterName", b"1"), ("deep", obj([(tok, q(b"[" * 127 + b"]" * 127))]))]))
add(obj([("RouterName", b"1"), ("deep", obj([(tok, q(b"[" * 128 + b"]" * 128))]))]))
add(traefik(extra=[("x", obj([(tok, q(b"1"))]))]))
add(obj([(tok.replace("$", "\\u0024"), q(b'{\\"RouterName\\":1}'))]))

# Traefik X-Forwarded-For and Caddy client_ip are kept verbatim.
for xff in ("198.51.100.4", "198.51.100.4, 203.0.113.9", " 1.1.1.1 ", "", "unknown", "::1"):
    add(traefik({"request_X-Forwarded-For": q(xff)}))
    add(caddy({"request": request({"client_ip": q(xff)})}))

with gzip.GzipFile(os.path.join(here, "corpus.txt.gz"), "wb", 9, mtime=0) as f:
    for line in lines:
        assert b"\n" not in line
        f.write(line + b"\n")
print(len(lines), "lines")
