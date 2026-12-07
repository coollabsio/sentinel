"""Writes pipeline_input.jsonl.gz: deterministic Traefik and Caddy access-log
lines that the Rust oracle (rustoracle/src/bin/pipeline.rs) and the Go test
(pipeline_test.go) both push through parse -> enrich -> aggregate -> store ->
compaction. Run: python3 -I gen_pipeline_input.py (from this directory)."""
import gzip, json, random

rng = random.Random(20261207)
BASE = 1786363200  # 2026-08-10T12:00:00Z, an hour boundary

UAS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1",
    "Mozilla/5.0 (Linux; Android 14; SM-S928B) AppleWebKit/537.36 (KHTML, like Gecko) SamsungBrowser/26.0 Chrome/122.0.0.0 Mobile Safari/537.36",
    "Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0",
    "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
    "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; GPTBot/1.2; +https://openai.com/gptbot)",
    "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; ClaudeBot/1.0; +claudebot@anthropic.com)",
    "Mozilla/5.0 (compatible; AhrefsBot/7.0; +http://ahrefs.com/robot/)",
    "AdsBot-Google (+http://www.google.com/adsbot.html)",
    "NCSA_Mosaic/2.0 (Windows 3.1)",
    "curl/8.4.0", "python-requests/2.32.3", "Go-http-client/1.1", "", "-",
    "TiKToKspider/1.0", "Mozilla/5.0 (compatible; Coolify/4.0; +https://coolify.io)",
]
PATHS = ["/", "/api/users", "/api/users/42", "/login", "/static/app.js", "/static/app.css",
         "/search", "/webhook", "/health", "/café", "/a b", "/" + "x" * 600, "/" + "€" * 300]
PEERS = ["10.0.0.5", "172.18.0.1", "127.0.0.1", "::1", "fd00::1", "::ffff:10.0.0.1",
         "8.8.8.8", "203.0.113.9", "172.70.1.1", "2606:4700:10::1", "::ffff:8.8.8.8",
         " 198.51.100.7 ", "not-an-ip", "fe80::1%eth0", "01.2.3.4", None]
CLIENTS = ["1.2.3.4", "1.2.3.5", "5.6.7.8", "198.51.100.4", "203.0.113.7", "2001:db8::7",
           "2001:db8:1:2::5", "::ffff:198.51.100.4", "::1.2.3.4", "0.0.0.0", "255.255.255.255",
           "2001:0db8:0000:0000:0000:0000:0000:0001", "garbage", ""]
REFERERS = [None, "", "https://example.com/", "https://ref.example.com/a?x=1&y=2", "android-app://com.google.android.gm/"]
STATUSES = [200] * 12 + [201, 204, 101, 301, 302, 304, 400, 401, 403, 404, 404, 422, 499, 500, 502, 503, 600]
METHODS = ["GET"] * 6 + ["POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH"]


def pick(xs):
    return xs[rng.randrange(len(xs))]


def iso(ts):
    import datetime
    d = datetime.datetime.fromtimestamp(ts, datetime.timezone.utc)
    return d.strftime("%Y-%m-%dT%H:%M:%S.") + "%09dZ" % int(round((ts % 1) * 1e9))


def traefik(ts, app):
    o = {
        "ClientHost": pick(PEERS), "DownstreamContentSize": rng.randrange(0, 1 << 20),
        "DownstreamStatus": pick(STATUSES), "Duration": rng.randrange(0, 5_000_000_000),
        "RequestContentSize": rng.randrange(0, 5000), "RequestHost": pick(["app.example.com", "api.example.com"]),
        "RequestMethod": pick(METHODS), "RequestPath": pick(PATHS) + pick(["", "?q=1", "?a=b&c=d"]),
        "RequestProtocol": pick(["HTTP/1.1", "HTTP/2.0", "HTTP/3.0"]), "RequestScheme": pick(["https", "http"]),
        "RouterName": "https-0-%s@docker" % app, "StartUTC": iso(ts),
    }
    if o["ClientHost"] is None:
        del o["ClientHost"]
    if rng.random() < 0.7:
        o["TLSVersion"] = pick(["1.2", "1.3"])
    if rng.random() < 0.4:
        o["request_Cf-Connecting-Ip"] = pick(CLIENTS)
    if rng.random() < 0.3:
        o["request_Cf-Ipcountry"] = pick(["US", "DE", "", "T1"])
    if rng.random() < 0.3:
        o["request_Cf-Cache-Status"] = pick(["HIT", "MISS", "DYNAMIC", ""])
    if rng.random() < 0.4:
        o["request_X-Forwarded-For"] = ", ".join(pick(CLIENTS) for _ in range(rng.randrange(1, 3)))
    if rng.random() < 0.9:
        o["request_User-Agent"] = pick(UAS)
    r = pick(REFERERS)
    if r is not None:
        o["request_Referer"] = r
    return json.dumps(o, ensure_ascii=rng.random() < 0.5)


def caddy(ts, host, app_id):
    headers = {}
    if rng.random() < 0.9:
        headers["User-Agent"] = [pick(UAS)]
    r = pick(REFERERS)
    if r is not None:
        headers["Referer"] = [r]
    if rng.random() < 0.4:
        headers["Cf-Connecting-Ip"] = [pick(CLIENTS)]
    if rng.random() < 0.3:
        headers["Cf-Ipcountry"] = [pick(["US", "DE", ""])]
    if rng.random() < 0.3:
        headers["Cf-Cache-Status"] = [pick(["HIT", "MISS"])]
    req = {"remote_ip": pick([p for p in PEERS if p]), "proto": pick(["HTTP/1.1", "HTTP/2.0"]),
           "method": pick(METHODS), "host": host, "uri": pick(PATHS) + pick(["", "?x=1"]), "headers": headers}
    if rng.random() < 0.5:
        req["client_ip"] = pick(CLIENTS)
    if rng.random() < 0.7:
        req["tls"] = {"version": pick([769, 770, 771, 772, 999])}
    o = {"level": "info", "ts": ts, "logger": "http.log.access", "msg": "handled request", "request": req,
         "bytes_read": rng.randrange(0, 4000), "duration": rng.random() * 3, "size": rng.randrange(0, 1 << 18),
         "status": pick(STATUSES)}
    if app_id is not None:
        o["coolify_app_id"] = app_id
    return json.dumps(o, ensure_ascii=False)


lines = []
# Three hours of traffic plus a straggler hour the next day, so both
# compaction steps have work. Events are emitted in time order.
for minute in list(range(0, 180, 1)) + list(range(26 * 60, 26 * 60 + 30)):
    for _ in range(rng.randrange(0, 25)):
        ts = BASE + minute * 60 + rng.random() * 59.9
        kind = rng.random()
        if kind < 0.55:
            lines.append(traefik(ts, pick(["jc4wsgs", "abc-def", "q1w2e3"])))
        elif kind < 0.95:
            lines.append(caddy(round(ts, 6), pick(["app.example.com", "blog.example.org"]), pick([None, "", "zz9plural"])))
        else:
            lines.append(pick(['not json', '{"RouterName":"api@internal","RequestMethod":"GET"}', '{}', '']))

with gzip.GzipFile("pipeline_input.jsonl.gz", "wb", mtime=0) as f:
    f.write(("\n".join(lines) + "\n").encode())
print(len(lines), "lines")

# pipeline_capped_input.jsonl.gz: one minute per app where group k sends k
# requests whose every dimension value is k-specific, so all top-N counts
# are distinct and the Rust cap (which breaks ties in hash order) is
# deterministic.
capped = []
for app_i, app in enumerate(["capa", "capb"]):
    for k in range(1, 31):
        for j in range(k):
            ts = BASE + app_i * 60 + (k * 31 + j) % 59 + 0.5
            o = {
                "ClientHost": "203.0.113.%d" % k, "DownstreamContentSize": 100 * k + j,
                "DownstreamStatus": 200 + k if k % 3 else 400 + k, "Duration": 1_000_000 * k + j,
                "RequestContentSize": k, "RequestHost": "app.example.com", "RequestMethod": "GET",
                "RequestPath": "/p%d" % k, "RequestProtocol": "HTTP/1.1", "RequestScheme": "https",
                "RouterName": "https-0-%s@docker" % app, "StartUTC": iso(ts),
                "request_User-Agent": "agent-%d" % k, "request_Referer": "https://r%d.example/" % k,
            }
            capped.append(json.dumps(o))
with gzip.GzipFile("pipeline_capped_input.jsonl.gz", "wb", mtime=0) as f:
    f.write(("\n".join(capped) + "\n").encode())
print(len(capped), "capped lines")

# pipeline_recap_input.jsonl.gz, run with topn 5; every cap boundary falls
# between distinct counts, so the Rust output is deterministic.
#  app "recap": 60 minutes x 5 values = 300 values in one hour (2 requests
#    each for v < 200, else 1); the 1m -> 1h compaction re-caps them to 200.
#  app "soft": one minute where "late" sends 1 request, f1..f45 send i+1
#    each, then "late" sends 100. The soft cap fires at 41 keys and evicts
#    late's first request into __other__, so late ends at 100, not 101.
def recap_line(app, ts, key, n):
    return json.dumps({
        "ClientHost": "10.%d.%d.%d" % (n // 65536 % 256, n // 256 % 256, n % 256),
        "DownstreamContentSize": 10 + n % 7, "DownstreamStatus": 200 if n % 4 else 404,
        "Duration": 1_000_000 + n, "RequestContentSize": 1, "RequestHost": "app.example.com",
        "RequestMethod": "GET", "RequestPath": "/" + key, "RequestProtocol": "HTTP/1.1",
        "RequestScheme": "https", "RouterName": "https-0-%s@docker" % app, "StartUTC": iso(ts),
        "request_User-Agent": "agent-" + key, "request_Referer": "https://%s.example/" % key,
    })

recap = []
for m in range(60):
    for v in range(5 * m, 5 * m + 5):
        for j in range(2 if v < 200 else 1):
            recap.append(recap_line("recap", BASE + 60 * m + (v % 5) * 10 + j + 0.25, "v%d" % v, v))
soft = [("late", 0)] + [("f%d" % i, i) for i in range(1, 46) for _ in range(i + 1)] + [("late", 0)] * 100
for idx, (key, n) in enumerate(soft):
    recap.append(recap_line("soft", BASE + 3600 + idx * 0.05, key, 1000 + n))
with gzip.GzipFile("pipeline_recap_input.jsonl.gz", "wb", mtime=0) as f:
    f.write(("\n".join(recap) + "\n").encode())
print(len(recap), "recap lines")
