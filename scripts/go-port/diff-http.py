#!/usr/bin/env python3
"""HTTP differential harness for the Sentinel Go port.

    diff-http.py run <binA> <binB> [--env-b K=V] [--sql-b DB:SQL] [--only RE] [--keep]
    diff-http.py harvest <rust-binary> [--out FILE]

`run` seeds one data directory, lets binA settle it (startup retention and
compaction passes), copies it for every binary, starts each binary on its own
port, sends every case in `cases()` to both, and compares status, content type
and body. Usage and the exemption list are in docs/go-port/notes/diff-http.md.
To get a Rust binary as a baseline, see "Get a Rust baseline binary" in
docs/go-port/oracles.md.

`harvest` regenerates diff-http-traffic-sample.json: real traffic sketch blobs
(HyperLogLog, t-digest) written by the Rust traffic pipeline from a synthetic
access log. The seed reuses them, so it never has to encode a sketch itself.
Stdlib only.
"""
import argparse
import http.client
import http.server
import json
import os
import random
import re
import shutil
import signal
import socket
import socketserver
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
from dataclasses import dataclass, field
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
SAMPLE = os.path.join(HERE, "diff-http-traffic-sample.json")
TOKEN = "diff-http-token"
SEC, MIN, HOUR, DAY = 1_000, 60_000, 3_600_000, 86_400_000

# Profiles: each runs its own A/B pair on copies of the same settled seed.
PROFILES = {
    "main": {"DEBUG": "true", "TRAFFIC_ENABLED": "true"},
    "plain": {"DEBUG": "false", "TRAFFIC_ENABLED": "false"},
}


# --------------------------------------------------------------------------
# Fake Docker Engine: fixed containers so /api/push-payload is deterministic.
# --------------------------------------------------------------------------

def _cid(c):
    return c * 64


DOCKER_CONTAINERS = [
    {"Id": _cid("a"), "Names": ["/coolify-proxy"], "Image": "traefik:v3.1", "State": "running",
     "Status": "Up 2 hours", "Created": 1760000000,
     "Labels": {"coolify.managed": "true", "coolify.name": "coolify-proxy", "traefik.enable": "true"}},
    {"Id": _cid("b"), "Names": ["/app-jc4wsgs"], "Image": "ghcr.io/example/app:1.2.3", "State": "running",
     "Status": "Up 5 minutes (healthy)", "Created": 1760000100,
     "Labels": {"coolify.applicationId": "7", "coolify.name": "app-jc4wsgs", "coolify.type": "application"}},
    {"Id": _cid("c"), "Names": ["/worker-old", "/alias"], "Image": "busybox", "State": "exited",
     "Status": "Exited (1) 3 days ago", "Created": 1760000200, "Labels": {}},
    # Inspect answers 404: counts as an inspection failure in the snapshot.
    {"Id": _cid("d"), "Names": ["/vanishing"], "Image": "alpine", "State": "running",
     "Status": "Up 1 second", "Created": 1760000300, "Labels": {"x": "y"}},
    # No name: the payload falls back to the first 12 characters of the id.
    {"Id": _cid("e"), "Names": [], "Image": "scratch", "State": "created",
     "Status": "Created", "Created": 1760000400},
]
DOCKER_INSPECT = {
    _cid("a"): {"RestartCount": 0, "State": {"Status": "running", "Health": {"Status": "healthy"}}},
    _cid("b"): {"RestartCount": 2, "State": {"Status": "running", "Health": {"Status": "starting"}}},
    _cid("c"): {"RestartCount": 5, "State": {"Status": "exited"}},
    _cid("e"): {"RestartCount": -1, "State": {"Status": "created", "Health": {"Status": ""}}},
}


class _DockerHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    unknown = []

    def log_message(self, *args):
        pass

    def _send(self, status, body, ctype="application/json"):
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Api-Version", "1.47")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        path = re.sub(r"^/v[0-9.]+", "", urllib.parse.urlsplit(self.path).path)
        if path == "/_ping":
            return self._send(200, b"OK", "text/plain")
        if path == "/version":
            return self._send(200, {"Version": "27.0.0", "ApiVersion": "1.47", "MinAPIVersion": "1.24"})
        if path == "/containers/json":
            return self._send(200, DOCKER_CONTAINERS)
        m = re.fullmatch(r"/containers/([^/]+)/json", path)
        if m and m.group(1) in DOCKER_INSPECT:
            return self._send(200, {"Id": m.group(1), **DOCKER_INSPECT[m.group(1)]})
        if not m:
            _DockerHandler.unknown.append(self.path)
        return self._send(404, {"message": f"No such container: {m.group(1) if m else path}"})


class _UnixServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True


def start_fake_docker(sock_path):
    server = _UnixServer(sock_path, _DockerHandler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


# --------------------------------------------------------------------------
# Sentinel processes
# --------------------------------------------------------------------------

def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def sentinel_env(data_dir, port, docker_sock, profile, extra=()):
    env = {k: os.environ[k] for k in ("PATH", "HOME", "LANG") if k in os.environ}
    env.update(
        TOKEN=TOKEN, PORT=str(port), BIND_ADDRESS="127.0.0.1", DATA_DIR=data_dir,
        PUSH_ENABLED="false", COLLECTOR_ENABLED="false", STORAGE_ENABLED="false",
        CONTROL_PLANE_ENABLED="false", LOG_ARCHIVE_ENABLED="false", GEOIP_ENABLED="false",
        # Never created, so the traffic service waits and ingests nothing.
        TRAFFIC_ACCESS_LOG_PATH=os.path.join(data_dir, "no-access.log"),
        DOCKER_HOST="unix://" + docker_sock, TZ="UTC",
    )
    env.update(PROFILES[profile])
    for kv in extra:
        k, _, v = kv.partition("=")
        env[k] = v
    return env


class Sentinel:
    def __init__(self, label, binary, env, log_path):
        self.label, self.port = label, int(env["PORT"])
        self.log_path = log_path
        self.log = open(log_path, "wb")
        self.proc = subprocess.Popen([binary], env=env, cwd=env["DATA_DIR"],
                                     stdout=self.log, stderr=subprocess.STDOUT)

    def wait_ready(self, token, timeout=60):
        # /api/push-status needs the full router (the startup router answers
        # 503) and no database, so a 200 or 401 there means "serving".
        deadline = time.time() + timeout
        while time.time() < deadline:
            if self.proc.poll() is not None:
                break
            try:
                status, _, _ = http_get(self.port, "GET", "/api/push-status", {"Authorization": f"Bearer {token}"})
                if status in (200, 401):
                    return
            except OSError:
                pass
            time.sleep(0.1)
        self.stop()
        tail = open(self.log_path, "rb").read()[-3000:].decode(errors="replace")
        sys.exit(f"{self.label}: not ready (exit={self.proc.returncode}). Log tail:\n{tail}")

    def stop(self):
        if self.proc.poll() is None:
            self.proc.send_signal(signal.SIGTERM)
            try:
                self.proc.wait(timeout=15)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
        self.log.close()


def http_get(port, method, url, headers):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=60)
    try:
        conn.request(method, url, headers=headers)
        r = conn.getresponse()
        return r.status, r.getheader("Content-Type"), r.read()
    finally:
        conn.close()


def checkpoint_all(data_dir):
    for name in os.listdir(data_dir):
        if name.endswith(".sqlite"):
            c = sqlite3.connect(os.path.join(data_dir, name))
            c.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            c.close()


# --------------------------------------------------------------------------
# Seed
# --------------------------------------------------------------------------

def iso(ms):
    return datetime.fromtimestamp(ms / 1000, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


CONTAINERS = ["coolify-proxy", "app-jc4wsgs", "postgres db"]  # with metric series
STATUS_ONLY = "worker-old"  # container_status row, no metrics
MOUNTS = ["/", "/data", "/var/lib/docker"]


def recent_times(anchor, step):
    """Last 3h at `step`, minus a gap at [anchor-70m, anchor-50m). The gap keeps
    the push payload's trailing 1h window stable for 10 minutes after seeding."""
    return [t for t in range(anchor - 3 * HOUR, anchor, step) if not anchor - 70 * MIN <= t < anchor - 50 * MIN]


def aged_times(anchor, step):
    """Already-downsampled history (one row per minute or coarser), 3d..25h ago."""
    start = anchor - 3 * DAY
    return list(range(start - start % step, anchor - 25 * HOUR, step))


# Values that exercise float formatting: {:.2} rounding ties, shortest-repr
# JSON floats, exponents. Planted at fixed rows of the recent series.
EDGE_PERCENT = [0.0, 100.0, 0.125, 2.675, 0.005, 1.005, 33.333333333333336, 99.995, 1e-7]
EDGE_RATE = [0.0, 1e-7, 1.5e21, 123456789.125, 0.1 + 0.2]


def seed_metrics(db, anchor):
    rng = random.Random(1)
    c = sqlite3.connect(db)
    host_times = aged_times(anchor, MIN) + recent_times(anchor, 5 * SEC)
    edge_at = {host_times[-(i * 97 + 13)]: i for i in range(len(EDGE_PERCENT))}

    cpu, mem, net, load = [], [], [], []
    total = 16_777_216_000
    for t in host_times:
        e = edge_at.get(t)
        cpu.append((t, EDGE_PERCENT[e] if e is not None else round(rng.uniform(0, 100), rng.choice([1, 3, 9]))))
        avail = rng.randrange(total // 4, total)
        used = total - avail
        mem.append((t, total, avail, used, EDGE_PERCENT[e] if e is not None else used / total * 100, avail - rng.randrange(0, 10**9)))
        rate = EDGE_RATE[e % len(EDGE_RATE)] if e is not None else rng.uniform(0, 5e6)
        net.append((t, rate, rng.uniform(0, 5e6)))
        load.append((t, round(rng.uniform(0, 8), 2), round(rng.uniform(0, 6), 2), round(rng.uniform(0, 4), 2)))
    c.executemany("INSERT INTO cpu_usage VALUES (?,?)", cpu)
    c.executemany("INSERT INTO memory_usage VALUES (?,?,?,?,?,?)", mem)
    c.executemany("INSERT INTO network_usage VALUES (?,?,?)", net)
    c.executemany("INSERT INTO load_average VALUES (?,?,?,?)", load)

    disk = []
    for t in aged_times(anchor, HOUR) + recent_times(anchor, 5 * MIN):
        for i, m in enumerate(MOUNTS):
            tot = [250, 1000, 500][i] * 10**9
            used = rng.randrange(tot // 10, tot)
            disk.append((t, m, tot, used, tot - used, used / tot * 100))
    c.executemany("INSERT INTO disk_usage VALUES (?,?,?,?,?,?)", disk)

    c.execute("INSERT OR REPLACE INTO host_status VALUES (0, 987654, 2147483648, 1073741824, 1073741824, 50.0, ?)",
              (anchor - 5 * SEC,))
    status = [("coolify-proxy", "running", "healthy", 0), ("app-jc4wsgs", "running", "starting", 2),
              ("postgres db", "running", "unhealthy", 1), (STATUS_ONLY, "exited", "none", 7)]
    c.executemany("INSERT INTO container_status VALUES (?,?,?,?,?)",
                  [(n, s, h, r, anchor - 10 * SEC) for n, s, h, r in status])

    ccpu, cmem, cnet, cdisk = [], [], [], []
    ctimes = aged_times(anchor, 5 * MIN) + recent_times(anchor, 10 * SEC)
    for name in CONTAINERS:
        for t in ctimes:
            ccpu.append((t, name, round(rng.uniform(0, 400), rng.choice([2, 8]))))
            limit = 2 * 1024**3
            used = rng.randrange(10**7, limit)
            cmem.append((t, name, limit, limit - used, used, used / limit * 100, limit - used))
            cnet.append((t, name, rng.uniform(0, 1e6), rng.uniform(0, 1e6)))
        for t in aged_times(anchor, HOUR) + recent_times(anchor, 15 * MIN):
            cdisk.append((t, name, rng.randrange(0, 10**9), rng.randrange(0, 10**10)))
    c.executemany("INSERT INTO container_cpu_usage (time, container_id, percent) VALUES (?,?,?)", ccpu)
    c.executemany("INSERT INTO container_memory_usage (time, container_id, total, available, used, used_percent, free) "
                  "VALUES (?,?,?,?,?,?,?)", cmem)
    c.executemany("INSERT INTO container_network_usage (time, container_id, rx_bytes_per_sec, tx_bytes_per_sec) "
                  "VALUES (?,?,?,?)", cnet)
    c.executemany("INSERT INTO container_disk_usage (time, container_id, writable_layer, volumes_total) "
                  "VALUES (?,?,?,?)", cdisk)
    c.commit()
    c.close()


CITY_ROWS = [("HU|Budapest|Budapest", 47.4979, 19.0402), ("DE|Hesse|Frankfurt am Main", 50.1109, 8.6821),
             ("US|Virginia|Ashburn", 39.0438, -77.4874), ("JP|Tokyo|Tokyo", None, None)]


def seed_traffic(db, anchor, sample):
    hour0, day0 = anchor - anchor % HOUR, anchor - anchor % DAY
    m1 = [anchor - k * MIN for k in (1, 2, 3, 5, 8, 13, 21, 34, 55, 89, 144, 170)]
    h1 = [hour0 - h * HOUR for h in (4, 6, 9, 12, 20, 30, 47, 60, 90, 130, 160)]
    d1 = [day0 - d * DAY for d in (8, 9, 12, 15, 20, 29, 31, 45, 60)]
    apps = sorted({r["app"] for r in sample["stats"]})
    c = sqlite3.connect(db)
    for tier, buckets in (("1m", m1), ("1h", h1), ("1d", d1)):
        for i, bucket in enumerate(buckets):
            f = 1 + i % 5
            keep = {a for a in apps if a == "jc4wsgs" or (i + len(a)) % 4}
            for r in sample["stats"]:
                if r["app"] in keep:
                    c.execute(f"INSERT INTO traffic_stats_{tier} VALUES (?,?,?,?,?,?,?,?,?,?,?,?)", (
                        bucket, r["app"], r["host"], r["requests"] * f, r["bytes_in"] * f, r["bytes_out"] * f,
                        r["s2xx"] * f, r["s3xx"] * f, r["s4xx"] * f, r["s5xx"] * f,
                        bytes.fromhex(r["latency_tdigest"]), bytes.fromhex(r["uniques_hll"])))
            for r in sample["paths"]:
                if r["app"] in keep:
                    c.execute(f"INSERT INTO traffic_paths_{tier} (bucket, app, path, requests, bytes_out, s4xx, s5xx, "
                              "latency_tdigest) VALUES (?,?,?,?,?,?,?,?)", (
                                  bucket, r["app"], r["path"], r["requests"] * f, r["bytes_out"] * f,
                                  r["s4xx"] * f, r["s5xx"] * f, bytes.fromhex(r["latency_tdigest"])))
            rows = [(r["app"], r["dimension"], r["value"], r["requests"], r["bytes_out"]) for r in sample["breakdown"]]
            rows += [("jc4wsgs", "city", v, 3 + j * 2, 1000 * (j + 1)) for j, (v, _, _) in enumerate(CITY_ROWS)]
            for app, dim, value, req, out in rows:
                if app in keep:
                    c.execute(f"INSERT INTO traffic_breakdown_{tier} VALUES (?,?,?,?,?,?)",
                              (bucket, app, dim, value, req * f, out * f))
    c.executemany("INSERT INTO traffic_city_coords VALUES (?,?,?)", [r for r in CITY_ROWS if r[1] is not None])
    c.commit()
    c.close()


def build_seed(bin_a, work, docker_sock):
    """Schema from binA, rows from this script, then one binA settle run so
    the startup retention/compaction passes have nothing left to change."""
    seed = os.path.join(work, "seed")
    os.makedirs(seed)
    for phase in ("schema", "settle"):
        port = free_port()
        s = Sentinel(f"binA {phase}", bin_a, sentinel_env(seed, port, docker_sock, "main"),
                     os.path.join(work, f"{phase}.log"))
        s.wait_ready(TOKEN)
        if phase == "settle":
            time.sleep(3)  # startup passes run on spawn_blocking right after start
        s.stop()
        if phase == "schema":
            anchor = int(time.time() * 1000) // MIN * MIN
            checkpoint_all(seed)
            seed_metrics(os.path.join(seed, "metrics.sqlite"), anchor)
            with open(SAMPLE) as fh:
                seed_traffic(os.path.join(seed, "analytics.sqlite"), anchor, json.load(fh))
    checkpoint_all(seed)
    for name in os.listdir(seed):
        if not name.endswith(".sqlite"):
            p = os.path.join(seed, name)
            shutil.rmtree(p) if os.path.isdir(p) else os.remove(p)
    return seed, anchor


# --------------------------------------------------------------------------
# Cases
# --------------------------------------------------------------------------

@dataclass
class Case:
    name: str
    route: str  # openapi path template; "" marks an off-contract probe
    url: str
    auth: str = "ok"  # ok | none | wrong | lower | bare | double
    method: str = "GET"
    profile: str = "main"
    ignore: tuple = ()  # JSON paths whose value is time/host dependent
    unordered: tuple = ()  # (list path, key): order is not part of the contract
    now_relative: bool = False  # depends on wall-clock bucket alignment; one retry
    raw_exempt: str = ""  # why raw bytes may differ even when the JSON matches


AUTH_HEADERS = {
    "ok": {"Authorization": f"Bearer {TOKEN}"},
    "none": {},
    "wrong": {"Authorization": "Bearer not-the-token"},
    "lower": {"Authorization": f"bearer {TOKEN}"},
    "bare": {"Authorization": TOKEN},
    "double": {"Authorization": f"Bearer  {TOKEN}"},
}

# Inherently time/host dependent fields. Everything not listed is compared.
LIVE_CPU = ("time", "percent")  # sysinfo sample taken at request time
LIVE_MEMORY = ("time", "available", "used", "usedPercent", "free")  # /proc/meminfo, refreshed every 500ms
LIVE_STATS = ("memory_usage.available", "memory_usage.used", "memory_usage.usedPercent", "memory_usage.free")
PUSH_IGNORE = ("payload.containers[*].time",)  # wall-clock instant of the push cycle
PUSH_UNORDERED = (("payload.containers", "id"),)  # inspections complete concurrently
PUSH_RAW = "labels is a Rust HashMap (random key order) and containers arrive in completion order"

DIMENSIONS = ["status", "method", "country", "city", "referer", "browser", "os", "device",
              "protocol", "scheme", "tls", "cache", "bot", "agent", "ip", "useragent"]


def q(**kw):
    return "?" + urllib.parse.urlencode(kw) if kw else ""


def cases(anchor):
    out = []
    add = lambda *a, **kw: out.append(Case(*a, **kw))
    r_all = dict(**{"from": iso(anchor - 4 * DAY)}, to=iso(anchor))
    r_recent = dict(**{"from": iso(anchor - 90 * MIN)}, to=iso(anchor - 30 * MIN))
    r_empty = dict(**{"from": iso(anchor - 30 * DAY)}, to=iso(anchor - 20 * DAY))
    r_inverted = dict(**{"from": iso(anchor)}, to=iso(anchor - DAY))

    def history_cases(label, route, url):
        add(f"{label} all", route, url + q(**r_all))
        add(f"{label} recent bucket=60000", route, url + q(**r_recent, bucket_ms=60000))
        add(f"{label} all bucket=3600000", route, url + q(**r_all, bucket_ms=3600000))
        add(f"{label} recent bucket=7 (odd)", route, url + q(**r_recent, bucket_ms=7))
        add(f"{label} no params", route, url)
        add(f"{label} empty range", route, url + q(**r_empty))
        add(f"{label} inverted range", route, url + q(**r_inverted))
        add(f"{label} empty bucket_ms", route, url + q(**r_recent, bucket_ms=""))
        add(f"{label} empty from", route, url + q(**{"from": ""}, to=r_recent["to"]))
        add(f"{label} bad from", route, url + q(**{"from": "yesterday"}))
        add(f"{label} bad to (offset)", route, url + q(to="2026-01-01T00:00:00+00:00"))
        add(f"{label} bad to (date only)", route, url + q(to="2026-01-01"))
        add(f"{label} bucket_ms=0", route, url + q(bucket_ms=0))
        add(f"{label} bucket_ms=-5", route, url + q(bucket_ms=-5))
        add(f"{label} bucket_ms=abc", route, url + q(bucket_ms="abc"))
        add(f"{label} bucket_ms overflow", route, url + q(bucket_ms="99999999999999999999"))

    # Core and host metrics
    for auth in ("ok", "none", "wrong"):
        add(f"health auth={auth}", "/api/health", "/api/health", auth=auth)
        add(f"version auth={auth}", "/api/version", "/api/version", auth=auth)
    add("cpu current", "/api/cpu/current", "/api/cpu/current", ignore=LIVE_CPU)
    add("memory current", "/api/memory/current", "/api/memory/current", ignore=LIVE_MEMORY)
    for r in ("disk", "load", "network"):
        add(f"{r} current", f"/api/{r}/current", f"/api/{r}/current")
    for r in ("cpu", "memory", "network", "load", "disk"):
        history_cases(f"{r} history", f"/api/{r}/history", f"/api/{r}/history")
    dh = "/api/disk/history"
    add("disk history mount=/", dh, dh + q(**r_all, mount="/"))
    add("disk history mount list+dup", dh, dh + q(**r_recent, mount="/data,/,/data", bucket_ms=600000))
    add("disk history mount unknown", dh, dh + q(**r_all, mount="/nope"))
    add("disk history mount empty items", dh, dh + q(**r_recent, mount=",,"))
    add("disk history 1000 mounts", dh, dh + q(mount=",".join(f"/m{i}" for i in range(1000))))
    add("disk history 1001 mounts", dh, dh + q(mount=",".join(f"/m{i}" for i in range(1001))))
    add("summary", "/api/summary", "/api/summary")
    add("containers current", "/api/containers/current", "/api/containers/current")
    add("stats", "/api/stats", "/api/stats", ignore=LIVE_STATS)
    add("push-status", "/api/push-status", "/api/push-status")
    add("push-payload", "/api/push-payload", "/api/push-payload",
        ignore=PUSH_IGNORE, unordered=PUSH_UNORDERED, raw_exempt=PUSH_RAW)

    # Containers
    for cname in CONTAINERS + [STATUS_ONLY, "missing"]:
        enc = urllib.parse.quote(cname, safe="")
        for kind in ("cpu", "memory", "network", "disk"):
            route = f"/api/container/{{containerId}}/{kind}/history"
            url = f"/api/container/{enc}/{kind}/history"
            add(f"container {cname} {kind} history all", route, url + q(**r_all))
            if cname == CONTAINERS[0]:
                history_cases(f"container {kind} history", route, url)
        add(f"container {cname} disk current", "/api/container/{containerId}/disk/current",
            f"/api/container/{enc}/disk/current")
    add("container plus-encoded name", "/api/container/{containerId}/cpu/history",
        "/api/container/postgres+db/cpu/history" + q(**r_recent))

    # Traffic
    t_all = dict(**{"from": iso(anchor - 70 * DAY)}, to=iso(anchor))
    t_recent = dict(**{"from": iso(anchor - 3 * HOUR)}, to=iso(anchor))
    t_mid = dict(**{"from": iso(anchor - 10 * DAY)}, to=iso(anchor - 2 * DAY))
    add("traffic apps", "/api/traffic/apps", "/api/traffic/apps")
    add("traffic attribution", "/api/traffic/attribution", "/api/traffic/attribution")
    scopes = [("server", "/api/traffic", "/api/traffic")]
    for uuid in ("jc4wsgs", "rs1abc", "unknown0"):
        scopes.append((f"app {uuid}", "/api/app/{uuid}/traffic", f"/api/app/{uuid}/traffic"))
        scopes.append((f"resource {uuid}", "/api/resource/{uuid}/traffic", f"/api/resource/{uuid}/traffic"))
    for label, tmpl, base in scopes:
        main_scope = label in ("server", "app jc4wsgs", "resource rs1abc")
        add(f"{label} overview all", f"{tmpl}/overview", f"{base}/overview" + q(**t_all))
        add(f"{label} paths all", f"{tmpl}/paths", f"{base}/paths" + q(**t_all))
        for rng in ("24h", "7d", "30d"):
            add(f"{label} series {rng}", f"{tmpl}/series", f"{base}/series" + q(range=rng), now_relative=True)
        add(f"{label} dashboard", f"{tmpl}/dashboard", f"{base}/dashboard" + q(**t_all), now_relative=True)
        add(f"{label} breakdown status", f"{tmpl}/breakdown/{{dimension}}", f"{base}/breakdown/status" + q(**t_all))
        if not main_scope:
            continue
        add(f"{label} overview recent", f"{tmpl}/overview", f"{base}/overview" + q(**t_recent))
        add(f"{label} overview mid", f"{tmpl}/overview", f"{base}/overview" + q(**t_mid))
        add(f"{label} overview no params", f"{tmpl}/overview", f"{base}/overview")
        add(f"{label} overview bad from", f"{tmpl}/overview", f"{base}/overview" + q(**{"from": "x"}))
        add(f"{label} paths limit=3", f"{tmpl}/paths", f"{base}/paths" + q(**t_all, limit=3))
        add(f"{label} paths limit=5000 (clamped)", f"{tmpl}/paths", f"{base}/paths" + q(**t_recent, limit=5000))
        add(f"{label} paths limit=0", f"{tmpl}/paths", f"{base}/paths" + q(limit=0))
        add(f"{label} paths limit=abc", f"{tmpl}/paths", f"{base}/paths" + q(limit="abc"))
        add(f"{label} paths bad to", f"{tmpl}/paths", f"{base}/paths" + q(to="2026-13-01T00:00:00Z"))
        add(f"{label} series default range", f"{tmpl}/series", f"{base}/series", now_relative=True)
        add(f"{label} series range=1y", f"{tmpl}/series", f"{base}/series" + q(range="1y"))
        for dim in DIMENSIONS + ["bogus"]:
            add(f"{label} breakdown {dim}", f"{tmpl}/breakdown/{{dimension}}", f"{base}/breakdown/{dim}" + q(**t_all))
        add(f"{label} breakdown ip limit=2", f"{tmpl}/breakdown/{{dimension}}",
            f"{base}/breakdown/ip" + q(**t_mid, limit=2))
        add(f"{label} breakdown limit=-1", f"{tmpl}/breakdown/{{dimension}}", f"{base}/breakdown/os" + q(limit=-1))
        add(f"{label} dashboard limits", f"{tmpl}/dashboard", f"{base}/dashboard" + q(
            **t_recent, range="7d", paths_limit=2, breakdown_limit=1, apps_limit=1), now_relative=True)
        add(f"{label} dashboard no params", f"{tmpl}/dashboard", f"{base}/dashboard", now_relative=True)
        add(f"{label} dashboard range=bad", f"{tmpl}/dashboard", f"{base}/dashboard" + q(range="2h"))
        add(f"{label} dashboard paths_limit=0", f"{tmpl}/dashboard", f"{base}/dashboard" + q(paths_limit=0))
        add(f"{label} dashboard apps_limit=0", f"{tmpl}/dashboard", f"{base}/dashboard" + q(apps_limit=0))
    add("resource rs1abc- (dash only)", "/api/resource/{uuid}/traffic/overview",
        "/api/resource/rs1abc-/traffic/overview" + q(**t_all))

    # Auth on protected routes
    for auth in ("none", "wrong", "lower", "bare", "double"):
        add(f"auth={auth} cpu history", "/api/cpu/history", "/api/cpu/history" + q(**r_recent), auth=auth)
        add(f"auth={auth} traffic overview", "/api/traffic/overview", "/api/traffic/overview", auth=auth)
        add(f"auth={auth} push-payload", "/api/push-payload", "/api/push-payload", auth=auth)
    add("auth=none stats", "/api/stats", "/api/stats", auth="none")
    add("auth=none unknown path", "", "/api/nope", auth="none")

    # Off-contract probes: routing behavior a client can see
    add("unknown path", "", "/api/nope")
    add("trailing slash", "", "/api/cpu/current/")
    add("POST health", "", "/api/health", method="POST")
    add("POST cpu history", "", "/api/cpu/history", method="POST")
    add("DELETE summary", "", "/api/summary", method="DELETE")
    add("non-api path", "", "/")

    # DEBUG=false, TRAFFIC_ENABLED=false
    for c in [
        Case("plain stats (debug off)", "/api/stats", "/api/stats"),
        Case("plain cpu history", "/api/cpu/history", "/api/cpu/history" + q(**r_recent)),
        Case("plain disk current", "/api/disk/current", "/api/disk/current"),
        Case("plain summary", "/api/summary", "/api/summary"),
        Case("plain container memory history", "/api/container/{containerId}/memory/history",
             "/api/container/app-jc4wsgs/memory/history" + q(**r_recent)),
        Case("plain traffic apps (disabled)", "/api/traffic/apps", "/api/traffic/apps"),
        Case("plain traffic attribution (disabled)", "/api/traffic/attribution", "/api/traffic/attribution"),
        Case("plain traffic overview (disabled)", "/api/traffic/overview", "/api/traffic/overview"),
        Case("plain traffic series bad range (disabled)", "/api/traffic/series", "/api/traffic/series?range=1y"),
        Case("plain app breakdown (disabled)", "/api/app/{uuid}/traffic/breakdown/{dimension}",
             "/api/app/jc4wsgs/traffic/breakdown/os"),
        Case("plain resource dashboard (disabled)", "/api/resource/{uuid}/traffic/dashboard",
             "/api/resource/rs1abc/traffic/dashboard"),
        Case("plain push-payload", "/api/push-payload", "/api/push-payload",
             ignore=PUSH_IGNORE, unordered=PUSH_UNORDERED, raw_exempt=PUSH_RAW),
    ]:
        c.profile = "plain"
        out.append(c)
    return out


# --------------------------------------------------------------------------
# Comparison
# --------------------------------------------------------------------------

def jtype(v):
    if isinstance(v, bool):
        return "bool"
    return {int: "int", float: "float", str: "str", type(None): "null", list: "list", dict: "dict"}[type(v)]


def _walk(doc, parts, fn):
    """Applies fn(container, key) at every match of a dotted path with [*]."""
    if not parts:
        return
    head, rest = parts[0], parts[1:]
    star = head.endswith("[*]")
    key = head[:-3] if star else head
    if not isinstance(doc, dict) or key not in doc:
        return
    if star:
        if isinstance(doc[key], list):
            for item in doc[key]:
                _walk(item, rest, fn) if rest else None
        return
    if rest:
        _walk(doc[key], rest, fn)
    else:
        fn(doc, key)


def normalize(doc, case):
    """Masks ignored fields and sorts unordered lists. Returns the ignore paths
    that matched nothing, so a misspelled path cannot silently skip a check."""
    hits = {}

    def mask(container, key):
        # Keep the type, and for strings the shape (digit runs collapsed), so a
        # Go port that changes a timestamp's format still fails.
        v = container[key]
        hits[path] = True
        container[key] = f"<ignored {jtype(v)}{' ' + re.sub(r'[0-9]+', 'N', v) if isinstance(v, str) else ''}>"
    for path in case.ignore:
        _walk(doc, path.split("."), mask)
    for path, sort_key in case.unordered:
        def sort(container, key):
            if isinstance(container[key], list):
                container[key].sort(key=lambda item: json.dumps(item.get(sort_key) if isinstance(item, dict) else item))
        _walk(doc, path.split("."), sort)
    return [p for p in case.ignore if p not in hits]


def first_diff(a, b, path="$"):
    """Strict structural diff: 1 and 1.0 differ, as do key sets and list lengths."""
    if jtype(a) != jtype(b):
        return f"{path}: type {jtype(a)} vs {jtype(b)} ({short(a)} vs {short(b)})"
    if isinstance(a, dict):
        if a.keys() != b.keys():
            return f"{path}: keys only in A {sorted(a.keys() - b.keys())}, only in B {sorted(b.keys() - a.keys())}"
        for k in a:
            d = first_diff(a[k], b[k], f"{path}.{k}")
            if d:
                return d
        return None
    if isinstance(a, list):
        if len(a) != len(b):
            return f"{path}: length {len(a)} vs {len(b)}"
        for i, (x, y) in enumerate(zip(a, b)):
            d = first_diff(x, y, f"{path}[{i}]")
            if d:
                return d
        return None
    return None if a == b else f"{path}: {short(a)} vs {short(b)}"


def short(v, n=120):
    s = json.dumps(v) if not isinstance(v, (bytes, str)) else repr(v)
    return s if len(s) <= n else s[:n] + "..."


def parse_json(body):
    try:
        return True, json.loads(body)
    except ValueError:
        return False, None


@dataclass
class Result:
    case: Case
    status: tuple
    ctype: tuple
    json_col: str
    raw_col: str
    detail: list = field(default_factory=list)
    retried: bool = False

    @property
    def ok(self):
        return not self.detail


def compare(case, ra, rb):
    (sa, ca, ba), (sb, cb, bb) = ra, rb
    detail = []
    if sa != sb:
        detail.append(f"status {sa} vs {sb}")
    if ca != cb:
        detail.append(f"content-type {ca!r} vs {cb!r}")
    oka, ja = parse_json(ba)
    okb, jb = parse_json(bb)
    if oka and okb:
        unmatched = normalize(ja, case)
        normalize(jb, case)
        if unmatched and sa == 200:
            detail.append(f"harness: ignore paths matched nothing in A: {unmatched}")
        d = first_diff(ja, jb)
        json_col = "same" if d is None else "DIFF"
        if d:
            detail.append(f"json {d}")
    elif oka != okb:
        json_col = "DIFF"
        detail.append(f"json: A {'parses' if oka else 'is not JSON'}, B {'parses' if okb else 'is not JSON'}")
    else:
        json_col = "n/a"
    if ba == bb:
        raw_col = "same"
    elif case.raw_exempt or case.ignore:
        raw_col = "masked"  # differs only in listed fields, checked structurally
    else:
        raw_col = "DIFF"
        detail.append(f"raw A={short(ba)} B={short(bb)}")
    return Result(case, (sa, sb), (ca, cb), json_col, raw_col, detail)


# --------------------------------------------------------------------------
# run
# --------------------------------------------------------------------------

def openapi_routes(path):
    with open(path) as fh:
        doc = json.load(fh)
    return {(m.upper(), p) for p, ops in doc["paths"].items() for m in ops}


def slug(name):
    return re.sub(r"[^A-Za-z0-9._-]+", "_", name)[:120]


def cmd_run(args):
    for b in (args.bin_a, args.bin_b):
        if not os.access(b, os.X_OK):
            sys.exit(f"not an executable: {b}")
    bin_a, bin_b = os.path.abspath(args.bin_a), os.path.abspath(args.bin_b)
    work = tempfile.mkdtemp(prefix="diff-http-")
    sock = os.path.join(work, "docker.sock")
    docker = start_fake_docker(sock)
    print(f"workdir: {work}")
    print(f"A: {bin_a}\nB: {bin_b}")

    seed, anchor = build_seed(bin_a, work, sock)
    print(f"seed anchor: {iso(anchor)} ({anchor})")
    all_cases = cases(anchor)
    if args.only:
        all_cases = [c for c in all_cases if re.search(args.only, c.name)]

    results = []
    for profile in PROFILES:
        pcases = [c for c in all_cases if c.profile == profile]
        if not pcases:
            continue
        procs = {}
        for side, binary, extra_env in (("A", bin_a, args.env_a), ("B", bin_b, args.env_b)):
            d = os.path.join(work, f"{profile}-{side}")
            shutil.copytree(seed, d)
            if side == "B":
                for spec in args.sql_b:
                    db, _, sql = spec.partition(":")
                    c = sqlite3.connect(os.path.join(d, f"{db}.sqlite"))
                    c.executescript(sql)
                    c.close()
            procs[side] = Sentinel(f"{profile}-{side}", binary,
                                   sentinel_env(d, free_port(), sock, profile, extra_env),
                                   os.path.join(work, f"{profile}-{side}.log"))
        try:
            for p in procs.values():
                p.wait_ready(TOKEN)
            time.sleep(2)  # let the (now no-op) startup passes finish
            for case in pcases:
                headers = AUTH_HEADERS[case.auth]
                ra = http_get(procs["A"].port, case.method, case.url, headers)
                rb = http_get(procs["B"].port, case.method, case.url, headers)
                res = compare(case, ra, rb)
                if not res.ok and case.now_relative:
                    ra = http_get(procs["A"].port, case.method, case.url, headers)
                    rb = http_get(procs["B"].port, case.method, case.url, headers)
                    res = compare(case, ra, rb)
                    res.retried = True
                results.append(res)
                base = os.path.join(work, "responses", profile, slug(case.name))
                os.makedirs(os.path.dirname(base), exist_ok=True)
                for side, r in (("A", ra), ("B", rb)):
                    with open(f"{base}.{side}", "wb") as fh:
                        fh.write(f"{r[0]} {r[1]}\n".encode() + r[2])
        finally:
            for p in procs.values():
                p.stop()
    docker.shutdown()

    report(results, args, work)


def report(results, args, work):
    w = max(len(r.case.name) for r in results)
    print(f"\n{'RESULT':6}  {'PROFILE':7}  {'STATUS':9}  {'JSON':4}  {'RAW':6}  CASE")
    for r in results:
        status = f"{r.status[0]}" if r.status[0] == r.status[1] else f"{r.status[0]}/{r.status[1]}"
        tag = "PASS" if r.ok else "FAIL"
        note = " (retried)" if r.retried else ""
        print(f"{tag:6}  {r.case.profile:7}  {status:9}  {r.json_col:4}  {r.raw_col:6}  {r.case.name:{w}}{note}")
        for d in r.detail:
            print(f"        {d}")

    spec = openapi_routes(args.openapi)
    exercised = {(r.case.method, r.case.route) for r in results
                 if r.case.route and r.case.auth == "ok" and r.status[0] == 200}
    unknown = {(r.case.method, r.case.route) for r in results if r.case.route} - spec
    missing = sorted(spec - exercised)
    fails = [r for r in results if not r.ok]
    print(f"\ncases: {len(results)}  pass: {len(results) - len(fails)}  fail: {len(fails)}")
    print(f"openapi routes exercised with a 200 from A: {len(spec & exercised)}/{len(spec)}")
    for m, p in missing:
        print(f"  not exercised: {m} {p}")
    for m, p in sorted(unknown):
        print(f"  case names a route not in openapi.json: {m} {p}")
    if _DockerHandler.unknown:
        print(f"fake docker got unhandled requests: {sorted(set(_DockerHandler.unknown))}")

    coverage_ok = (not missing and not unknown) or bool(args.only)
    if args.only:
        print("coverage gate skipped (--only)")
    if fails or not coverage_ok:
        print(f"responses and logs kept in {work}")
        sys.exit(1)
    if args.keep:
        print(f"responses and logs kept in {work}")
    else:
        shutil.rmtree(work, ignore_errors=True)
    print("ALL PASS")


# --------------------------------------------------------------------------
# harvest
# --------------------------------------------------------------------------

UAS = ["Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0 Safari/537.36",
       "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0",
       "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1",
       "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; GPTBot/1.2; +https://openai.com/gptbot)",
       "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; ClaudeBot/1.0; +claudebot@anthropic.com)",
       "curl/8.5.0", None]
REFERERS = ["https://www.google.com/", "https://news.ycombinator.com/item?id=1", "https://app.example.com/a", None]
HARVEST_APPS = [  # (router uuid, host, lines, distinct IPs, distinct paths)
    ("jc4wsgs", "app.example.com", 700, 40, 60),
    ("rs1abc", "rs.example.com", 80, 12, 6),
    ("rs1abc-web", "web.rs.example.com", 120, 20, 8),
    ("rs1abc-pr-2", "pr-2.rs.example.com", 30, 4, 3),
    ("rs1abcx", "x.example.com", 25, 3, 2),
]


def harvest_lines(now_iso):
    rng = random.Random(7)
    lines = []
    for app, host, n, n_ips, n_paths in HARVEST_APPS:
        paths = [f"/p{i}" for i in range(n_paths)]
        for i in range(n):
            ip = f"198.51.{len(app)}.{rng.randrange(n_ips) + 1}"
            status = rng.choice([200, 200, 200, 200, 201, 204, 301, 304, 404, 404, 500, 502])
            scheme = rng.choice(["https", "https", "http"])
            line = {
                "ClientHost": ip, "DownstreamStatus": status, "Duration": rng.randrange(200_000, 900_000_000),
                "RequestContentSize": rng.choice([0, 0, 128, 4096]),
                "DownstreamContentSize": rng.randrange(0, 200_000), "RequestHost": host,
                "RequestMethod": rng.choice(["GET", "GET", "GET", "POST", "PUT", "DELETE", "HEAD"]),
                # Zipf-ish so the top-N cut and the __other__ row are stable.
                "RequestPath": paths[min(int(rng.paretovariate(1.2)) - 1, n_paths - 1)] + rng.choice(["", "?q=1"]),
                "RequestProtocol": rng.choice(["HTTP/1.1", "HTTP/2.0"]), "RequestScheme": scheme,
                "RouterName": f"{scheme}-0-{app}@docker", "StartUTC": now_iso,
            }
            if scheme == "https":
                line["TLSVersion"] = rng.choice(["1.2", "1.3"])
            if rng.random() < 0.4:  # via Cloudflare: its headers count only from a Cloudflare peer
                line["ClientHost"] = f"104.16.{len(app)}.{rng.randrange(1, 4)}"
                line["request_Cf-Connecting-Ip"] = ip
                line["request_Cf-Ipcountry"] = rng.choice(["US", "DE", "HU", "JP", "XX"])
                line["request_Cf-Cache-Status"] = rng.choice(["HIT", "MISS", "DYNAMIC"])
            for key, pool in (("request_User-Agent", UAS), ("request_Referer", REFERERS),
                              ("request_X-Forwarded-For", [None, None, None, "192.0.2.44, 10.0.0.1"])):
                v = rng.choice(pool)
                if v is not None:
                    line[key] = v
            lines.append(json.dumps(line))
    return lines


def cmd_harvest(args):
    work = tempfile.mkdtemp(prefix="diff-http-harvest-")
    sock = os.path.join(work, "docker.sock")
    docker = start_fake_docker(sock)
    data = os.path.join(work, "data")
    os.makedirs(data)
    log = os.path.join(work, "access.log")
    open(log, "w").close()
    # A small top-N cap makes the ingest write __other__ rows.
    extra = [f"TRAFFIC_ACCESS_LOG_PATH={log}", "TRAFFIC_PROXY_TYPE=traefik", "TRAFFIC_TOPN=8"]
    env = sentinel_env(data, free_port(), sock, "main", extra)
    s = Sentinel("harvest", os.path.abspath(args.binary), env, os.path.join(work, "sentinel.log"))
    s.wait_ready(TOKEN)
    time.sleep(1.5)  # the tailer opens the log at startup and seeks to its end
    while datetime.now(timezone.utc).second > 40:  # keep every line in one 1m bucket
        time.sleep(1)
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000000000Z")
    with open(log, "a") as fh:
        fh.write("\n".join(harvest_lines(now)) + "\n")
    time.sleep(3)
    s.stop()  # shutdown flushes the open window
    docker.shutdown()

    c = sqlite3.connect(os.path.join(data, "analytics.sqlite"))
    c.row_factory = sqlite3.Row
    bucket = c.execute("SELECT bucket FROM traffic_stats_1m GROUP BY bucket ORDER BY COUNT(*) DESC LIMIT 1").fetchone()
    if bucket is None:
        sys.exit(f"harvest: no traffic rows written; see {work}/sentinel.log")

    def rows(table, order):
        out = []
        for r in c.execute(f"SELECT * FROM {table} WHERE bucket = ? ORDER BY {order}", (bucket[0],)):
            d = {k: (r[k].hex() if isinstance(r[k], bytes) else r[k]) for k in r.keys() if k != "bucket"}
            out.append(d)
        return out

    sample = {
        "generated_by": subprocess.run([os.path.abspath(args.binary), "--version"], capture_output=True,
                                       text=True).stdout.strip() or os.path.basename(args.binary),
        "stats": rows("traffic_stats_1m", "app, host"),
        "paths": rows("traffic_paths_1m", "app, path"),
        "breakdown": rows("traffic_breakdown_1m", "app, dimension, value"),
    }
    with open(args.out, "w") as fh:
        json.dump(sample, fh, indent=1, sort_keys=True)
        fh.write("\n")
    shutil.rmtree(work, ignore_errors=True)
    print(f"wrote {args.out}: {len(sample['stats'])} stats, {len(sample['paths'])} paths, "
          f"{len(sample['breakdown'])} breakdown rows")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    run = sub.add_parser("run")
    run.add_argument("bin_a")
    run.add_argument("bin_b")
    run.add_argument("--env-a", action="append", default=[], metavar="K=V", help="extra env for binA only")
    run.add_argument("--env-b", action="append", default=[], metavar="K=V", help="extra env for binB only")
    run.add_argument("--sql-b", action="append", default=[], metavar="DB:SQL",
                     help="SQL run on B's copy of DB (metrics|analytics) before it starts, to plant a mismatch")
    run.add_argument("--only", help="regex on case names; skips the coverage gate")
    run.add_argument("--keep", action="store_true", help="keep the workdir on success")
    run.add_argument("--openapi", default=os.path.join(REPO, "openapi.json"))
    hv = sub.add_parser("harvest")
    hv.add_argument("binary")
    hv.add_argument("--out", default=SAMPLE)
    args = ap.parse_args()
    cmd_run(args) if args.cmd == "run" else cmd_harvest(args)


if __name__ == "__main__":
    main()
