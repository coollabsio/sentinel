#!/usr/bin/env python3
"""Control-channel differential harness for the Go port.

Runs real sentinel and flux binaries in four pairings (Rust+Rust baseline,
Go+Go, Go sentinel+Rust flux, Rust sentinel+Go flux), drives the same
commands through flux's internal API, and compares each pairing to the
baseline. See docs/go-port/notes/diff-control.md.

Modes:
  run [options]                          the harness (diff-control.sh)
  fake-tool LOG PLANT NAME ARGS...       a fake podman/journalctl/... on PATH
Stdlib only. Needs root (mount namespace + overlayfs) and openssl.
"""

import base64
import hashlib
import http.client
import http.server
import json
import os
import re
import select
import shutil
import signal
import socket
import sqlite3
import struct
import subprocess
import sys
import tempfile
import threading
import time
import uuid

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
SERVER_ID = "srv-diff-1"
INTERNAL_TOKEN = "diff-control-internal-token"
SENTINEL_TOKEN = "diff-control-sentinel-token"
ISSUER = "https://coolify.diff-control.test"
KEY_ID = "diff-key-1"
FAKE_TOOLS = ["podman", "docker", "journalctl", "systemctl", "nft", "ip", "wg", "wg-quick",
              "resolvectl", "useradd"]
# Trees the control code writes below "/". Each sentinel sees them through an
# overlay in its own mount namespace; the upper dirs are the "fs" artifact.
OVERLAY_DIRS = ["/etc", "/var", "/data", "/run", "/usr/local"]

# ---------------------------------------------------------------------------
# Fake tools. Every call is logged; podman and journalctl answer from fixtures.
# ---------------------------------------------------------------------------

WEB_ID = "a1" * 32
DB_ID = "c3" * 32
NGINX_IMAGE = "b2" * 32
POSTGRES_IMAGE = "d4" * 32
REDIS_IMAGE = "e5" * 32
HOST_IMAGE = "f6" * 32

CONTAINERS = [
    {"Id": WEB_ID, "Names": ["coolify-p1-web"], "Image": "docker.io/library/nginx:1.27",
     "ImageID": NGINX_IMAGE, "State": "running", "Status": "Up 2 hours (healthy)",
     "Labels": {"coolify.managed": "true", "coolify.workload": "wl-web", "coolify.revision": "rev-1"},
     "Ports": [{"host_ip": "", "container_port": 80, "host_port": 8080, "range": 1,
                "protocol": "tcp"}],
     "Restarts": 1, "Created": 1733500000, "StartedAt": 1733500005, "ExitCode": 0,
     "Exited": False},
    {"Id": DB_ID, "Names": ["plain-db"], "Image": "docker.io/library/postgres:16",
     "ImageID": POSTGRES_IMAGE, "State": "exited", "Status": "Exited (3) 1 hour ago",
     "Labels": {"app": "db"}, "Ports": [], "Restarts": 0, "Created": 1733400000,
     "StartedAt": 1733400010, "ExitCode": 3, "Exited": True},
]
IMAGES = [
    {"Id": NGINX_IMAGE, "Names": ["docker.io/library/nginx:1.27"],
     "RepoDigests": ["docker.io/library/nginx@sha256:" + "1" * 64], "Created": 1733000000},
    {"Id": POSTGRES_IMAGE, "Names": ["docker.io/library/postgres:16"], "RepoDigests": [],
     "Created": 1733000100},
    {"Id": REDIS_IMAGE, "Names": ["docker.io/library/redis:7"], "RepoDigests": [],
     "Created": 1733000200},
    {"Id": HOST_IMAGE, "Names": ["ghcr.io/coollabsio/sentinel-host:1.1.11"], "RepoDigests": [],
     "Created": 1733000300},
]
VOLUMES = [{"Name": "coolify-p1-data", "Labels": {"coolify.volume": "p1-data"},
            "CreatedAt": "2024-12-06T10:00:00Z", "Driver": "local"}]


def inspect_record(cid, labels, running):
    return [{"Id": cid, "Config": {"Labels": labels}, "State": {"Running": running}}]


def podman_answer(args, plant):
    """(stdout, stderr, exit code) or a mode string for `args`."""
    joined = " ".join(args)
    if args[:1] == ["events"]:
        return "block"
    if args[:1] == ["exec"] and "--interactive" in args:
        return "interactive"
    if args[:1] == ["ps"] and "--format" in args:
        return json.dumps(CONTAINERS), "", 0
    if args[:1] == ["images"]:
        return json.dumps(IMAGES), "", 0
    if args[:2] == ["volume", "ls"]:
        return json.dumps(VOLUMES), "", 0
    if args[:1] == ["version"]:
        return "5.4.2\n", "", 0
    if args[:2] == ["container", "inspect"] and len(args) >= 3:
        name = args[2]
        if name in ("coolify-p1-web", WEB_ID):
            return json.dumps(inspect_record(WEB_ID, CONTAINERS[0]["Labels"], True)), "", 0
        if name in ("plain-db", DB_ID):
            return json.dumps(inspect_record(DB_ID, CONTAINERS[1]["Labels"], False)), "", 0
        return "", "Error: no such container %s\n" % name, 125
    if args[:1] == ["logs"]:
        lines = ["2026-12-07T10:00:0%dZ line %d from the fake podman" % (i, i) for i in range(1, 6)]
        if plant == "container.logs":
            lines.append("2026-12-07T10:00:09Z planted mismatch")
        return "\n".join(lines) + "\n", "", 0
    if args[:1] == ["exec"]:
        return "fake exec ran: %s\n" % " ".join(args[2:]), "fake exec stderr\n", 3
    if args[:1] in (["rmi"], ["rm"], ["untag"]):
        return (args[-1] + "\n"), "", 0
    if args[:2] in (["network", "exists"], ["volume", "exists"], ["container", "exists"],
                    ["image", "exists"], ["secret", "exists"]):
        return "", "", 1
    return "", "fake podman: no fixture for: %s\n" % joined, 125


def journalctl_answer(args):
    unit = args[args.index("--unit") + 1] if "--unit" in args else "?"
    events = [
        {"__REALTIME_TIMESTAMP": "1765101600000000", "PRIORITY": "6",
         "SYSLOG_IDENTIFIER": unit, "MESSAGE": "%s started" % unit},
        {"__REALTIME_TIMESTAMP": "1765101601000000", "PRIORITY": "4",
         "SYSLOG_IDENTIFIER": unit, "MESSAGE": "%s warned about something" % unit},
    ]
    return "".join(json.dumps(e) + "\n" for e in events), "", 0


def fake_interactive():
    """The shell of a terminal session: answers lines until `exit`."""
    import fcntl
    import termios
    try:
        attrs = termios.tcgetattr(0)
        attrs[3] &= ~termios.ECHO
        termios.tcsetattr(0, termios.TCSANOW, attrs)
    except termios.error:
        pass
    os.write(1, b"fake-shell$ ")
    buffer = b""
    while True:
        chunk = os.read(0, 1024)
        if not chunk:
            return 0
        buffer += chunk
        while b"\n" in buffer or b"\r" in buffer:
            cut = min(i for i in (buffer.find(b"\n"), buffer.find(b"\r")) if i >= 0)
            line, buffer = buffer[:cut].decode(errors="replace"), buffer[cut + 1:]
            if not line:
                continue
            if line == "exit":
                os.write(1, b"bye\n")
                return 7
            if line == "size":
                rows, cols = struct.unpack("HHHH", fcntl.ioctl(1, termios.TIOCGWINSZ, b"\0" * 8))[:2]
                os.write(1, ("size:%dx%d\n" % (cols, rows)).encode())
            else:
                os.write(1, ("echo:%s\n" % line).encode())
            os.write(1, b"fake-shell$ ")


def fake_tool(log_path, plant_path, name, args):
    entry = json.dumps({"tool": name, "argv": args}) + "\n"
    fd = os.open(log_path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o644)
    os.write(fd, entry.encode())
    os.close(fd)
    plant = open(plant_path).read().strip() if os.path.exists(plant_path) else ""
    if name == "podman":
        answer = podman_answer(args, plant)
    elif name == "journalctl":
        answer = journalctl_answer(args)
    elif name == "nft":
        answer = ("", "", 0)  # applying rules succeeds, so the converger settles
    else:
        answer = ("", "fake %s: not available\n" % name, 1)
    if answer == "block":
        parent = os.getppid()
        deadline = time.time() + 600
        while os.getppid() == parent and time.time() < deadline:
            time.sleep(0.2)
        return 0
    if answer == "interactive":
        return fake_interactive()
    out, err, code = answer
    sys.stdout.write(out)
    sys.stderr.write(err)
    return code


# ---------------------------------------------------------------------------
# Certificates and credentials (openssl CLI).
# ---------------------------------------------------------------------------

def sh(*argv, **kw):
    return subprocess.run(argv, check=True, capture_output=True, **kw).stdout


def make_pki(d):
    os.makedirs(d, exist_ok=True)
    p = lambda name: os.path.join(d, name)
    sh("openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", p("ca.key"))
    sh("openssl", "req", "-x509", "-new", "-key", p("ca.key"), "-sha256", "-days", "2",
       "-subj", "/CN=diff-control test CA", "-addext", "basicConstraints=critical,CA:TRUE",
       "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-out", p("ca.pem"))
    sh("openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", p("ec.key"))
    sh("openssl", "pkcs8", "-topk8", "-nocrypt", "-in", p("ec.key"), "-out", p("flux.key"))
    sh("openssl", "req", "-new", "-key", p("flux.key"), "-subj", "/CN=localhost", "-out", p("flux.csr"))
    with open(p("ext.cnf"), "w") as f:
        f.write("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
                "extendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost,IP:127.0.0.1\n")
    sh("openssl", "x509", "-req", "-in", p("flux.csr"), "-CA", p("ca.pem"), "-CAkey", p("ca.key"),
       "-CAcreateserial", "-days", "2", "-sha256", "-extfile", p("ext.cnf"), "-out", p("flux.pem"))
    sh("openssl", "genpkey", "-algorithm", "ed25519", "-out", p("sign.pem"))
    der = sh("openssl", "pkey", "-in", p("sign.pem"), "-pubout", "-outform", "DER")
    return {"ca": p("ca.pem"), "cert": p("flux.pem"), "key": p("flux.key"),
            "sign": p("sign.pem"), "public": base64.b64encode(der[-32:]).decode()}


def b64url(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def mint_credential(sign_key, caps, pmin, pmax, lifetime=600):
    # iat is 2 s ahead (flux allows 30 s), so a credential minted right after
    # /v1/servers/revoke is never inside the revocation second.
    now = int(time.time()) + 2
    header = b64url(json.dumps({"alg": "EdDSA", "kid": KEY_ID, "typ": "JWT"}).encode())
    claims = b64url(json.dumps({
        "iss": ISSUER, "aud": "flux", "purpose": "node-control-channel", "sub": SERVER_ID,
        "jti": str(uuid.uuid4()), "iat": now, "nbf": now - 10, "exp": now + lifetime,
        "caps": caps, "pmin": pmin, "pmax": pmax}).encode())
    signing_input = ("%s.%s" % (header, claims)).encode()
    with tempfile.NamedTemporaryFile() as f:
        f.write(signing_input)
        f.flush()
        signature = sh("openssl", "pkeyutl", "-sign", "-inkey", sign_key, "-rawin", "-in", f.name)
    expires = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now + lifetime))
    return "%s.%s.%s" % (header, claims, b64url(signature)), expires


# ---------------------------------------------------------------------------
# Fake Coolify: the assignment endpoint and the flux events webhook.
# ---------------------------------------------------------------------------

class Coolify:
    def __init__(self, sign_key, flux_url_ref):
        self.sign_key = sign_key
        self.flux_url_ref = flux_url_ref
        self.lock = threading.Condition()
        self.events = []
        self.assignments = []
        coolify = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_POST(self):
                body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                auth = self.headers.get("Authorization", "")
                if self.path == "/api/v1/sentinel/control/assignment":
                    status, reply = coolify.assignment(auth, body)
                elif self.path == "/flux/events":
                    status, reply = coolify.event(auth, self.headers.get("Content-Type"), body)
                else:
                    status, reply = 404, b""
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(reply)))
                self.end_headers()
                self.wfile.write(reply)

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def assignment(self, auth, body):
        request = json.loads(body)
        with self.lock:
            self.assignments.append({"authorization_ok": auth == "Bearer " + SENTINEL_TOKEN,
                                     "body": request})
        if auth != "Bearer " + SENTINEL_TOKEN:
            return 401, b""
        credential, expires = mint_credential(self.sign_key, request["capabilities"],
                                              request["protocol_min"], request["protocol_max"])
        return 200, json.dumps({
            "enabled": True, "server_id": SERVER_ID, "flux_url": self.flux_url_ref[0],
            "credential": credential, "credential_expires_at": expires,
            "protocol_min": request["protocol_min"], "protocol_max": request["protocol_max"],
            "heartbeat_interval_seconds": 10,
            "trust_bundle_version": request["trust_bundle_version"]}).encode()

    def event(self, auth, content_type, body):
        with self.lock:
            self.events.append({"authorization_ok": auth == "Bearer " + INTERNAL_TOKEN,
                                "content_type": content_type, "raw": body.decode(errors="replace"),
                                "at": time.time()})
            self.lock.notify_all()
        return 204, b""

    def wait_event(self, predicate, start, timeout):
        deadline = time.time() + timeout
        with self.lock:
            while True:
                for e in self.events[start:]:
                    if predicate(json.loads(e["raw"])):
                        return True
                left = deadline - time.time()
                if left <= 0:
                    return False
                self.lock.wait(left)

    def close(self):
        self.server.shutdown()
        self.server.server_close()


# ---------------------------------------------------------------------------
# HTTP and WebSocket clients for flux's internal API.
# ---------------------------------------------------------------------------

def post(port, path, body, token=INTERNAL_TOKEN, timeout=60):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    data = body if isinstance(body, bytes) else json.dumps(body).encode()
    headers = {"Content-Type": "application/json"}
    if token is not None:
        headers["Authorization"] = "Bearer " + token
    conn.request("POST", path, data, headers)
    response = conn.getresponse()
    raw = response.read()
    conn.close()
    return {"status": response.status, "content_type": response.getheader("Content-Type"),
            "body": raw.decode(errors="replace")}


class WebSocket:
    def __init__(self, port, path, ticket):
        self.sock = socket.create_connection(("127.0.0.1", port), timeout=20)
        key = base64.b64encode(os.urandom(16)).decode()
        self.sock.sendall(("GET %s HTTP/1.1\r\nHost: 127.0.0.1:%d\r\nUpgrade: websocket\r\n"
                           "Connection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n"
                           "Authorization: Bearer %s\r\n\r\n" % (path, port, key, ticket)).encode())
        head = b""
        while b"\r\n\r\n" not in head:
            chunk = self.sock.recv(1)
            if not chunk:
                raise IOError("websocket handshake closed")
            head += chunk
        self.status = int(head.split(b" ", 2)[1])
        self.buffer = b""

    def send(self, opcode, payload):
        mask = os.urandom(4)
        n = len(payload)
        header = bytes([0x80 | opcode])
        if n < 126:
            header += bytes([0x80 | n])
        elif n < 65536:
            header += bytes([0x80 | 126]) + struct.pack(">H", n)
        else:
            header += bytes([0x80 | 127]) + struct.pack(">Q", n)
        masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        self.sock.sendall(header + mask + masked)

    def _read(self, n):
        while len(self.buffer) < n:
            chunk = self.sock.recv(65536)
            if not chunk:
                raise IOError("websocket closed")
            self.buffer += chunk
        out, self.buffer = self.buffer[:n], self.buffer[n:]
        return out

    def recv(self):
        """(opcode, payload) of the next whole message."""
        b0, b1 = self._read(2)
        n = b1 & 0x7F
        if n == 126:
            n = struct.unpack(">H", self._read(2))[0]
        elif n == 127:
            n = struct.unpack(">Q", self._read(8))[0]
        mask = self._read(4) if b1 & 0x80 else None
        payload = self._read(n)
        if mask:
            payload = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        opcode = b0 & 0x0F
        if opcode == 9:
            self.send(10, payload)
            return self.recv()
        return opcode, payload


# ---------------------------------------------------------------------------
# Protobuf without a schema: enough to read the command journal.
# ---------------------------------------------------------------------------

def varint(data, i):
    shift = value = 0
    while True:
        if i >= len(data):
            raise ValueError("truncated varint")
        b = data[i]
        value |= (b & 0x7F) << shift
        i += 1
        if not b & 0x80:
            return value, i
        shift += 7
        if shift > 63:
            raise ValueError("long varint")


def decode_message(data):
    """[[field, value], ...] sorted by field; raises on bytes that are no message."""
    fields, i = [], 0
    while i < len(data):
        key, i = varint(data, i)
        field, wire = key >> 3, key & 7
        if field == 0 or field >= 1 << 29:
            raise ValueError("bad field")
        if wire == 0:
            value, i = varint(data, i)
        elif wire == 1:
            if i + 8 > len(data):
                raise ValueError("truncated")
            value, i = {"fixed64": data[i:i + 8].hex()}, i + 8
        elif wire == 5:
            if i + 4 > len(data):
                raise ValueError("truncated")
            value, i = {"fixed32": data[i:i + 4].hex()}, i + 4
        elif wire == 2:
            n, i = varint(data, i)
            if i + n > len(data):
                raise ValueError("truncated")
            value, i = decode_bytes(data[i:i + n]), i + n
        else:
            raise ValueError("bad wire type")
        fields.append([field, value])
    # prost writes a oneof where it is declared, Go in field order: compare by field.
    return sorted(fields, key=lambda f: f[0])


def decode_bytes(raw):
    try:
        text = raw.decode()
        if all(c >= " " or c == "\t" for c in text):
            return text
    except UnicodeDecodeError:
        text = None
    try:
        return {"msg": decode_message(raw)}
    except ValueError:
        return text if text is not None else {"hex": raw.hex()}


# ---------------------------------------------------------------------------
# Normalization: only IDs, nonces, timestamps, and host-dependent values.
# ---------------------------------------------------------------------------

UUID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
# Workload status event IDs: workload-<workload id>-<unix ms>-<sequence>.
STATUS_EVENT_RE = re.compile(r"^(workload-.+-)\d{13}(-\d+)$")
# JSON keys whose values are wall-clock times.
TIME_KEYS = {"observed_at_unix_ms", "sentinel_time_unix_ms", "timestamp_unix_ms", "at"}
# JSON keys whose values come from this host's live state.
HOST_KEYS = {"disk_available_bytes", "disk_total_bytes", "uptime_seconds", "cpu_usage_percent",
             "memory_used_bytes", "memory_available_bytes", "load_average_one",
             "load_average_five", "load_average_fifteen", "freed_bytes"}
# JSON keys whose values are random secrets (not UUIDs).
SECRET_KEYS = {"ticket"}
# JSON objects that are maps (Rust HashMap order is random): compared sorted.
MAP_KEYS = {"labels", "fields"}
# Journal protobuf paths (field numbers from control.proto) of the same kinds.
RESULT_TIME_PATHS = {(4,), (10, 2), (40, 4, 8), (25, 2, 1)}
RESULT_HOST_PATHS = {(11, n) for n in (9, 12, 15, 16, 17, 18, 19, 20)} | {(39, 6)}
# Host-dependent plain proto3 scalars: a 0 is not encoded, so the field is
# dropped rather than masked (ImagePruneResult.freed_bytes).
RESULT_HOST_DROP_PATHS = {(39, 1)}
# Paths in var/lib/coolify/workloads/desired-set.pb: put_at_unix_ms of an
# entry, observed_at_unix_ms of its last status.
DESIRED_SET_TIME_PATHS = {(3, 9), (3, 2, 8)}
# Protobuf map fields (ContainerObservation.labels, VolumeObservation.labels,
# LogEvent.fields): their entries are compared sorted.
RESULT_MAP_PATHS = {(12, 1, 8), (12, 2, 2), (25, 2, 5)}


class Normalizer:
    """Numbers UUIDs in order of first sight, so equal runs give equal text."""

    def __init__(self):
        self.ids = {}

    def text(self, s):
        s = STATUS_EVENT_RE.sub(r"\1<ms>\2", s)
        return UUID_RE.sub(lambda m: self.ids.setdefault(m.group(0), "<uuid#%d>" % (len(self.ids) + 1)), s)

    def json(self, value, key=None):
        if isinstance(value, dict):
            items = sorted(value.items()) if key in MAP_KEYS else value.items()
            return {k: self.json(v, k) for k, v in items}
        if isinstance(value, list):
            return [self.json(v) for v in value]
        if key in TIME_KEYS and value is not None:
            return "<time>"
        if key in SECRET_KEYS and value is not None:
            return "<secret>"
        if key in HOST_KEYS and value is not None:
            return "<host:%s>" % type(value).__name__
        if isinstance(value, str):
            return self.text(value)
        return value

    def body(self, text):
        try:
            return self.json(json.loads(text))
        except ValueError:
            return self.text(text)

    def proto(self, fields, path, times, hosts):
        out = []
        for field, value in fields:
            here = path + (field,)
            if here in RESULT_HOST_DROP_PATHS and hosts is RESULT_HOST_PATHS:
                continue
            if here in times:
                value = "<time>"
            elif here in hosts:
                value = "<host>"
            elif isinstance(value, dict) and "msg" in value:
                value = {"msg": self.proto(value["msg"], here, times, hosts)}
            elif isinstance(value, str):
                value = self.text(value)
            out.append([field, value])
        if any(path + (f,) in RESULT_MAP_PATHS for f, _ in out):
            maps = [e for e in out if path + (e[0],) in RESULT_MAP_PATHS]
            rest = [e for e in out if path + (e[0],) not in RESULT_MAP_PATHS]
            out = sorted(rest + sorted(maps, key=json.dumps), key=lambda e: e[0])
        return out


# ---------------------------------------------------------------------------
# One pairing.
# ---------------------------------------------------------------------------

class _DockerHandler(http.server.BaseHTTPRequestHandler):
    """Enough Docker Engine for sentinel to start: ping and version."""
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def do_GET(self):
        path = re.sub(r"^/v[0-9.]+", "", self.path.split("?")[0])
        if path == "/_ping":
            status, body, ctype = 200, b"OK", "text/plain"
        elif path == "/version":
            status, ctype = 200, "application/json"
            body = json.dumps({"Version": "27.0.0", "ApiVersion": "1.47", "MinAPIVersion": "1.24"}).encode()
        else:
            status, body, ctype = 404, b'{"message":"not faked"}', "application/json"
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Api-Version", "1.47")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_HEAD = do_GET


def start_fake_docker(sock_path):
    import socketserver

    class Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
        daemon_threads = True
    server = Server(sock_path, _DockerHandler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


class Run:
    def __init__(self, name, sentinel_bin, flux_bin, root, pki, plant):
        self.name, self.root, self.pki = name, root, pki
        self.sentinel_bin, self.flux_bin = sentinel_bin, flux_bin
        os.makedirs(root)
        self.argv_log = os.path.join(root, "argv.jsonl")
        open(self.argv_log, "w").close()
        self.plant_file = os.path.join(root, "plant")
        with open(self.plant_file, "w") as f:
            f.write(plant)
        self.bin = os.path.join(root, "bin")
        os.makedirs(self.bin)
        for tool in FAKE_TOOLS:
            path = os.path.join(self.bin, tool)
            with open(path, "w") as f:
                f.write("#!/bin/sh\nexec /usr/bin/python3 -I %s fake-tool %s %s %s \"$@\"\n"
                        % (os.path.abspath(__file__), self.argv_log, self.plant_file, tool))
            os.chmod(path, 0o755)
        self.trust = os.path.join(root, "trust")
        os.makedirs(self.trust)
        shutil.copy(pki["ca"], os.path.join(self.trust, "flux-ca.pem"))
        self.data = os.path.join(root, "data")
        os.makedirs(self.data)
        self.flux_port, self.internal_port = free_port(), free_port()
        self.flux_url = ["https://localhost:%d" % self.flux_port]
        self.coolify = Coolify(pki["sign"], self.flux_url)
        self.docker_sock = os.path.join(root, "docker.sock")
        self.docker = start_fake_docker(self.docker_sock)
        self.procs = []
        self.steps = []

    # -- processes --------------------------------------------------------

    def start_flux(self):
        env = {"PATH": "/usr/bin:/bin", "RUST_LOG": "info",
               "FLUX_LISTEN_ADDR": "127.0.0.1:%d" % self.flux_port,
               "FLUX_INTERNAL_LISTEN_ADDR": "127.0.0.1:%d" % self.internal_port,
               "FLUX_INTERNAL_EVENTS_URL": "http://127.0.0.1:%d/flux/events" % self.coolify.port,
               "FLUX_INTERNAL_TOKEN": INTERNAL_TOKEN, "FLUX_ISSUER": ISSUER,
               "FLUX_SIGNING_KEY_ID": KEY_ID, "FLUX_SIGNING_PUBLIC_KEY": self.pki["public"],
               "FLUX_TLS_CERT_PATH": self.pki["cert"], "FLUX_TLS_KEY_PATH": self.pki["key"]}
        log = open(os.path.join(self.root, "flux.log"), "wb")
        self.flux = subprocess.Popen([self.flux_bin], env=env, stdout=log, stderr=subprocess.STDOUT,
                                     start_new_session=True)
        self.procs.append(self.flux)
        wait_port(self.internal_port, self.flux)
        wait_port(self.flux_port, self.flux)

    def start_sentinel(self):
        mounts = []
        for d in OVERLAY_DIRS:
            if not os.path.isdir(d):
                continue
            tag = d.strip("/").replace("/", "_")
            up, work = os.path.join(self.root, "upper", tag), os.path.join(self.root, "work", tag)
            os.makedirs(up)
            os.makedirs(work)
            mounts.append("mount -t overlay overlay -o lowerdir=%s,upperdir=%s,workdir=%s %s"
                          % (d, up, work, d))
        env = {"PATH": self.bin + ":/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
               "HOME": "/root", "TOKEN": SENTINEL_TOKEN, "PORT": str(free_port()),
               "BIND_ADDRESS": "127.0.0.1", "DATA_DIR": self.data, "RUST_LOG": "info",
               "PUSH_ENDPOINT": "http://127.0.0.1:%d" % self.coolify.port,
               "PUSH_ENABLED": "false", "COLLECTOR_ENABLED": "false", "STORAGE_ENABLED": "false",
               "LOG_ARCHIVE_ENABLED": "false", "GEOIP_ENABLED": "false",
               "TRAFFIC_ENABLED": "false", "DOCKER_HOST": "unix://" + self.docker_sock,
               "CONTROL_PLANE_ENABLED": "true",
               "FLUX_CA_PATH": os.path.join(self.trust, "flux-ca.pem"),
               "FLUX_TRUST_BUNDLE_VERSION": "1"}
        script = " && ".join(mounts + ['exec "$0"'])
        log = open(os.path.join(self.root, "sentinel.log"), "wb")
        self.sentinel = subprocess.Popen(
            ["unshare", "--mount", "--propagation", "private", "/bin/sh", "-c", script,
             self.sentinel_bin], env=env, stdout=log, stderr=subprocess.STDOUT,
            start_new_session=True, cwd=self.data)
        self.procs.append(self.sentinel)

    def stop(self):
        for proc in reversed(self.procs):
            if proc.poll() is None:
                proc.send_signal(signal.SIGTERM)
                try:
                    proc.wait(10)
                except subprocess.TimeoutExpired:
                    pass
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            proc.wait()
        # Fake tools that outlived their sentinel (blocked `podman events`).
        subprocess.run(["pkill", "-f", "fake-tool " + self.argv_log], capture_output=True)
        self.coolify.close()
        self.docker.shutdown()
        self.docker.server_close()

    # -- observation ------------------------------------------------------

    def argv_lines(self):
        with open(self.argv_log) as f:
            return [json.loads(line) for line in f if line.strip()]

    def marks(self):
        with self.coolify.lock:
            events = len(self.coolify.events)
        return events, len(self.argv_lines())

    def settle(self, quiet=0.6, limit=6.0):
        """Waits until no event or tool call arrived for `quiet` seconds."""
        deadline, last, since = time.time() + limit, self.marks(), time.time()
        while time.time() < deadline:
            time.sleep(0.1)
            now = self.marks()
            if now != last:
                last, since = now, time.time()
            elif time.time() - since >= quiet:
                return

    def step(self, name, action, ids=(), wait=None):
        """Runs one command; records its HTTP answers, events, and tool calls."""
        events0, argv0 = self.marks()
        record = {"name": name, "http": [], "ids": list(ids)}
        try:
            action(record)
        except Exception as error:  # recorded, so the comparison shows it
            record["http"].append({"error": "%s: %s" % (type(error).__name__, error)})
        if wait:
            record["waited"] = wait(events0)
        self.settle()
        with self.coolify.lock:
            record["events"] = [dict(e) for e in self.coolify.events[events0:]]
        record["argv"] = self.argv_lines()[argv0:]
        self.steps.append(record)
        return record

    def call(self, record, path, body, token=INTERNAL_TOKEN):
        answer = post(self.internal_port, path, body, token)
        answer["request"] = {"path": path, "body": body if isinstance(body, dict) else repr(body)}
        record["http"].append(answer)
        try:
            cid = json.loads(answer["body"]).get("command_id")
            if cid:
                record["ids"].append(cid)
        except (ValueError, AttributeError):
            pass
        if isinstance(body, dict) and body.get("command_id"):
            record["ids"].append(body["command_id"])
        return answer

    def journal(self):
        path = os.path.join(self.data, "commands.sqlite")
        if not os.path.exists(path):
            return None
        import urllib.parse
        db = sqlite3.connect("file:%s?mode=ro" % urllib.parse.quote(path), uri=True)
        rows = db.execute("SELECT command_id, request, result, status, started_at, completed_at "
                          "FROM command_executions ORDER BY started_at, rowid").fetchall()
        db.close()
        return rows

    def upper_tree(self):
        tree = {}
        top = os.path.join(self.root, "upper")
        for base, dirs, files in os.walk(top):
            for name in sorted(dirs + files):
                path = os.path.join(base, name)
                rel = os.path.relpath(path, top)
                st = os.lstat(path)
                if os.path.islink(path):
                    tree[rel] = "link:" + os.readlink(path)
                elif os.path.isdir(path):
                    tree[rel] = "dir:%o" % (st.st_mode & 0o7777)
                elif not os.path.isfile(path):
                    tree[rel] = "special"
                else:
                    with open(path, "rb") as f:
                        data = f.read()
                    if rel.endswith(".pb"):  # compared decoded, with times normalized
                        tree[rel] = {"mode": "%o" % (st.st_mode & 0o7777),
                                     "pb": decode_message(data)}
                    else:
                        tree[rel] = "file:%o:%s" % (st.st_mode & 0o7777,
                                                    hashlib.sha256(data).hexdigest()[:16])
        return tree


def wait_port(port, proc, timeout=20):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if proc.poll() is not None:
            raise RuntimeError("process exited with %s before port %d opened" % (proc.returncode, port))
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.5).close()
            return
        except OSError:
            time.sleep(0.1)
    raise RuntimeError("port %d did not open" % port)


# ---------------------------------------------------------------------------
# The command script. Each step is one row of the PASS/FAIL table.
# ---------------------------------------------------------------------------

def set_hash(entries):
    lines = "".join("%s %s\n" % (w, h) for w, h in sorted(entries))
    return hashlib.sha256(lines.encode()).hexdigest()


WORKLOAD = {
    "workload_id": "wl-web", "revision_id": "rev-1", "configuration_hash": "cfg-1",
    "desired_state": "stopped", "entry_hash": "entry-1",
    "deploy": {"name": "coolify-p1-web", "image": "docker.io/library/nginx:1.27",
               "restart_policy": "unless-stopped",
               "labels": {"coolify.managed": "true", "coolify.workload": "wl-web",
                          "coolify.revision": "rev-1"}},
}


def script(run, ca_pem):
    s, sid = run, SERVER_ID
    C = "/v1/commands/"

    def simple(path, body, token=INTERNAL_TOKEN):
        return lambda r: s.call(r, path, body, token)

    s.step("system.ping", simple(C + "system.ping", {"server_id": sid}))
    s.step("system.info", simple(C + "system.info", {"server_id": sid}))
    s.step("container.list", simple(C + "container.list", {"server_id": sid}))
    s.step("logs.read corrosion", simple(C + "logs.read",
                                         {"server_id": sid, "source": "corrosion", "limit": 5}))
    s.step("logs.read discovery_dns", simple(C + "logs.read",
                                             {"server_id": sid, "source": "discovery_dns", "limit": 1}))
    s.step("container.logs managed", simple(C + "container.logs", {
        "server_id": sid, "command_id": "logs-1", "name": "coolify-p1-web", "lines": 3}))
    s.step("container.logs since", simple(C + "container.logs", {
        "server_id": sid, "command_id": "logs-2", "name": "coolify-p1-web", "lines": 10,
        "since_unix_seconds": 1765000000}))
    s.step("container.logs unmanaged", simple(C + "container.logs", {
        "server_id": sid, "command_id": "logs-3", "name": "plain-db", "lines": 3}))
    s.step("container.logs missing", simple(C + "container.logs", {
        "server_id": sid, "command_id": "logs-4", "name": "nope", "lines": 3}))
    s.step("invalid: container.logs lines=0 (flux)", simple(C + "container.logs", {
        "server_id": sid, "command_id": "logs-5", "name": "coolify-p1-web", "lines": 0}))
    s.step("invalid: malformed JSON (flux)", simple(C + "system.ping", b'{"server_id": '))
    s.step("invalid: wrong bearer (flux)", simple(C + "system.ping", {"server_id": sid}, "wrong"))
    s.step("invalid: unknown server (flux)", simple(C + "system.ping", {"server_id": "srv-nope"}))
    prune = {"server_id": sid, "command_id": "prune-1",
             "keep": ["docker.io/library/postgres:16"], "running_build_containers": []}
    s.step("image.prune (journaled)", simple(C + "image.prune", prune))
    s.step("image.prune resend same id (dedup)", simple(C + "image.prune", prune))
    s.step("image.prune same id other payload", simple(
        C + "image.prune", dict(prune, keep=["docker.io/library/redis:7"])))
    s.step("invalid: image.prune bad keep (sentinel)", simple(C + "image.prune", {
        "server_id": sid, "command_id": "prune-2", "keep": ["NOT A REFERENCE!"]}))
    reconcile = {"server_id": sid, "command_id": "reconcile-1", "generation": 1,
                 "set_hash": set_hash([("wl-web", "entry-1")]), "full": True, "puts": [WORKLOAD]}
    s.step("workload.reconcile", simple(C + "workload.reconcile", reconcile))
    s.step("workload.reconcile resend same id", simple(C + "workload.reconcile", reconcile))
    s.step("workload.reconcile stale generation", simple(C + "workload.reconcile", dict(
        reconcile, command_id="reconcile-2", generation=0)))
    s.step("invalid: workload.reconcile bad hash (sentinel)", simple(C + "workload.reconcile", dict(
        reconcile, command_id="reconcile-3", generation=2, set_hash="0" * 64)))

    def exec_poll(r):
        body = {"server_id": sid, "exec_id": "exec-1", "container": "coolify-p1-web",
                "argv": ["echo", "hello world"], "timeout_seconds": 10}
        first = s.call(r, C + "workload.exec", dict(body, command_id="exec-poll-1"))
        for n in range(2, 40):
            state = json.loads(first["body"]).get("state") if first["status"] == 200 else None
            if state not in ("running", "started"):
                break
            time.sleep(0.25)
            answer = post(s.internal_port, C + "workload.exec", dict(body, command_id="exec-poll-%d" % n))
            if json.loads(answer["body"] or "{}").get("state") not in ("running", "started"):
                answer["request"] = {"path": C + "workload.exec", "body": "final poll"}
                r["http"].append(answer)
                break
    s.step("workload.exec", exec_poll)
    s.step("invalid: workload.exec unmanaged (sentinel)", simple(C + "workload.exec", {
        "server_id": sid, "command_id": "exec-x", "exec_id": "exec-2", "container": "plain-db",
        "argv": ["true"], "timeout_seconds": 10}))

    def terminal(r):
        opened = s.call(r, "/v1/terminals", {"server_id": sid, "command_id": "term-1",
                                            "container": "coolify-p1-web", "cols": 80, "rows": 24})
        if opened["status"] != 200:
            return
        info = json.loads(opened["body"])
        ws = WebSocket(s.internal_port, "/v1/terminals/%s/attach" % info["session_id"], info["ticket"])
        transcript = {"status": ws.status, "frames": []}
        r["http"].append({"terminal": transcript})
        output = b""

        def until(marker):
            nonlocal output
            while marker not in output:
                opcode, payload = ws.recv()
                if opcode != 2:
                    transcript["frames"].append([opcode, payload.decode(errors="replace")])
                    return
                output += payload

        until(b"fake-shell$ ")
        ws.send(2, b"hello\n")
        until(b"echo:hello")
        ws.send(1, json.dumps({"resize": {"cols": 100, "rows": 30}}).encode())
        time.sleep(0.3)
        ws.send(2, b"size\n")
        until(b"size:")
        ws.send(2, b"exit\n")
        while True:
            opcode, payload = ws.recv()
            if opcode == 2:
                output += payload
                continue
            transcript["frames"].append([opcode, payload.decode(errors="replace")
                                         if opcode == 1 else payload.hex()])
            if opcode == 8:
                break
        transcript["output"] = output.decode(errors="replace")
        ws.sock.close()
    s.step("workload.terminal", terminal)

    trust = {"server_id": sid, "command_id": "trust-1", "version": 2, "bundle_pem": ca_pem}
    s.step("trust.bundle.update (journaled)", simple(C + "trust.bundle.update", trust))
    s.step("trust.bundle.update resend same id (dedup)", simple(C + "trust.bundle.update", trust))
    s.step("trust.bundle.update same id other payload", simple(
        C + "trust.bundle.update", dict(trust, version=3)))
    s.step("invalid: trust.bundle.update not a CA (sentinel)", simple(C + "trust.bundle.update", dict(
        trust, command_id="trust-2", version=3, bundle_pem="-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n")))
    s.step("servers.revoke -> reconnect with bundle v2", lambda r: r["http"].append(
        post(s.internal_port, "/v1/servers/revoke", {"server_id": sid})),
           wait=lambda e0: s.coolify.wait_event(
               lambda e: e.get("event") == "connected" and e.get("trust_bundle_version") == 2, e0, 60))
    s.step("system.ping after reconnect", simple(C + "system.ping", {"server_id": sid}))
    s.step("heartbeat", lambda r: None, wait=lambda e0: s.coolify.wait_event(
        lambda e: e.get("event") == "heartbeat", e0, 45))


# ---------------------------------------------------------------------------
# Rendering artifacts in a comparable form.
# ---------------------------------------------------------------------------

def render_events(norm, events):
    out = []
    for e in events:
        body = norm.body(e["raw"])
        out.append({"authorization_ok": e["authorization_ok"], "content_type": e["content_type"],
                    "body": body})
    return out


def render_http(norm, answers):
    out = []
    for a in answers:
        a = dict(a)
        if "body" in a:
            a["body"] = norm.body(a["body"])
        if "terminal" in a:
            a["terminal"] = norm.json(a["terminal"])
        out.append(norm.json(a))
    return out


def render_journal_row(norm, row):
    """The journal keeps SHA-256(encoded Command with zeroed times) as `request`.
    The digest is compared exactly unless flux generated the command ID (and
    the ping nonce), which the encoded request then contains."""
    cid, request, result, status, started, completed = row
    return {"command_id": norm.text(cid),
            "request_digest": "<digest over a uuid>" if UUID_RE.fullmatch(cid) else request.hex(),
            "result": None if result is None else norm.proto(
                decode_message(result), (), RESULT_TIME_PATHS, RESULT_HOST_PATHS),
            "status": status, "started_at": "<time>" if started else started,
            "completed_at": "<time>" if completed else completed}


def render(run_record):
    """Per-step comparable artifacts of one pairing, plus whole-run artifacts."""
    norm = Normalizer()
    journal = run_record["journal"] or []
    used = set()
    steps = []
    # A Rust sentinel leaves the stream of a connection it replaced open
    # until flux's heartbeat timeout or its own exit (connection.rs keeps a
    # sender in send_workload_statuses); a Go sentinel closes it at once. So
    # the disconnected event of every connection but the last is compared
    # across the run (exactly once), not per step.
    connected = [json.loads(e["raw"]).get("connection_id") for st in run_record["steps"]
                 for e in st["events"] if json.loads(e["raw"]).get("event") == "connected"]
    last = connected[-1] if connected else None
    superseded = []
    for step in run_record["steps"]:
        http = render_http(norm, step["http"])
        late = [e for e in step["events"] if json.loads(e["raw"]).get("event") == "disconnected"
                and json.loads(e["raw"]).get("connection_id") != last]
        superseded += render_events(norm, late)
        events = render_events(norm, [e for e in step["events"] if e not in late])
        heartbeats = [e for e in events if isinstance(e["body"], dict)
                      and e["body"].get("event") == "heartbeat"]
        events = [e for e in events if e not in heartbeats]
        if step["name"] == "heartbeat":
            events = heartbeats[-1:]
        rows = []
        for row in journal:
            if row[0] in step["ids"] and row[0] not in used:
                used.add(row[0])
                rows.append(render_journal_row(norm, row))
        argv = step["argv"]
        if step["name"] in CONCURRENT_STEPS:  # independent tasks interleave their calls
            argv = sorted(argv, key=json.dumps)
        steps.append({"name": step["name"], "http": http, "events": events,
                      "argv": argv, "journal": rows, "waited": step.get("waited")})
    whole = {
        "disconnected of replaced connections (any step)": sorted(superseded, key=json.dumps),
        "assignment requests": [norm.json(a) for a in run_record["assignments"]],
        "journal (full)": [render_journal_row(norm, row) for row in journal],
        "files written below / (overlay upper)": {
            path: ({"mode": v["mode"], "pb": norm.proto(v["pb"], (), DESIRED_SET_TIME_PATHS, set())}
                   if isinstance(v, dict) else v) for path, v in run_record["fs"].items()},
        "trust files": run_record["trust"],
    }
    return steps, whole


# ---------------------------------------------------------------------------
# Driver.
# ---------------------------------------------------------------------------

def run_pairing(name, sentinel_bin, flux_bin, root, pki, plant, log):
    run = Run(name, sentinel_bin, flux_bin, root, pki, plant)
    record = {"name": name}
    try:
        run.start_flux()
        events0, argv0 = 0, 0
        run.start_sentinel()
        connected = run.coolify.wait_event(lambda e: e.get("event") == "connected", 0, 60)
        if not connected:
            raise RuntimeError("sentinel never connected; see %s/sentinel.log" % root)
        run.settle(quiet=1.0, limit=8)
        with run.coolify.lock:
            startup_events = [dict(e) for e in run.coolify.events]
        run.steps.append({"name": "startup + connected", "http": [], "ids": [],
                          "events": startup_events, "argv": run.argv_lines()})
        with open(pki["ca"]) as f:
            script(run, f.read())
        run.sentinel.send_signal(signal.SIGTERM)
        events0, argv0 = run.marks()
        try:
            run.sentinel.wait(15)
        except subprocess.TimeoutExpired:
            pass
        run.settle(quiet=1.0, limit=6)
        with run.coolify.lock:
            shutdown_events = [dict(e) for e in run.coolify.events[events0:]]
        run.steps.append({"name": "shutdown (SIGTERM)", "http": [], "ids": [],
                          "events": shutdown_events, "argv": run.argv_lines()[argv0:],
                          "exit": run.sentinel.returncode})
    finally:
        run.stop()
    record["steps"] = run.steps
    record["journal"] = run.journal()
    record["assignments"] = run.coolify.assignments
    record["fs"] = run.upper_tree()
    record["trust"] = {f: open(os.path.join(run.trust, f), "rb").read().decode(errors="replace")
                       for f in sorted(os.listdir(run.trust))}
    log("  %s: %d steps, %d journal rows, %d tool calls, %d events" % (
        name, len(run.steps), len(record["journal"] or []), len(run.argv_lines()),
        len(run.coolify.events)))
    return record


def first_difference(a, b, path="$"):
    if type(a) is not type(b):
        return "%s: %r vs %r" % (path, a, b)
    if isinstance(a, dict):
        for k in list(a) + [k for k in b if k not in a]:
            if k not in a or k not in b:
                return "%s.%s: %s" % (path, k, "missing in pairing" if k not in b else "extra in pairing")
            d = first_difference(a[k], b[k], "%s.%s" % (path, k))
            if d:
                return d
        if list(a) != list(b):
            return "%s: key order %s vs %s" % (path, list(a), list(b))
        return None
    if isinstance(a, list):
        for i, (x, y) in enumerate(zip(a, b)):
            d = first_difference(x, y, "%s[%d]" % (path, i))
            if d:
                return d
        if len(a) != len(b):
            extra = a[len(b):] if len(a) > len(b) else b[len(a):]
            return "%s: length %d vs %d; first unmatched: %s" % (
                path, len(a), len(b), json.dumps(extra[0])[:300])
        return None
    if a != b:
        return "%s: %s vs %s" % (path, json.dumps(a)[:300], json.dumps(b)[:300])
    return None


KINDS = ("http", "events", "argv", "journal")
# Steps whose tool calls come from concurrent startup or shutdown tasks.
CONCURRENT_STEPS = {"startup + connected", "shutdown (SIGTERM)"}


def compare(baseline, other):
    """{step: {kind: difference or None}} and {artifact: difference or None}."""
    base_steps, base_whole = baseline
    steps, whole = other
    result = {}
    by_name = {s["name"]: s for s in steps}
    for b in base_steps:
        o = by_name.get(b["name"])
        if o is None:
            result[b["name"]] = {k: "step missing" for k in KINDS}
            continue
        result[b["name"]] = {k: first_difference(b[k], o[k]) for k in KINDS}
    whole_result = {k: first_difference(base_whole[k], whole[k]) for k in base_whole}
    return result, whole_result


def main_run(argv):
    import argparse
    parser = argparse.ArgumentParser(prog="diff-control.sh")
    parser.add_argument("--rust-sentinel", default=os.path.join(REPO, "target/release/sentinel"))
    parser.add_argument("--rust-flux", default=os.path.join(REPO, "target/release/flux"))
    parser.add_argument("--go-sentinel", default="/tmp/xe/sentinel")
    parser.add_argument("--go-flux", default="/tmp/xe/flux")
    parser.add_argument("--pairings", default="rust+rust,go+go,go+rust,rust+go",
                        help="sentinel+flux pairs; the first is the baseline")
    parser.add_argument("--plant", default="",
                        help="STEP: make the fake podman answer differently for every pairing "
                             "but the baseline (supported: container.logs)")
    parser.add_argument("--keep", action="store_true", help="keep the workdir on success")
    args = parser.parse_args(argv)
    if os.geteuid() != 0:
        sys.exit("diff-control needs root (mount namespace and overlayfs)")
    bins = {"rust": (args.rust_sentinel, args.rust_flux), "go": (args.go_sentinel, args.go_flux)}
    for path in [p for pair in bins.values() for p in pair]:
        if not os.access(path, os.X_OK):
            sys.exit("missing binary %s\n  cargo build --release -p sentinel -p flux "
                     "--features sentinel/traffic\n  go build -o /tmp/xe/ ./cmd/sentinel ./cmd/flux" % path)
    pairings = args.pairings.split(",")
    if len(set(pairings)) != len(pairings):  # a self-comparison: rust+rust,rust+rust
        pairings = ["%s#%d" % (p, i) if pairings.count(p) > 1 else p for i, p in enumerate(pairings)]
    work = tempfile.mkdtemp(prefix="diff-control.")
    log = lambda msg: print(msg, flush=True)
    log("workdir %s" % work)
    pki = make_pki(os.path.join(work, "pki"))
    rendered, raw = {}, {}
    for i, pairing in enumerate(pairings):
        s_kind, f_kind = pairing.split("#")[0].split("+")
        plant = args.plant if i > 0 else ""
        record = run_pairing(pairing, bins[s_kind][0], bins[f_kind][1],
                             os.path.join(work, "%d-%s" % (i, pairing)), pki, plant, log)
        raw[pairing] = record
        rendered[pairing] = render(record)
        with open(os.path.join(work, pairing + ".rendered.json"), "w") as f:
            json.dump({"steps": rendered[pairing][0], "whole": rendered[pairing][1]}, f, indent=1)
        with open(os.path.join(work, pairing + ".raw.json"), "w") as f:
            json.dump(record, f, indent=1, default=lambda v: v.hex() if isinstance(v, bytes) else str(v))
    baseline = pairings[0]
    failed = 0
    details = []
    others = pairings[1:]
    print()
    print("%-48s %s" % ("step  (baseline %s)" % baseline, "  ".join("%-16s" % p for p in others)))
    results = {p: compare(rendered[baseline], rendered[p]) for p in others}
    for step in [s["name"] for s in rendered[baseline][0]]:
        cells = []
        for p in others:
            diff = results[p][0][step]
            bad = [k for k in KINDS if diff[k]]
            cells.append("%-16s" % ("PASS" if not bad else "FAIL(" + ",".join(bad) + ")"))
            for k in bad:
                failed += 1
                details.append("%s / %s / %s: %s" % (p, step, k, diff[k]))
        print("%-48s %s" % (step[:48], "  ".join(cells)))
    for artifact in rendered[baseline][1]:
        cells = []
        for p in others:
            diff = results[p][1][artifact]
            cells.append("%-16s" % ("PASS" if not diff else "FAIL"))
            if diff:
                failed += 1
                details.append("%s / %s: %s" % (p, artifact, diff))
        print("%-48s %s" % (artifact[:48], "  ".join(cells)))
    if details:
        print("\nDifferences (baseline value first):")
        for d in details:
            print("  " + d)
    print("\n%s: %d difference(s); artifacts in %s" % ("FAIL" if failed else "PASS", failed, work))
    if not failed and not args.keep:
        shutil.rmtree(work)
    return 1 if failed else 0


def main():
    if len(sys.argv) >= 2 and sys.argv[1] == "fake-tool":
        log_path, plant_path, name = sys.argv[2:5]
        sys.exit(fake_tool(log_path, plant_path, name, sys.argv[5:]))
    if len(sys.argv) >= 2 and sys.argv[1] == "run":
        sys.exit(main_run(sys.argv[2:]))
    sys.exit(__doc__)


if __name__ == "__main__":
    main()
