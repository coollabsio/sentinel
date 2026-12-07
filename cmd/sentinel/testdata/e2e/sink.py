#!/usr/bin/env python3
"""HTTP sink for push requests: stores each request as <n>.json in OUTDIR.

    python3 -I sink.py PORT OUTDIR
"""
import http.server
import json
import pathlib
import sys

port, outdir = int(sys.argv[1]), pathlib.Path(sys.argv[2])
outdir.mkdir(parents=True, exist_ok=True)
count = 0


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_POST(self):
        global count
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        count += 1
        (outdir / f"{count:04d}.json").write_text(json.dumps({
            "method": self.command,
            "path": self.path,
            "version": self.request_version,
            "headers": sorted(k.lower() for k in self.headers.keys()),
            "body": body.decode(),
        }))
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"{}")

    def log_message(self, *args):
        pass


http.server.ThreadingHTTPServer(("127.0.0.1", port), Handler).serve_forever()
