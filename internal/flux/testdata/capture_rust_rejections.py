#!/usr/bin/env python3
"""Refreshes rust_json_rejections.json from the Rust Flux.

Usage: capture_rust_rejections.py <path to the Rust flux binary>

docs/go-port/oracles.md says how to get a Rust flux binary.

Starts the binary without TLS on local ports, posts the body of every case in
the fixture (add a case with any status and response) with the token "t",
and writes the status and body that the Rust Flux answered.
TestInternalAPIRejectsBodiesLikeTheRustFlux checks the Go Flux against them.
"""
import base64, json, os, pathlib, subprocess, sys, time, urllib.error, urllib.request

fixture_path = pathlib.Path(__file__).with_name("rust_json_rejections.json")
cases = json.loads(fixture_path.read_text())
port = 17251
environment = {
    "PATH": os.environ["PATH"],
    "FLUX_DEVELOPMENT_ALLOW_PLAINTEXT": "true",
    "FLUX_SIGNING_KEY_ID": "k",
    "FLUX_ISSUER": "i",
    "FLUX_SIGNING_PUBLIC_KEY": base64.b64encode(bytes(range(32))).decode(),
    "FLUX_INTERNAL_TOKEN": "t",
    "FLUX_INTERNAL_LISTEN_ADDR": f"127.0.0.1:{port}",
    "FLUX_LISTEN_ADDR": f"127.0.0.1:{port + 1}",
}
flux = subprocess.Popen([sys.argv[1]], env=environment, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
try:
    time.sleep(1)
    for case in cases:
        request = urllib.request.Request(
            f"http://127.0.0.1:{port}{case['path']}", data=base64.b64decode(case["body_base64"]), method="POST",
            headers={"Authorization": "Bearer t", "Content-Type": "application/json"})
        try:
            response = urllib.request.urlopen(request, timeout=5)
            case["status"], body = response.status, response.read()
        except urllib.error.HTTPError as error:
            case["status"], body = error.code, error.read()
        case["response"] = body.decode()
finally:
    flux.terminate()
    flux.wait()
fixture_path.write_text(json.dumps(cases, indent=1, ensure_ascii=False) + "\n")
print(f"captured {len(cases)} responses")
