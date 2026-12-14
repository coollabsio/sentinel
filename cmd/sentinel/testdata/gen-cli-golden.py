#!/usr/bin/env python3
"""Records the Rust binary's answer to each command line in cli.json.

    python3 -I cmd/sentinel/testdata/gen-cli-golden.py ./sentinel-rust

docs/go-port/oracles.md says how to get a Rust sentinel binary.
"""
import json
import pathlib
import subprocess
import sys
import tempfile

ARGS = [
    [], ["--help"], ["-h"], ["--version"], ["-V"], ["-hV"], ["-Vh"], ["-V", "-V"],
    ["--help", "--verison"], ["--version", "--help"], ["--version", "extra"],
    ["--help=1"], ["--version=1"], ["--verison"], ["--vers"], ["--hepl"], ["--zon"],
    ["-x"], ["-"], ["--"], ["--", "foo"], ["foo"], ["x", "--help"],
    ["discovery"], ["discoverydns"], ["hlp"], ["he"],
    ["help"], ["help", "help"], ["help", "discovery-dns"], ["help", "foo"],
    ["help", "discovery-dns", "extra"], ["help", "discovery-dns", "--help"],
    ["help", "-h"], ["help", "--version"],
    ["discovery-dns"], ["discovery-dns", "--help"], ["discovery-dns", "-h"],
    ["discovery-dns", "--help=1"], ["discovery-dns", "-x"], ["discovery-dns", "-V"],
    ["discovery-dns", "help"], ["discovery-dns", "--", "x"],
    ["discovery-dns", "--bind", "x"], ["discovery-dns", "--bind="],
    ["discovery-dns", "--bind", "-"], ["discovery-dns", "--bind"],
    ["discovery-dns", "--bind", "--zone", "x"],
    ["discovery-dns", "--bind", "[fe80::1%eth0]:53"],
    ["discovery-dns", "--bind", "1.2.3.4:53", "--bogus"],
    ["discovery-dns", "--bind", "1.2.3.4:53", "extra"],
    ["discovery-dns", "--bind", "1.2.3.4:53", "--bind", "1.2.3.5:53"],
    ["discovery-dns", "--bind", "1.2.3.4:53", "--zon", "x"],
    ["discovery-dns", "--bind", "1.2.3.4:53", "--zone", "a", "--zon", "b"],
    ["discovery-dns", "--bnd", "1.2.3.4:53"], ["discovery-dns", "--corrosion"],
    ["discovery-dns", "--zone=a", "--hel"], ["discovery-dns", "--zone", "a"],
    ["discovery-dns", "--corrosion-config", "c", "--zone", "a"],
    ["discovery-dns", "--zone", "a", "--zone", "b"],
    ["discovery-dns", "--bind=1.2.3.4:53", "--zone"],
    ["discovery-dns", "--bind", "0.0.0.0:53"], ["discovery-dns", "--bind", "1.2.3.4:54"],
    ["discovery-dns", "--bind", "[::ffff:1.2.3.4]:53"],
    ["discovery-dns", "--bind", "1.2.3.4:53", "--zone", "."],
    ["discovery-dns", "--bind", "1.2.3.4:53", "--zone", ""],
    ["discovery-dns", "--bogus"], ["discovery-dns", "--zone", "a", "--bogus"],
    ["discovery-dns", "--zone", "a", "-x"], ["discovery-dns", "--bogus=1"],
    ["--verison=1"], ["--bogus=1"],
]

binary = str(pathlib.Path(sys.argv[1]).resolve())
workdir = tempfile.mkdtemp()
cases = []
for args in ARGS:
    done = subprocess.run([binary, *args], env={}, cwd=workdir, capture_output=True, timeout=10)
    cases.append({
        "args": args,
        "code": done.returncode,
        "stdout": done.stdout.decode(),
        "stderr": done.stderr.decode(),
    })
out = pathlib.Path(__file__).with_name("cli.json")
out.write_text(json.dumps(cases, indent=1) + "\n")
print(f"{len(cases)} cases -> {out}")
