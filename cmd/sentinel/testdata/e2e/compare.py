#!/usr/bin/env python3
"""Compares what two sentinel runs wrote: SQLite tables and row counts,
push requests (shape and keys), API answers (keys) and the log archive.

    python3 -I compare.py WORKDIR
"""
import json
import pathlib
import sqlite3
import sys

work = pathlib.Path(sys.argv[1])
problems = []


def tables(db):
    if not db.exists():
        return None
    con = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
    names = [r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")]
    counts = {n: con.execute(f'SELECT COUNT(*) FROM "{n}"').fetchone()[0] for n in names}
    schema = {r[0]: r[1] for r in con.execute("SELECT name, sql FROM sqlite_master WHERE sql IS NOT NULL")}
    con.close()
    return counts, schema


def shape(value, path="$"):
    """Every key path of a JSON value, list items merged, with JSON types."""
    out = set()
    kind = {dict: "object", list: "array", str: "string", bool: "bool", type(None): "null"}.get(type(value), "number")
    out.add((path, kind))
    if isinstance(value, dict):
        for k, v in value.items():
            out |= shape(v, f"{path}.{k}")
    elif isinstance(value, list):
        for v in value:
            out |= shape(v, f"{path}[]")
    return out


def loosen(paths):
    """null and a concrete type are the same slot: a value can be absent at one sample."""
    return {p for p, _ in paths}


for db in ["metrics.sqlite", "analytics.sqlite", "commands.sqlite"]:
    a, b = tables(work / "A/data" / db), tables(work / "B/data" / db)
    print(f"\n## {db}")
    if a is None or b is None:
        print(f"  present: A={a is not None} B={b is not None}")
        if (a is None) != (b is None):
            problems.append(f"{db} exists on one side only")
        continue
    (ca, sa), (cb, sb) = a, b
    print(f"  {'table':32} {'A rows':>8} {'B rows':>8}")
    for name in sorted(set(ca) | set(cb)):
        ra, rb = ca.get(name, "-"), cb.get(name, "-")
        flag = ""
        if name not in ca or name not in cb:
            flag = "  <- table on one side only"
        elif (ra == 0) != (rb == 0):
            flag = "  <- empty on one side only"
        if flag:
            problems.append(f"{db}.{name}:{flag.strip('<- ')}")
        print(f"  {name:32} {ra:>8} {rb:>8}{flag}")
    if sa != sb:
        problems.append(f"{db}: schema SQL differs")
        print("  schema SQL differs")
    else:
        print("  schema SQL identical")

print("\n## push requests")
pushes = {}
for side in "AB":
    files = sorted((work / side / "sink").glob("*.json"))
    pushes[side] = [json.loads(f.read_text()) for f in files]
    print(f"  {side}: {len(files)} requests")
if not pushes["A"] or not pushes["B"]:
    problems.append("no push request on one side")
else:
    for field in ["method", "path", "version", "headers"]:
        va = {json.dumps(p[field]) for p in pushes["A"]}
        vb = {json.dumps(p[field]) for p in pushes["B"]}
        print(f"  {field}: A={sorted(va)} B={sorted(vb)}")
        if va != vb:
            problems.append(f"push {field} differs")
    sa = set().union(*(shape(json.loads(p["body"])) for p in pushes["A"]))
    sb = set().union(*(shape(json.loads(p["body"])) for p in pushes["B"]))
    only_a, only_b = loosen(sa) - loosen(sb), loosen(sb) - loosen(sa)
    print(f"  payload key paths: A={len(loosen(sa))} B={len(loosen(sb))} only A={sorted(only_a)} only B={sorted(only_b)}")
    types_a = {p: {t for q, t in sa if q == p} - {"null"} for p in loosen(sa)}
    types_b = {p: {t for q, t in sb if q == p} - {"null"} for p in loosen(sb)}
    mismatched = sorted(p for p in types_a.keys() & types_b.keys() if types_a[p] and types_b[p] and types_a[p] != types_b[p])
    print(f"  type mismatches: {mismatched}")
    if only_a or only_b or mismatched:
        problems.append("push payload shape differs")
    last = {s: json.loads(pushes[s][-1]["body"]) for s in "AB"}
    for s in "AB":
        names = sorted(c.get("name", "?") for c in last[s].get("containers", []))
        print(f"  {s} last payload: {len(names)} containers, top-level keys {sorted(last[s])}")
    if sorted(c.get("name") for c in last["A"]["containers"]) != sorted(c.get("name") for c in last["B"]["containers"]):
        problems.append("push container names differ")

print("\n## API answers")
for f in sorted((work / "A/api").glob("*.json")):
    g = work / "B/api" / f.name
    a, b = json.loads(f.read_text()), json.loads(g.read_text())
    sa, sb = loosen(shape(a["body"])), loosen(shape(b["body"]))
    same = a["status"] == b["status"] and sa == sb
    print(f"  {f.stem:28} status A={a['status']} B={b['status']} keys {'same' if sa == sb else 'DIFFER ' + str(sorted(sa ^ sb))}")
    if not same:
        problems.append(f"api {f.stem} differs")

print("\n## log archive")
def archive(side):
    root = work / side / "data" / "container-logs"
    return {str(p.relative_to(root)) for p in root.rglob("*") if p.is_file()} if root.exists() else set()


fa, fb = archive("A"), archive("B")
print(f"  A: {len(fa)} files, B: {len(fb)} files, same paths: {fa == fb}")
for side, files in (("A", fa), ("B", fb)):
    for f in sorted(files)[:3]:
        print(f"  {side} {f}: {(work / side / 'data/container-logs' / f).stat().st_size} bytes")
differing = [f for f in sorted(fa & fb)
             if (work / "A/data/container-logs" / f).read_bytes() != (work / "B/data/container-logs" / f).read_bytes()]
print(f"  byte-identical files: {len(fa & fb) - len(differing)}/{len(fa & fb)}")
if differing:
    problems.append(f"log archive contents differ: {differing[:5]}")
if fa != fb:
    problems.append(f"log archive files differ: only A {sorted(fa - fb)[:5]} only B {sorted(fb - fa)[:5]}")

print("\n## shutdown")
for side in "AB":
    print(f"  {side}: {(work / side / 'shutdown.txt').read_text().strip()}")

print("\nRESULT:", "MATCH" if not problems else "DIFFER")
for p in problems:
    print("  -", p)
sys.exit(1 if problems else 0)
