"""Writes ../cases.json: seeded inputs for the Rust oracle and the Go test,
valid ones and ones one edit away from valid."""
import json
import random

rng = random.Random(20261207)
ODD = ["", " ", " ", " ", "\x7f", "\x00", "\t", "-x", "1.2.3.4/+8", "01.2.3.4", "1.2.3.4/033",
       "1.2.3.4/33", "1.2.3.4/-0", "::1", "1.2.3.4 ", "1.2.3.4/", "/8", "255.255.255.255/0", "0.0.0.0", "a.b"]


def pick(*options):
    return rng.choice(options)


def maybe(value, odd_rate=0.08):
    return rng.choice(ODD) if rng.random() < odd_rate else value


def workload_ip():
    return f"100.64.{rng.randrange(0, 3)}.{rng.randrange(1, 12)}"


def node_ip():
    return f"10.240.0.{rng.randrange(1, 6)}"


WORKLOADS = ["100.64.0.0/24", "100.64.1.0/24", "100.64.2.0/24"]


def mutate(value):
    """Replaces one leaf of value with an odd string or number, in place."""
    leaves = []

    def walk(node):
        items = node.items() if isinstance(node, dict) else enumerate(node)
        for key, child in items:
            if isinstance(child, (dict, list)):
                walk(child)
            else:
                leaves.append((node, key, child))

    walk(value)
    if not leaves:
        return value
    node, key, child = rng.choice(leaves)
    if isinstance(child, int):
        node[key] = rng.choice([0, 1, 65535, 65536, 300, 301, 8787, 4294967295])
    else:
        node[key] = rng.choice(ODD + [child + "x", child.upper(), "+" + child, child + "/8"])
    return value


def maybe_mutate(value, rate=0.35):
    return mutate(value) if rng.random() < rate else value


def firewall():
    workloads = rng.sample(WORKLOADS, rng.randrange(1, 4))
    if rng.random() < 0.2:
        workloads.append(pick("100.64.1.77/24", "100.64.0.5/32", "100.64.0.0/16"))
    inside = lambda: f"{rng.choice(workloads).split('/')[0].rsplit('.', 1)[0]}.{rng.randrange(1, 12)}"
    rules = []
    for _ in range(rng.randrange(0, 6)):
        protocol = pick("tcp", "udp", "icmp")
        rules.append({"source_ip": pick(inside(), node_ip()), "destination_ip": inside(), "protocol": protocol,
                      "port": 0 if protocol == "icmp" else pick(22, 5432, 8080, 65535)})
    ingress = [{"destination_ip": inside(), "protocol": pick("tcp", "udp"), "port": pick(80, 3000, 65535)}
               for _ in range(rng.randrange(0, 4))]
    stack = [{"source_ip": inside(), "destination_ip": inside()} for _ in range(rng.randrange(0, 4))]
    ports = []
    for _ in range(rng.randrange(0, 5)):
        host_port = pick(22, 2222, 5353, 8080, 9000, 30000, 65535, 7799, 7800, 51820)
        remote = rng.random() < 0.3
        ports.append({
            "protocol": pick("tcp", "udp"),
            "host_port": host_port,
            "destination_ip": node_ip() if remote else inside(),
            "container_port": host_port if remote else pick(22, 53, 5432),
            "source_cidrs": rng.sample(["203.0.113.77/24", "198.51.100.7/32", "203.0.113.0/24", "0.0.0.0/0"], rng.randrange(0, 3)),
        })
    return maybe_mutate({
        "revision": 3,
        "wireguard_port": 51820,
        "cluster_cidr": "10.240.0.0/24",
        "local_node_ip": node_ip(),
        "rules": rules,
        "wireguard_interface": pick("coolify0", "mesh0"),
        "flux_probe_host": "",
        "workload_cidrs": workloads,
        "ingress_rules": ingress,
        "stack_rules": stack,
        "published_ports": ports,
    }, 0.25)


def wireguard():
    peers = [{
        "public_key": f"peer-{i}",
        "endpoint": f"192.0.2.{i}:51820",
        "allowed_ips": rng.sample(["10.240.0.3/32", "100.64.1.0/24", "10.240.0.4/32", "100.64.0.0/24"], rng.randrange(1, 4)),
        "persistent_keepalive_seconds": pick(25, 0, 300),
    } for i in range(rng.randrange(0, 4))]
    return {"request": maybe_mutate({
        "interface": pick("coolify0", "mesh_0.a", "a" * 15),
        "address": "10.240.0.2/32",
        "listen_port": pick(51820, 1, 65535),
        "revision": pick(7, 1),
        "peers": peers,
        "flux_probe_host": pick("", "10.240.0.1"),
    }), "private_key": pick("private", " private \n", "private", "pri\nvate", "", "  ")}


def corrosion():
    return maybe_mutate({
        "version": "v1.0.0",
        "cluster_id": "cluster-one",
        "bind_address": pick("10.240.0.2", "10.240.0.9"),
        "peers": rng.sample(["10.240.0.3:8787", "10.240.0.4:08787", "10.240.0.5:8787"], rng.randrange(0, 3)),
        "node_dns_name": pick("worker-1", "Worker-1", "a" * 63, "w1"),
    }, 0.5)


cases = []
for _ in range(150):
    cases.append({"kind": "firewall", "input": firewall()})
for _ in range(150):
    cases.append({"kind": "wireguard", "input": wireguard()})
for _ in range(100):
    cases.append({"kind": "corrosion", "input": corrosion()})
for value in ["10.240.0.2", "0.0.0.0", "1.2.3.4/32", "", "010.1.1.1"]:
    cases.append({"kind": "dns_unit", "input": value})
for value in ["cluster-one", "", "x" * 255, "x" * 256, "é"]:
    cases.append({"kind": "cluster_id", "input": value})
for _ in range(40):
    cases.append({"kind": "local_ports", "input": {
        "ports": [{"protocol": pick("tcp", "udp"), "host_port": pick(22, 5432), "container_ip": workload_ip(),
                   "container_port": pick(22, 5432), "source_cidrs": rng.sample(["203.0.113.0/24", "198.51.100.7/32"], rng.randrange(0, 3)),
                   "network_subnet": pick("", "100.64.0.0/24", "100.64.1.0/24")} for _ in range(rng.randrange(0, 4))],
        "mesh": pick([], ["coolify0", "10.240.0.0/24"]),
    }})
for inet in (False, True):
    for bridge in (False, True):
        cases.append({"kind": "transaction", "input": {"snapshot": "table inet x {}\n", "inet": inet, "bridge": bridge}})
for _ in range(60):
    cases.append({"kind": "reverse_zones", "input": {
        "address": maybe(pick("10.0.0.130/32", "10.0.0.130"), 0.1),
        "peers": [maybe(pick("10.0.0.129/32", "100.64.1.0/24", "100.64.0.0/20", "172.16.0.0/12", "10.0.0.0/7", "1.2.3.4/0"), 0.1)
                  for _ in range(rng.randrange(0, 4))],
        "workload": [maybe(pick("100.64.0.0/24", "100.64.0.0/25", "100.64.0.0/31"), 0.1) for _ in range(rng.randrange(0, 3))],
    }})
for _ in range(20):
    cases.append({"kind": "resolver", "input": {"interface": maybe("mesh0", 0.2), "address": maybe(pick("10.0.0.130/32", "10.0.0.130", "0.0.0.0/32"), 0.2),
                                                 "zones": ["1.64.100.in-addr.arpa"]}})
for snapshot in [
    "table inet coolify_cluster {\n\tset workload_networks {\n\t\telements = { 100.64.0.0/24, 100.64.1.0/24,\n\t\t\t 100.64.2.5 }\n\t}\n\tchain input {\n\t\tiifname \"mesh0\" drop\n\t}\n}\n",
    "iifname \"../eth0\" set workload_networks { elements = { 100.64.0.0/24 } }",
    "iifname \"mesh0\"",
    "iifname \"mesh0\" set workload_networks { elements = { bogus, 1.2.3.4/+8 } }",
    "iifname \"mesh0\" set workload_networks { elements = { 1.2.3.4/+8, 1.2.3.5 } }",
]:
    cases.append({"kind": "snapshot", "input": snapshot})
for config in [
    "[Interface]\nAddress = 10.240.0.2/32\n[Peer]\nAllowedIPs = 10.240.0.3/32, bogus,100.64.1.0/24\r\n",
    "[Interface]\nAddress=10.240.0.2/24\n",
    "Address = 10.240.0.2/32\nAddress = 10.240.0.9/32\n",
    "PrivateKey = x=y\n",
]:
    cases.append({"kind": "wg_config", "input": config})
listing = ("tcp      6 117 SYN_SENT src=203.0.113.9 dst=192.0.2.10 sport=40000 dport=22222 [UNREPLIED] src=100.64.0.5 dst=203.0.113.9 sport=22 dport=40000 mark=0 use=1\n"
           "tcp      6 117 ESTABLISHED src=203.0.113.9 dst=192.0.2.10 sport=40001 dport=22222 src=100.64.0.6 dst=203.0.113.9 sport=22 dport=40001 use=1\n"
           "udp      17 29 src=203.0.113.9 dst=192.0.2.10 sport=5000 dport=5353 src=100.64.1.7 dst=203.0.113.9 sport=53 dport=5000 use=1\n"
           "udp      17 29 src=203.0.113.9 dst=192.0.2.10 sport=5001 dport=5353 src=192.0.2.10 dst=203.0.113.9 sport=5353 dport=5001\n"
           "tcp src=1 dst=2\n\n")
for protocol, destination in [("tcp", "100.64.0.6"), ("tcp", "100.64.0.5"), ("udp", "100.64.1.8"), ("udp", "100.64.1.7")]:
    cases.append({"kind": "stale", "input": {"listing": listing, "protocol": protocol, "destination": destination}})
for output, cluster in [('{"id": {"cluster_id": 42}, "state": "Alive"}{"id":{"cluster_id":42.0},"state":"Alive"}', 42),
                        ('{"id": {"cluster_id": 42}, "state": "Alive"} 7', 42),
                        ('{"id": {"cluster_id": 42}, "state": "Alive"} x "cluster_id": 42 "state": "Alive"', 42),
                        ('', 42), ('null', 42)]:
    cases.append({"kind": "alive", "input": {"output": output, "cluster": cluster}})
for dump in ["k\tpub\t51820\toff\npeer\tpsk\t1.2.3.4:5\t10.0.0.1/32,10.0.0.2/32\t-5\t1\t2\t3\n", "k\tpub\t+51820\toff\n",
             "k\tpub\tx\toff\n", "k\tpub\n", "", "k\tpub\t1\toff\npeer\tshort\n", "k\tpub\t1\toff\r\npeer\tp\t(none)\t(none)\t+0\t0\t0\toff\r\n"]:
    cases.append({"kind": "dump", "input": dump})

with open("../cases.json", "w") as out:
    out.write("[\n" + ",\n".join(json.dumps(case, ensure_ascii=False) for case in cases) + "\n]\n")
print(len(cases), "cases")
