"""Copies the pure render and parse functions of crates/control/src/network.rs
verbatim into src/extracted.rs, so main.rs can run them on cases.json.

Run from this directory: python3 extract.py ../../../../../crates/control/src/network.rs
"""
import re
import sys

NAMES = [
    "validate_interface", "valid_ipv4_cidr", "ipv4_in_cidr", "validate_wireguard",
    "safe_config_value", "render_wireguard", "render_peer", "reserved_host_port",
    "ipv4_network", "published_ports", "render_published_ports", "render_local_ports",
    "stale_port_entries", "render_firewall", "render_firewall_with", "render_corrosion", "corrosion_cluster_id",
    "valid_discovery_label", "nft_transaction", "corrosion_alive_member_count",
    "discovery_reverse_zones", "reverse_dns_zones", "discovery_resolver_commands",
    "corrosion_dns_unit", "parse_wireguard_config", "parse_firewall_snapshot",
    "parse_wireguard_dump",
]
STRUCTS = ["PublishedPort", "LocalPort", "TrackedConnection", "AppliedFirewall"]


def block(lines, start):
    depth, seen = 0, False
    for end in range(start, len(lines)):
        depth += lines[end].count("{") - lines[end].count("}")
        seen = seen or "{" in lines[end]
        if seen and depth == 0:
            return end
    raise SystemExit(f"unterminated block at {start}")


def item(lines, pattern):
    for i, line in enumerate(lines):
        if re.match(pattern, line):
            start = i
            while start > 0 and lines[start - 1].lstrip().startswith(("///", "#[")):
                start -= 1
            return "".join(lines[start:block(lines, i) + 1])
    raise SystemExit(f"missing {pattern}")


source = open(sys.argv[1]).read().split("#[cfg(test)]")[0]
lines = source.splitlines(keepends=True)
out = [line for line in lines if re.match(r"^(pub\(crate\) )?const ", line)]
# main.rs calls the private items, so every copied item and field is made
# pub(crate); the bodies stay byte-for-byte the same.
for name in STRUCTS:
    struct = item(lines, rf"^(pub\(crate\) )?struct {name}\b")
    struct = re.sub(r"^struct ", "pub(crate) struct ", struct, flags=re.M)
    out.append(re.sub(r"^    (\w+):", r"    pub(crate) \1:", struct, flags=re.M))
for name in NAMES:
    out.append(re.sub(r"^fn ", "pub(crate) fn ", item(lines, rf"^(pub\(crate\) )?fn {name}\b"), flags=re.M))
prelude = "#![allow(dead_code)]\nuse crate::types::*;\nuse sha2::{Digest, Sha256};\nuse std::time::Duration;\n\n"
open("src/extracted.rs", "w").write(prelude + "\n".join(out))
