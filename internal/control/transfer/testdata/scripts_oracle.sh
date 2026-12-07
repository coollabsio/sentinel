#!/usr/bin/env bash
# Regenerates scripts.golden from the Rust database_dump.rs: the script
# constants, Engine, Compression and Format, and a main that prints every
# script with its arguments. Needs rustc; run from the repository root.
set -euo pipefail
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
src=crates/control/src/database_dump.rs
{
  sed -n '/^const SECRET/,/^\/\/\/ Where the archive comes from/p' "$src" | sed '$d'
  cat <<'RUST'
fn main() {
    let engines = [("postgresql", Engine::Postgresql), ("mysql", Engine::Mysql), ("mariadb", Engine::Mariadb), ("mongodb", Engine::Mongodb), ("redis", Engine::Redis), ("keydb", Engine::Keydb), ("dragonfly", Engine::Dragonfly)];
    for (name, engine) in engines {
        for database in ["", "app"] {
            for (mode, (script, args)) in [("dump", engine.script(false, database)), ("restore", engine.script(true, database)), ("sql", engine.sql_script(database))] {
                print!("=== {name} {mode} [{database}]\n{script}\n--- {}\n", args.join("\u{0}"));
            }
        }
    }
    let _ = (Compression::parse("x"), Format::parse("x"));
}
RUST
} > "$work/main.rs"
rustc --edition 2024 -A warnings -o "$work/oracle" "$work/main.rs"
"$work/oracle" > internal/control/transfer/testdata/scripts.golden
