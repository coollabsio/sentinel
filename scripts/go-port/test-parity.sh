#!/usr/bin/env bash
# Checks that every Rust test has a Go counterpart or a skip row.
#
#   scripts/go-port/test-parity.sh [crate]
#
# A Rust test fn `foo_bar` (any #[...test] attribute: #[test], #[tokio::test],
# ...) is covered when the crate's Go dirs (see PLAN.md layout) contain
# `func TestFooBar(` or a `.Run("foo_bar"` subtest in a *_test.go file, or
# docs/go-port/skipped-tests.md has a row `| <crate> | foo_bar | reason |`.
# Rust names are counted once per crate: the same fn name in two modules of
# one crate needs one Go test. Exits 1 when any test is missing.
set -euo pipefail

repo="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$repo"
skipfile=docs/go-port/skipped-tests.md

go_dirs() {
  case "$1" in
    sentinel) echo cmd/sentinel ;;
    flux) echo cmd/flux internal/flux ;;
    *) echo "internal/$1" ;;
  esac
}

rust_dirs() {
  case "$1" in
    sentinel) echo src tests ;;
    *) echo "crates/$1" ;;
  esac
}

all_crates() {
  echo sentinel
  for d in crates/*/; do
    c="$(basename "$d")"
    [ "$c" = sentinel-bench ] || echo "$c"
  done
}

# Prints one Rust test fn name per line (with repeats) for the given dirs.
rust_tests() {
  local files
  files="$(find "$@" -name '*.rs' 2>/dev/null | sort)"
  [ -n "$files" ] || return 0
  # shellcheck disable=SC2086
  awk '
    /^[[:space:]]*#\[[a-z_:]*test[a-z_:]*(\(.*\))?\][[:space:]]*$/ { pending = 1; next }
    pending && /^[[:space:]]*(pub(\([^)]*\))?[[:space:]]+)?(async[[:space:]]+)?fn[[:space:]]+[A-Za-z0-9_]+/ {
      sub(/^[[:space:]]*(pub(\([^)]*\))?[[:space:]]+)?(async[[:space:]]+)?fn[[:space:]]+/, "")
      match($0, /^[A-Za-z0-9_]+/)
      print substr($0, 1, RLENGTH)
      pending = 0
    }
  ' $files
}

# Prints every Go test fn name and subtest name found in the given dirs.
go_tests() {
  local files
  files="$(find "$@" -name '*_test.go' 2>/dev/null | sort)"
  [ -n "$files" ] || return 0
  # shellcheck disable=SC2086
  grep -hoE '^func Test[A-Za-z0-9_]*\(|\.Run\("[^"]+"' $files |
    sed -E 's/^func (Test[A-Za-z0-9_]*)\($/\1/; s/^\.Run\("(.*)"$/\1/' || true
}

skipped_tests() {
  [ -f "$skipfile" ] || return 0
  awk -F'|' -v crate="$1" '
    NF >= 4 {
      c = $2; n = $3
      gsub(/^[[:space:]`]+|[[:space:]`]+$/, "", c)
      gsub(/^[[:space:]`]+|[[:space:]`]+$/, "", n)
      if (c == crate) print n
    }
  ' "$skipfile"
}

# check <crate>: prints the summary line and missing names, returns 1 on a gap.
check() {
  local crate="$1" tmp
  tmp="$(mktemp -d)"
  # shellcheck disable=SC2046
  rust_tests $(rust_dirs "$crate") | sort >"$tmp/rust_all"
  sort -u "$tmp/rust_all" >"$tmp/rust"
  # shellcheck disable=SC2046
  go_tests $(go_dirs "$crate") | sort -u >"$tmp/go"
  skipped_tests "$crate" | sort -u >"$tmp/skip"

  awk -v gofile="$tmp/go" -v skipfile="$tmp/skip" -v outdir="$tmp" '
    function pascal(s,   parts, n, i, out) {
      n = split(s, parts, "_"); out = ""
      for (i = 1; i <= n; i++) out = out toupper(substr(parts[i], 1, 1)) substr(parts[i], 2)
      return out
    }
    BEGIN {
      while ((getline l < gofile) > 0) gonames[l] = 1
      while ((getline l < skipfile) > 0) skips[l] = 1
    }
    {
      if (("Test" pascal($0)) in gonames || $0 in gonames) print > (outdir "/covered")
      else if ($0 in skips) print > (outdir "/skipped")
      else print > (outdir "/missing")
    }
  ' "$tmp/rust"
  touch "$tmp/covered" "$tmp/skipped" "$tmp/missing"

  local total unique covered skipped missing dupnote=""
  total=$(wc -l <"$tmp/rust_all")
  unique=$(wc -l <"$tmp/rust")
  covered=$(wc -l <"$tmp/covered")
  skipped=$(wc -l <"$tmp/skipped")
  missing=$(wc -l <"$tmp/missing")
  if [ "$total" -ne "$unique" ]; then
    dupnote=" (unique names; $total fns, $((total - unique)) share a name with another module)"
  fi
  printf '%-11s rust=%d go=%d skipped=%d missing=%d%s\n' \
    "$crate" "$unique" "$covered" "$skipped" "$missing" "$dupnote"
  if [ "$total" -ne "$unique" ]; then
    uniq -d "$tmp/rust_all" | sed 's/^/  duplicate: /'
  fi
  sed 's/^/  missing: /' "$tmp/missing"
  rm -rf "$tmp"
  [ "$missing" -eq 0 ]
}

if [ $# -gt 1 ]; then
  echo "usage: $0 [crate]" >&2
  exit 2
fi
if [ $# -eq 1 ]; then
  if ! grep -qx -- "$1" <<<"$(all_crates)"; then
    echo "unknown crate '$1'; one of: $(all_crates | tr '\n' ' ')" >&2
    exit 2
  fi
  crates="$1"
else
  crates="$(all_crates)"
fi

status=0
for crate in $crates; do
  check "$crate" || status=1
done
exit "$status"
