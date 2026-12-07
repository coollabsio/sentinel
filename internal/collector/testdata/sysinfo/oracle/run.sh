#!/bin/bash
# Runs a probe command inside a private mount namespace with fake /proc files.
# usage: run.sh <probe-cmd...>   (probe gets fake paths via FAKE_DIR)
set -e
F=/tmp/sysprobe/fake; mkdir -p $F
for n in stat meminfo loadavg uptime; do cp /proc/$n $F/$n; done
exec unshare -m bash -c '
for n in stat meminfo loadavg uptime; do mount --bind '$F'/$n /proc/$n; done
"$@"' _ "$@"
