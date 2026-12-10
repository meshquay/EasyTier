#!/bin/bash
# Stop every process of this lab instance and delete its namespaces (<prefix>-*, default
# ftl-*). Safe to run any time; it touches nothing outside the <prefix>-* namespaces,
# /etc/netns/<prefix>-* and the instance's state directory (/run/ftlab for ftl,
# /run/ftlab-<prefix> otherwise). Other instances (other LAB_PREFIX values) are left alone.
set -u
[[ $(id -u) == 0 ]] || { echo "run as root" >&2; exit 1; }
LAB_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=lib/common.sh
. "$LAB_DIR/lib/common.sh"
# Helpers that run in the root namespace (the M4 capability watcher) are listed in pids.
if [[ -f $LAB_RUN/pids ]]; then
  for pid in $(awk '$1 == "capwatch" {print $2}' "$LAB_RUN/pids"); do kill "$pid" 2>/dev/null || true; done
fi
spaces=$(ip netns list 2>/dev/null | awk '{print $1}' | grep "^$LAB_PREFIX-" || true)
for ns in $spaces; do
  for pid in $(ip netns pids "$ns" 2>/dev/null); do kill "$pid" 2>/dev/null || true; done
done
sleep 0.5
for ns in $spaces; do
  for pid in $(ip netns pids "$ns" 2>/dev/null); do kill -9 "$pid" 2>/dev/null || true; done
done
for ns in $spaces; do
  ip netns delete "$ns" 2>/dev/null || true
  rm -rf "/etc/netns/$ns"
done
# Secrets and state live only here (tmpfs).
rm -rf "$LAB_RUN"
left=$(ip netns list 2>/dev/null | grep -c "^$LAB_PREFIX-" || true)
echo "cleanup ($LAB_PREFIX): removed $(wc -w <<<"$spaces") namespaces, $left left"
