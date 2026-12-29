#!/usr/bin/env bash
# All combinations of Linux backends. Inspect the active production graph,
# excluding dev dependencies (including the self dev-dependency for test-util).
set -euo pipefail
backends=(systemd-resolved network-manager debian-resolvconf openresolv resolv-conf)
for ((mask=0; mask<32; mask++)); do
    selected=()
    for bit in 0 1 2 3 4; do
        if ((mask & (1 << bit))); then selected+=("${backends[bit]}"); fi
    done
    args=(--no-default-features --locked)
    if ((mask)); then args+=(--features "${selected[*]}"); fi
    echo "Checking ${selected[*]:-no native backends}"
    cargo check --lib "${args[@]}"
    tree=$(cargo tree "${args[@]}" --edges normal,build --prefix none --no-dedupe --format '{p}|{f}' | sort -u)
    if ((mask & 3)); then
        for dep in netlink-packet-core netlink-packet-route netlink-sys zbus zruntime; do
            [[ $(grep -c "^$dep v" <<<"$tree") == 1 ]] || { echo "Expected one $dep generation"; exit 1; }
        done
        grep -Eq '^netlink-packet-route v1\.[^|]+\|address,link,route$' <<<"$tree"
    elif grep -Eq '^(zbus|zruntime|netlink-[^ ]+) v' <<<"$tree"; then
        echo "Unexpected Linux D-Bus or Netlink dependencies" >&2
        exit 1
    fi
    if (( (mask & 28) == 0 )) && grep -Eq '^(inotify|atomic-write-file|resolv-conf) v' <<<"$tree"; then
        echo "Unexpected filesystem backend dependency" >&2
        exit 1
    fi
done
