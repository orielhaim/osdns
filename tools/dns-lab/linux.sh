#!/usr/bin/env bash
# Build the Rust test runner on Linux. Only a private copy of a Debian root
# is ever writable by the lab, in fresh user, network, PID and mount namespaces.
set -euo pipefail
cd "$(dirname "$0")/../.."
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
features=(--all-features)
if [[ ${1:-} == --features ]]; then
    features=(--no-default-features --features "${2:?supply the backend features}")
    shift 2
fi
cargo test --locked "${features[@]}" --test dns_lab --no-run --message-format=json >"$work/build.json"
binary=$(python3 -c 'import json,sys; print(next(m["executable"] for m in map(json.loads,open(sys.argv[1])) if m.get("executable") and m["target"]["name"] == "dns_lab"))' "$work/build.json")
docker build -t osdns-lab:040 - < tools/dns-lab/Dockerfile
container=$(docker create --network none osdns-lab:040 </dev/null | tr -d '\r')
trap 'docker rm -f "$container" >/dev/null; rm -rf -- "$work"' EXIT
mkdir "$work/debian"
docker export "$container" </dev/null | tar -x --no-same-owner -C "$work/debian"
profiles=("$@")
if (( ${#profiles[@]} == 0 )); then profiles=(direct debian openresolv dnsmasq unbound); fi
run=(bash)
if [[ ${GITHUB_ACTIONS:-} == true ]] && ! unshare --user --map-root-user --net true 2>/dev/null; then
    # Some disposable Actions runners restrict unprivileged user namespaces.
    # Keep the network, PID, filesystem and mount isolation in either case.
    run=(sudo -n bash)
fi
for profile in "${profiles[@]}"; do
    "${run[@]}" tools/dns-lab/namespace.sh "$work/debian" "$binary" "$profile"
done
