#!/bin/bash
# Run only on a disposable Mac. Build as the caller, then elevate only
# the isolated native tests and loopback alias operations.
set -euo pipefail
if [[ $(uname -s) != Darwin || ${OSDNS_ALLOW_SYSTEM_MUTATION:-} != 1 || ${OSDNS_LAB_BACKEND:-} != disposable-macos ]]; then
    echo 'Requires explicit opt-in on a disposable Mac' >&2
    exit 2
fi
cd "$(dirname "$0")/../.."
if (( $# > 1 )) || [[ $# == 1 && ${1:-} != --smoke ]]; then
    echo "usage: $0 [--smoke]" >&2
    exit 2
fi
v4=(192.0.2.53 198.51.100.53 203.0.113.53)
v6=2001:db8::53
if [[ ${1:-} != --smoke ]] && ifconfig -a | grep -E 'inet (192\.0\.2|198\.51\.100|203\.0\.113)\.53 |inet6 2001:db8::53[ %]' >/dev/null; then
    echo 'Refusing to reuse an existing resolver address' >&2
    exit 2
fi
settings=(OSDNS_ALLOW_SYSTEM_MUTATION=1 OSDNS_LAB_BACKEND=disposable-macos)
if [[ -n ${OSDNS_LAB_CONTROL:-} ]]; then
    [[ $OSDNS_LAB_CONTROL = /* && -x $OSDNS_LAB_CONTROL ]] || {
        echo 'OSDNS_LAB_CONTROL must name an executable by absolute path' >&2
        exit 2
    }
    settings+=("OSDNS_LAB_CONTROL=$OSDNS_LAB_CONTROL")
fi

runner=$(command -v cargo-nextest)
work=$(mktemp -d)
added=0
added_v6=0
cleanup() {
    local failed=0
    if (( added_v6 )); then sudo /sbin/ifconfig lo0 inet6 "$v6" -alias || failed=1; fi
    while (( added )); do
        added=$((added-1))
        sudo /sbin/ifconfig lo0 inet "${v4[added]}" -alias || failed=1
    done
    rm -rf -- "$work" || failed=1
    if (( failed )); then echo 'Could not clean up the resolver lab' >&2; exit 1; fi
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
archive="$work/dns.tar.zst"
run_lab() {
    sudo env "${settings[@]}" "$runner" nextest run --profile lab --no-tests fail \
        --archive-file "$archive" "$@"
}
targets=(--lib --test dns_lab)
if [[ ${1:-} == --smoke ]]; then
    targets=(--lib --test backend_matrix --test macos)
fi
cargo nextest archive --locked --all-features "${targets[@]}" --archive-file "$archive"
if [[ ${1:-} == --smoke ]]; then
    run_lab -E 'binary(=backend_matrix) | binary(=macos)'
fi
for test_name in session_creation_and_detachment failed_compensation_tracks_only_surviving_session_keys session_key_disappears_on_process_exit; do
    run_lab --run-ignored only -E "test(=platform::macos::session::tests::$test_name)"
done
if [[ ${1:-} == --smoke ]]; then exit 0; fi

for address in "${v4[@]}"; do
    sudo /sbin/ifconfig lo0 inet "$address" netmask 255.255.255.255 alias
    added=$((added+1))
done
sudo /sbin/ifconfig lo0 inet6 "$v6" prefixlen 128 alias
added_v6=1
run_lab --run-ignored only -E 'binary(=dns_lab) & test(=macos::synthetic_selection)'
