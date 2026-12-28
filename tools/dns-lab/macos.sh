#!/bin/bash
# Run only on a disposable Mac. Build as the caller, then elevate only
# the isolated native tests and loopback alias operations.
set -euo pipefail
if [[ $(uname -s) != Darwin || ${OSDNS_ALLOW_SYSTEM_MUTATION:-} != 1 || ${OSDNS_LAB_BACKEND:-} != disposable-macos ]]; then
    echo 'Requires explicit opt-in on a disposable Mac' >&2
    exit 2
fi
cd "$(dirname "$0")/../.."
v4=(192.0.2.53 198.51.100.53 203.0.113.53)
v6=2001:db8::53
if ifconfig -a | grep -Eq 'inet (192\.0\.2|198\.51\.100|203\.0\.113)\.53 |inet6 2001:db8::53[ %]'; then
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

test_binary() {
    cargo test --locked --all-features "$@" --no-run --message-format=json |
        jq -er 'select(.reason == "compiler-artifact" and .profile.test and .executable != null) | .executable'
}
library=$(test_binary --lib)
lab=$(test_binary --test dns_lab)
[[ -x $library && -x $lab ]]
added=0
added_v6=0
cleanup() {
    local failed=0
    if (( added_v6 )); then sudo /sbin/ifconfig lo0 inet6 "$v6" -alias || failed=1; fi
    while (( added )); do
        added=$((added-1))
        sudo /sbin/ifconfig lo0 inet "${v4[added]}" -alias || failed=1
    done
    if (( failed )); then echo 'Could not remove all lab aliases' >&2; exit 1; fi
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
for address in "${v4[@]}"; do
    sudo /sbin/ifconfig lo0 inet "$address" netmask 255.255.255.255 alias
    added=$((added+1))
done
sudo /sbin/ifconfig lo0 inet6 "$v6" prefixlen 128 alias
added_v6=1
sudo env "${settings[@]}" "$library" --ignored --exact platform::macos::session::tests::session_creation_and_detachment --nocapture
sudo env "${settings[@]}" "$lab" --ignored --exact macos::synthetic_selection --nocapture
