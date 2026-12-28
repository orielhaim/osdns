#!/usr/bin/env bash
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(mktemp -d)
trap 'rm -rf -- "$root"' EXIT
cp -a --no-preserve=ownership --reflink=auto "$1"/. "$root"/
# The chroot has no Rust toolchain. Nextest reads the workspace manifest
# and the packaged build metadata without mounting the source checkout.
install -m 644 "$2" "$root/dns.tar.zst"
install -m 755 "$4" "$root/cargo-nextest"
install -m 644 "$here/../../Cargo.toml" "$root/Cargo.toml"
install -m 644 "$here/../../.config/nextest.toml" "$root/nextest.toml"
install -m 755 "$here/setup.sh" "$root/lab-setup"
if [[ $3 = debian-legacy ]]; then
    install -m 644 "${OSDNS_LAB_DEBIAN_DEB:?supply an older Debian resolvconf package}" "$root/packages/legacy.deb"
fi
if [[ $3 = *-modern ]]; then
    install -m 644 "${OSDNS_LAB_OPENRESOLV_DEB:?supply an Openresolv package supporting -pp}" "$root/packages/modern.deb"
fi
userns=(--user --map-root-user)
if (( EUID == 0 )); then userns=(); fi
# The inner script expands positional parameters only after unshare.
# shellcheck disable=SC2016
unshare "${userns[@]}" --mount --net --pid --fork --kill-child --mount-proc bash -ec '
    root=$1
    mount --make-rprivate /
    ip link set lo up
    for address in 192.0.2.53 198.51.100.53 203.0.113.53; do ip address add "$address/32" dev lo; done
    ip -6 address add 2001:db8::53/128 dev lo nodad
    mount -t proc proc "$root/proc"
    mount -t sysfs sysfs "$root/sys"
    mount -t tmpfs -o mode=0755 tmpfs "$root/dev"
    for name in null zero urandom random; do
        touch "$root/dev/$name"
        mount --bind "/dev/$name" "$root/dev/$name"
    done
    ln -s /proc/self/fd "$root/dev/fd"
    exec chroot "$root" /usr/bin/env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME=/root LC_ALL=C /bin/bash /lab-setup "$2"
' bash "$root" "$3"
