#!/usr/bin/env bash
set -euo pipefail

state=/run/osdns-dbus-test
export DBUS_SYSTEM_BUS_ADDRESS=unix:path=/run/dbus/system_bus_socket
export OSDNS_TEST_INTERFACE=osdns-ci
export OSDNS_ALLOW_SYSTEM_MUTATION=1
unset OSDNS_LAB_BACKEND
export RES_OPTIONS="attempts:1 timeout:1"

wait_for() {
    for _ in {1..100}; do
        if "$@"; then return; fi
        sleep .05
    done
    return 1
}

start_bus() {
    dbus-daemon --config-file="$state/bus.conf" --nofork >"$state/bus.log" 2>&1 &
    echo "$!" >"$state/bus.pid"
    wait_for test -S /run/dbus/system_bus_socket || { cat "$state/bus.log"; return 1; }
}

start_service() {
    case "$OSDNS_DBUS_BACKEND" in
        resolved)
            /usr/lib/systemd/systemd-resolved >"$state/service.log" 2>&1 &
            service=org.freedesktop.resolve1
            ;;
        nm)
            NetworkManager --no-daemon --config="$state/nm.conf" >"$state/service.log" 2>&1 &
            service=org.freedesktop.NetworkManager
            ;;
    esac
    echo "$!" >"$state/service.pid"
    wait_for busctl --quiet status "$service" >/dev/null 2>&1 || { cat "$state/service.log"; return 1; }
    if [[ $OSDNS_DBUS_BACKEND == nm ]]; then
        if ! nmcli -g NAME connection show | grep -Fxq "$OSDNS_TEST_INTERFACE"; then
            nmcli connection add type dummy ifname "$OSDNS_TEST_INTERFACE" con-name "$OSDNS_TEST_INTERFACE" \
                ipv4.method manual ipv4.addresses 192.0.2.10/24 ipv4.dns 192.0.2.53 ipv6.method disabled
        fi
        nmcli connection up "$OSDNS_TEST_INTERFACE"
    fi
}

stop_process() {
    local pid
    pid=$(<"$state/$1.pid")
    if [[ -e /proc/$pid ]]; then kill "$pid"; fi
    wait_for test ! -e "/proc/$pid"
}

inside_fixture() {
    [[ -f $state/mount-namespace && $(<"$state/mount-namespace") == "$(readlink /proc/self/ns/mnt)" ]]
}

case "$1" in
    stop-service)
        inside_fixture
        stop_process service
        exit
        ;;
    start-service)
        inside_fixture
        if [[ $OSDNS_DBUS_BACKEND == nm ]] && ip link show "$OSDNS_TEST_INTERFACE" >/dev/null 2>&1; then
            ip link delete "$OSDNS_TEST_INTERFACE"
        fi
        start_service
        exit
        ;;
    resolved-use-stub)
        inside_fixture
        ln -sfn /run/systemd/resolve/stub-resolv.conf /etc/resolv.conf
        exit
        ;;
    resolved-use-foreign)
        inside_fixture
        rm -f /etc/resolv.conf
        printf 'nameserver 192.0.2.53\n' >/etc/resolv.conf
        exit
        ;;
    restart-service|restart-bus|stop-bus|restart-nm-no-dns|restart-nm-default)
        inside_fixture
        if [[ $1 == restart-bus || $1 == stop-bus ]]; then
            stop_process bus
            rm -f /run/dbus/system_bus_socket
        fi
        stop_process service
        if [[ $1 == stop-bus ]]; then exit; fi
        case "$1" in
            restart-nm-no-dns) sed -i 's/^dns=.*/dns=none/' "$state/nm.conf" ;;
            restart-nm-default) sed -i 's/^dns=.*/dns=default/' "$state/nm.conf" ;;
        esac
        if [[ $OSDNS_DBUS_BACKEND == nm ]] && ip link show "$OSDNS_TEST_INTERFACE" >/dev/null 2>&1; then
            ip link delete "$OSDNS_TEST_INTERFACE"
        fi
        if [[ $1 == restart-bus ]]; then start_bus; fi
        start_service
        exit
        ;;
    resolved|resolved-transition|nm|nm-transition|nm-resolved)
        exec unshare --mount --net --uts --ipc --pid --fork --kill-child --mount-proc bash "$0" isolated "$@"
        ;;
    isolated)
        [[ $$ == 1 ]]
        shift
        export OSDNS_DBUS_BACKEND=$1
        if [[ $1 == resolved-transition ]]; then
            export OSDNS_DBUS_BACKEND=resolved OSDNS_LAB_BACKEND=resolved
        elif [[ $1 == nm-transition ]]; then
            export OSDNS_DBUS_BACKEND=nm OSDNS_LAB_BACKEND=nm
        elif [[ $1 == nm-resolved ]]; then
            export OSDNS_DBUS_BACKEND=nm OSDNS_LAB_BACKEND=nm-resolved
        fi
        export OSDNS_DBUS_TEST_CONTROL
        OSDNS_DBUS_TEST_CONTROL=$(realpath "$0")
        ;;
    *) exit 2 ;;
esac

mount --make-rprivate /
mount -t sysfs sysfs /sys
mount -t tmpfs tmpfs /run
mount -t tmpfs tmpfs /var/lib
mkdir -p "$state" /run/dbus
readlink /proc/self/ns/mnt >"$state/mount-namespace"
mkdir "$state/etc" "$state/work"
mount -t overlay overlay -o "lowerdir=/etc,upperdir=$state/etc,workdir=$state/work" /etc
cat >"$state/bus.conf" <<'EOF'
<busconfig>
    <type>system</type>
    <listen>unix:path=/run/dbus/system_bus_socket</listen>
    <auth>EXTERNAL</auth>
    <policy context="default">
        <allow user="*"/>
        <allow own="*"/>
        <allow send_destination="*"/>
        <allow receive_sender="*"/>
    </policy>
</busconfig>
EOF

ip link set lo up
if [[ $OSDNS_DBUS_BACKEND == resolved ]]; then
    bash "$0" resolved-use-foreign
    mkdir -p /run/systemd/resolve/netif
    chown -R systemd-resolve:systemd-resolve /run/systemd/resolve
    ip link add "$OSDNS_TEST_INTERFACE" type dummy
    ip link set "$OSDNS_TEST_INTERFACE" up
    test_filter=matrix_systemd_resolved_lifecycle
    if [[ ${OSDNS_LAB_BACKEND:-} == resolved ]]; then
        echo disposable-netns >/run/osdns-lab
        bash "$0" resolved-use-stub
        sed -i '/^hosts:/d' /etc/nsswitch.conf
        printf 'hosts: files dns\n' >> /etc/nsswitch.conf
        ip addr add 192.0.2.53/32 dev lo
        ip addr add 198.51.100.53/32 dev lo
        ip addr add 10.0.0.1/24 dev "$OSDNS_TEST_INTERFACE"
        ip -6 addr add 2001:db8:1::1/64 dev "$OSDNS_TEST_INTERFACE" nodad
        ip route add default dev "$OSDNS_TEST_INTERFACE" metric 10
        ip link add osdns-new type dummy
        ip link set osdns-new up
        ip addr add 10.1.0.1/24 dev osdns-new
        ip -6 addr add 2001:db8:2::1/64 dev osdns-new nodad
        test_filter=linux::resolved_rebind
    fi
else
    # Never auto-activate host keyfiles or let a pre-existing dummy profile
    # supply DNS in this namespace. Persist only this test's own connection.
    for directory in /etc/NetworkManager/system-connections /etc/netplan; do
        mkdir -p "$directory"
        mount -t tmpfs -o mode=0700 tmpfs "$directory"
    done
    cat >"$state/nm.conf" <<'EOF'
[main]
plugins=keyfile
dns=default
rc-manager=unmanaged
auth-polkit=false
[connectivity]
enabled=false
EOF
    test_filter=matrix_network_manager_lifecycle
    if [[ ${OSDNS_LAB_BACKEND:-} == nm* ]]; then
        echo disposable-netns >/run/osdns-lab
        sed -i 's/^rc-manager=.*/rc-manager=file/' "$state/nm.conf"
        printf '\n[keyfile]\nunmanaged-devices=interface-name:lo\n' >> "$state/nm.conf"
        rm -f /etc/resolv.conf
        sed -i '/^hosts:/d' /etc/nsswitch.conf
        printf 'hosts: files dns\n' >> /etc/nsswitch.conf
        ip addr add 192.0.2.53/32 dev lo
        ip addr add 198.51.100.53/32 dev lo
        test_filter=linux::nm_rebind
        if [[ $OSDNS_LAB_BACKEND == nm-resolved ]]; then
            sed -i 's/^dns=.*/dns=systemd-resolved/;s/^rc-manager=.*/rc-manager=unmanaged/' "$state/nm.conf"
            mkdir -p /run/systemd/resolve/netif
            chown -R systemd-resolve:systemd-resolve /run/systemd/resolve
            bash "$0" resolved-use-stub
            test_filter=linux::delegated_dns
        fi
        diagnose_nm() {
            nmcli -t -f NAME,DEVICE,TYPE,FILENAME connection show --active || :
            nmcli -f GENERAL.DEVICE,IP4.DNS,IP6.DNS device show || :
            busctl get-property org.freedesktop.NetworkManager /org/freedesktop/NetworkManager/DnsManager org.freedesktop.NetworkManager.DnsManager Configuration || :
            cat /etc/resolv.conf || :
        }
        trap diagnose_nm ERR
    fi
fi

start_bus
if [[ ${OSDNS_LAB_BACKEND:-} == nm-resolved ]]; then
    /usr/lib/systemd/systemd-resolved >"$state/resolved.log" 2>&1 &
    wait_for busctl --quiet status org.freedesktop.resolve1 >/dev/null 2>&1 || { cat "$state/resolved.log"; exit 1; }
fi
start_service
# The caller built both targets before elevation. The isolated namespace
# only needs the runner and the archive, with no compiler or index access.
archive=$2
runner=$3
selection=()
binary=backend_matrix
if [[ -n ${OSDNS_LAB_BACKEND:-} ]]; then
    selection=(--run-ignored only)
    binary=dns_lab
fi
"$runner" nextest run --profile lab --archive-file "$archive" --no-tests fail \
    "${selection[@]}" -E "binary(=$binary) & test(=$test_filter)"
