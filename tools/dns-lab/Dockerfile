FROM debian:trixie
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
    dnsmasq-base unbound dbus-daemon iproute2 procps lsb-base ca-certificates && \
    mkdir /packages && cd /packages && apt-get download resolvconf openresolv
