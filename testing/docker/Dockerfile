# Unified test image for all FIPS integration test harnesses.
#
# Supports multiple modes via FIPS_TEST_MODE environment variable:
#   default        — static/basic: dnsmasq + sshd + iperf3 + http + fips
#   chaos          — above + ethernet interface wait loop + TCP ECN
#   sidecar        — config from env vars + iptables isolation + fips
#   tor-socks5     — dnsmasq + sshd + fips (tor daemon is separate container)
#   tor-directory  — dnsmasq + tor (directory mode) + wait for .onion + fips

# Pinned by digest, the same pin as DEBIAN13_SLIM in testing/base-images.env,
# which says why and how to move it.
FROM debian:trixie-slim@sha256:a72b4433de1cf7d6bae0c4cee74d0547f58601a643b3375f070c51600d63b6b2

RUN apt-get update && \
    apt-get install -y --no-install-recommends \
        iproute2 iputils-ping dnsutils \
        openssh-client openssh-server \
        dnsmasq iptables tor \
        iperf3 curl python3 nftables conntrack \
        tcpdump netcat-openbsd rsync && \
    rm -rf /var/lib/apt/lists/*

# SSH server, keys only. The firewall suite needs a listener on port 22; no
# test logs in. Root has no usable password, keeps Debian's prohibit-password
# default, and password logins are off for every account.
RUN mkdir -p /var/run/sshd && \
    ssh-keygen -A && \
    sed -i 's/UsePAM yes/UsePAM no/' /etc/ssh/sshd_config && \
    printf 'PasswordAuthentication no\n' > /etc/ssh/sshd_config.d/keys-only.conf

# dnsmasq: forward .fips to FIPS daemon, everything else to Docker DNS.
# no-negcache: a node that looks up a peer's hostname before Docker has
# registered it gets the host's upstream answer. Where that is an NXDOMAIN
# carrying an SOA, as public resolvers send, dnsmasq would cache it for the
# SOA's negative TTL and keep answering NXDOMAIN long after the peer is up.
RUN printf '%s\n' \
    'port=53' \
    'listen-address=127.0.0.1' \
    'bind-interfaces' \
    'server=/fips/::1#5354' \
    'server=127.0.0.11' \
    'no-resolv' \
    'no-negcache' \
    >> /etc/dnsmasq.conf

# native-echo and native-surface are the native datagram API's example
# programs, built as cargo examples rather than bins. The native-api harness
# runs native-echo as one end of a two-node check and native-surface as the
# assertion walk over the client's whole public surface, so the image carries
# both beside the daemon they talk to.
COPY fips fipsctl fipstop fips-gateway native-echo native-surface /usr/local/bin/
RUN chmod +x /usr/local/bin/fips /usr/local/bin/fipsctl /usr/local/bin/fipstop \
    /usr/local/bin/fips-gateway /usr/local/bin/native-echo \
    /usr/local/bin/native-surface

# Mirror systemd's RuntimeDirectory=fips so the daemon's resolver picks
# /run/fips/control.sock — matches production layout and the chaos sim
# harness probe path (testing/chaos/sim/control.py).
RUN mkdir -p /run/fips

# A `fips` group with a fixed gid, as the packages create. The daemon gives
# /run/fips and its sockets to the group named `fips` at every start, and
# skips that when no such group exists. The gid is fixed because where this
# image runs as a deployed node, a host process outside the container reads
# the control socket through a bind mount of /run/fips, and the host needs a
# group with the same gid to reach it.
RUN groupadd --system --gid 900 fips

# Static web page for HTTP server (chaos/static modes)
RUN printf 'Fuck IPs!\n' > /root/index.html

COPY resolv.conf /etc/resolv.conf
COPY entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod +x /usr/local/bin/entrypoint.sh

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
