# ── Build stage: compile FIPS from source ──
# Every base is pinned by digest, so a build of this example does not move
# when a tag is republished upstream; testing/base-images.env says how to
# move a pin, and testing/check-base-pins.sh checks them.
FROM rust:1.94-slim-trixie@sha256:cf09adf8c3ebaba10779e5c23ff7fe4df4cccdab8a91f199b0c142c53fef3e1a AS builder

# bluer (BLE) and rustables (nftables) are unconditional dependencies on
# glibc Linux: bluer needs the dbus headers, rustables runs bindgen
# (libclang) against the libnftnl headers.
RUN apt-get update && \
    apt-get install -y --no-install-recommends \
        pkg-config libdbus-1-dev libnftnl-dev libclang-dev clang && \
    rm -rf /var/lib/apt/lists/*

WORKDIR /build
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY crates ./crates
# fips-mesh's build.rs fails a build of this workspace without the inventory
# of ignored tests, which one of its lib tests reads.
COPY testing/ignored-tests.txt ./testing/

RUN cargo build --release && \
    cp target/release/fips target/release/fipsctl target/release/fipstop /usr/local/bin/

# ── Runtime stage ──
FROM debian:trixie-slim@sha256:a72b4433de1cf7d6bae0c4cee74d0547f58601a643b3375f070c51600d63b6b2

RUN apt-get update && \
    apt-get install -y --no-install-recommends \
        ca-certificates \
        iproute2 iputils-ping dnsutils dnsmasq iptables \
        openssh-client python3 \
        tcpdump netcat-openbsd curl iperf3 && \
    rm -rf /var/lib/apt/lists/*

# nak (Nostr Army Knife), at the version and SHA-256 the release workflows
# pin, by the script they install it with (amd64 and arm64 only).
COPY .github/scripts/install-nak.sh /tmp/install-nak.sh
RUN /tmp/install-nak.sh && rm /tmp/install-nak.sh && nak --version

# dnsmasq: forward .fips to FIPS daemon, everything else to Docker DNS
RUN printf '%s\n' \
    'port=53' \
    'listen-address=127.0.0.1' \
    'bind-interfaces' \
    'server=/fips/127.0.0.1#5354' \
    'server=127.0.0.11' \
    'no-resolv' \
    >> /etc/dnsmasq.conf

COPY --from=builder /usr/local/bin/fips /usr/local/bin/fipsctl /usr/local/bin/fipstop /usr/local/bin/

COPY examples/sidecar-nostr-relay/entrypoint.sh /entrypoint.sh

ENTRYPOINT ["/entrypoint.sh"]
