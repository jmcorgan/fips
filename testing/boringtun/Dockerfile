# Minimal boringtun-cli image for throughput benchmarking against FIPS.
# Userspace WireGuard (boringtun) + wireguard-tools + iperf3 in one
# image. Run two containers on a docker bridge, configure a WG peer
# between them, then iperf3 client→server across the tunnel.

FROM rust:1-bookworm AS build
# 0.6.0 (crates.io HEAD) is from 2022 and turns in ~1.7 Mbps in
# this harness, which is clearly broken. Build boringtun-cli from a cloudflare
# master commit instead; it has the post-0.6 perf fixes and the
# multi-threaded recv loop. The commit is pinned, so a rerun measures
# the same code; move it deliberately. 6dcc889a was master's tip on
# 2026-11-28.
ARG BORINGTUN_COMMIT=6dcc889a95ad82400932f785d874421d70308195
RUN git init -q /usr/src/boringtun \
    && git -C /usr/src/boringtun fetch -q --depth 1 \
        https://github.com/cloudflare/boringtun "${BORINGTUN_COMMIT}" \
    && git -C /usr/src/boringtun checkout -q FETCH_HEAD \
    && test "$(git -C /usr/src/boringtun rev-parse HEAD)" = "${BORINGTUN_COMMIT}" \
    && cargo install --locked --path /usr/src/boringtun/boringtun-cli

FROM debian:bookworm-slim
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        iperf3 \
        iproute2 \
        wireguard-tools \
        iputils-ping \
        netcat-openbsd \
        ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY --from=build /usr/local/cargo/bin/boringtun-cli /usr/local/bin/boringtun-cli
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh
ENTRYPOINT ["/entrypoint.sh"]
