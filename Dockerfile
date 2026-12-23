FROM rust:1.95-bookworm AS builder
WORKDIR /build

RUN apt-get update && apt-get install -y --no-install-recommends \
    clang \
    libclang-dev \
    cmake \
    pkg-config \
    libssl-dev \
    && rm -rf /var/lib/apt/lists/*

COPY . .
RUN cargo build --release --locked --bin trusttags-proxy

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    libssl3 \
    && rm -rf /var/lib/apt/lists/* \
    && useradd -m -u 1000 trusttags

COPY --from=builder /build/target/release/trusttags-proxy /usr/local/bin/trusttags-proxy
USER trusttags
WORKDIR /home/trusttags
EXPOSE 6433 8081
ENTRYPOINT ["/usr/local/bin/trusttags-proxy"]
CMD ["--demo"]
