# The latest stable Rust, on Debian 12 (bookworm) like the image the binary runs in.
FROM rust:bookworm AS builder

ARG GO_VERSION=1.26.12

RUN apt-get update && \
    apt-get install -y --no-install-recommends \
    clang \
    cmake \
    git \
    unzip \
    && rm -rf /var/lib/apt/lists/*

RUN curl -fsSL "https://go.dev/dl/go${GO_VERSION}.linux-$(dpkg --print-architecture).tar.gz" -o /tmp/go.tar.gz && \
    tar -C /usr/local -xzf /tmp/go.tar.gz && \
    rm /tmp/go.tar.gz

ENV PATH="/usr/local/go/bin:${PATH}"

WORKDIR /usr/src/app

COPY pt-build.sh ./pt-build.sh
COPY psiphon-build.sh ./psiphon-build.sh
COPY aether ./aether
COPY quiche ./quiche

WORKDIR /usr/src/app/aether

RUN bash ../pt-build.sh linux "$(dpkg --print-architecture)" /usr/src/app/aether/pt
RUN bash ../psiphon-build.sh linux "$(dpkg --print-architecture)" /usr/src/app/aether/pt

RUN cargo build --release --locked --features tor --bin aether && \
    mkdir -p /data && chown 65532:65532 /data

FROM gcr.io/distroless/cc-debian12:nonroot

WORKDIR /app

COPY --from=builder /usr/src/app/aether/target/release/aether /usr/local/bin/aether
COPY --from=builder /usr/src/app/aether/pt /usr/local/bin/pt
COPY --from=builder --chown=65532:65532 /data /data

ENV AETHER_SOCKS=0.0.0.0:1819
ENV AETHER_CONFIG=/data/aether.toml

VOLUME ["/data"]

EXPOSE 1819

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD ["/usr/local/bin/aether", "--healthcheck", "127.0.0.1:1819"]

ENTRYPOINT ["/usr/local/bin/aether"]
