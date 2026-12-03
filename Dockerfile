# syntax=docker/dockerfile:1

FROM oven/bun:1-alpine AS web-builder
WORKDIR /app/web
COPY web/ ./
RUN if [ -f package.json ]; then bun install --frozen-lockfile && bun run build; else echo "Using prebuilt web/dist"; fi

FROM rust:1.88-bookworm AS chef
RUN cargo install cargo-chef --locked
WORKDIR /app

FROM chef AS planner
COPY Cargo.toml Cargo.lock* ./
COPY crates ./crates
COPY --from=web-builder /app/web/dist ./web/dist
RUN cargo chef prepare --recipe-path recipe.json

FROM chef AS builder
COPY --from=planner /app/recipe.json recipe.json
RUN cargo chef cook --release --bin haruka-dns --recipe-path recipe.json
COPY Cargo.toml Cargo.lock* ./
COPY crates ./crates
COPY --from=web-builder /app/web/dist ./web/dist
RUN cargo build --release --bin haruka-dns

FROM debian:bookworm-slim AS runtime
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates tzdata \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY --from=builder /app/target/release/haruka-dns /usr/local/bin/haruka-dns
RUN mkdir -p /data
ENV HARUKA_DATA_DIR=/data
ENV HARUKA_API_LISTEN=0.0.0.0:9090
ENV HARUKA_LOG_LEVEL=info
VOLUME ["/data"]
EXPOSE 5335/udp 5335/tcp 853/tcp 8443/tcp 9090/tcp
ENTRYPOINT ["/usr/local/bin/haruka-dns"]
CMD ["--data-dir", "/data", "--api-listen", "0.0.0.0:9090"]
