# syntax=docker/dockerfile:1.7

FROM rust:1-slim-bookworm AS builder

WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends pkg-config ca-certificates && rm -rf /var/lib/apt/lists/*

# Cache dependencies separately from source edits.
COPY Cargo.toml Cargo.lock* ./
COPY migrations ./migrations
RUN mkdir -p src && echo "fn main() {}" > src/main.rs && cargo build --release && rm -rf src

COPY src ./src
RUN touch src/main.rs && cargo build --release --locked 2>/dev/null || cargo build --release

FROM debian:bookworm-slim AS runtime

RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl && rm -rf /var/lib/apt/lists/* \
    && useradd -r -u 10001 -m -d /app guardstore \
    && mkdir -p /data && chown -R guardstore:guardstore /data

WORKDIR /app
COPY --from=builder /app/target/release/guard-store /usr/local/bin/guard-store

USER guardstore
EXPOSE 33090
VOLUME ["/data"]

ENV GUARD_BIND_ADDR=0.0.0.0:33090 \
    GUARD_DATABASE_URL=sqlite:///data/guard-store.db?mode=rwc \
    RUST_LOG=guard_store=info,tower_http=info

HEALTHCHECK --interval=15s --timeout=5s --start-period=10s --retries=3 \
  CMD curl -fsS http://127.0.0.1:33090/v1/guard/health || exit 1

ENTRYPOINT ["/usr/local/bin/guard-store"]
