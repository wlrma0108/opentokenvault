# syntax=docker/dockerfile:1
# Same Debian release as the runtime image: a newer glibc here gives a binary
# that does not start there.
FROM rust:1.89-slim-bookworm AS build
WORKDIR /src
# Build dependencies first so source edits do not recompile the world.
COPY Cargo.toml Cargo.lock ./
COPY crates/otv-core/Cargo.toml crates/otv-core/
COPY crates/otv-proxy/Cargo.toml crates/otv-proxy/
COPY crates/otv-bench/Cargo.toml crates/otv-bench/
RUN for c in otv-core otv-proxy otv-bench; do mkdir -p crates/$c/src && echo "fn main(){}" > crates/$c/src/main.rs && touch crates/$c/src/lib.rs; done \
 && cargo build --release --locked -p otv-proxy || true
COPY crates crates
RUN touch crates/*/src/*.rs && cargo build --release --locked -p otv-proxy \
 && mkdir -p /data

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=build /src/target/release/otv-proxy /usr/local/bin/otv-proxy
# The audit volume must be writable by the nonroot user (uid 65532); a
# root-owned mount point makes the proxy fail at start.
COPY --from=build --chown=65532:65532 /data /data
ENV OTV_LISTEN=0.0.0.0:8080 OTV_AUDIT_LOG=/data/otv-audit.jsonl OTV_LOG_FORMAT=json
USER 65532:65532
EXPOSE 8080
VOLUME ["/data"]
# With TLS set OTV_HEALTH_URL=https://<name in the certificate>:8080/_otv/healthz
# and OTV_HEALTH_CA. Listening on 0.0.0.0 needs OTV_TLS_CERT and OTV_TLS_KEY,
# or an explicit OTV_ALLOW_PLAINTEXT=true.
HEALTHCHECK --interval=15s --timeout=4s --retries=3 \
  CMD ["/usr/local/bin/otv-proxy", "health"]
ENTRYPOINT ["/usr/local/bin/otv-proxy", "serve"]
