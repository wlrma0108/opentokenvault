FROM rust:1-slim AS build
WORKDIR /src
COPY . .
RUN cargo build --release -p otv-proxy

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=build /src/target/release/otv-proxy /usr/local/bin/otv-proxy
ENV OTV_LISTEN=0.0.0.0:8080 OTV_AUDIT_LOG=/data/otv-audit.jsonl
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/otv-proxy", "serve"]
