FROM rust:1.88-slim AS builder
WORKDIR /build
COPY . .
RUN cargo build --release -p neco-atproto-docker-pds

FROM debian:bookworm-slim
COPY --from=builder /build/target/release/pds /usr/local/bin/pds
VOLUME /data/pds
EXPOSE 2583
CMD ["pds"]
