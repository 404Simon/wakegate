FROM rust:1.100.1-alpine AS builder
RUN apk add --no-cache musl-dev cmake
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release --locked

FROM scratch
COPY --from=builder /src/target/release/wakegate /wakegate
USER 65534:65534
ENTRYPOINT ["/wakegate"]
