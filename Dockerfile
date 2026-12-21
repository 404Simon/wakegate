FROM rust:1.100.1-alpine AS builder
RUN apk add --no-cache musl-dev cmake
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
RUN mkdir src && echo 'fn main() {}' > src/main.rs && cargo build --release --locked
COPY src ./src
RUN touch src/*.rs && cargo build --release --locked

FROM scratch
COPY --from=builder /src/target/release/wakegate /wakegate
USER 65534:65534
ENTRYPOINT ["/wakegate"]
