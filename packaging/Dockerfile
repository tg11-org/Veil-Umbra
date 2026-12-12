# Runtime image. Build from the repository root:
#   docker build -f packaging/Dockerfile -t veil-umbra .
FROM rust:1-bookworm AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release --locked

FROM debian:bookworm-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends unbound dns-root-data ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --system --no-create-home veil-umbra \
 && install -d -m 0700 -o veil-umbra -g veil-umbra /var/lib/veil-umbra /run/veil-umbra
COPY --from=build /src/target/release/veil-umbra /usr/bin/veil-umbra
COPY config/umbra.toml /etc/veil-umbra/umbra.toml
USER veil-umbra
VOLUME /var/lib/veil-umbra
ENTRYPOINT ["/usr/bin/veil-umbra"]
CMD ["run"]
