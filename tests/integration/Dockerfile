# Test image for the offline integration suite (tests/integration/run.py).
# Building needs network access. Running does not: use `--network none`.
ARG BASE=debian:bookworm-slim

# A static program, so that one build runs on every distribution.
FROM rust:1-alpine AS build
RUN apk add --no-cache musl-dev
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release --locked

FROM ${BASE}
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      unbound nsd ldnsutils knot-dnsutils dnsperf tcpdump iproute2 openssl python3 procps \
 && rm -rf /var/lib/apt/lists/*
COPY --from=build /src/target/release/veil-umbra /usr/local/bin/
ENV VEIL_TEST_CONTAINER=1
COPY tests/integration /integration
ENTRYPOINT ["python3", "/integration/run.py"]
