# Test image for the offline integration suite (tests/integration/run.py).
# Building needs network access. Running does not: use `--network none`.
FROM rust:1-bookworm AS tools
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      unbound nsd ldnsutils knot-dnsutils dnsperf tcpdump iproute2 openssl python3 procps \
 && rm -rf /var/lib/apt/lists/*
RUN rustup component add rustfmt clippy

FROM tools AS test
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release --locked && install -m 0755 target/release/veil-umbra /usr/local/bin/
ENV VEIL_TEST_CONTAINER=1
COPY tests/integration /integration
ENTRYPOINT ["python3", "/integration/run.py"]
