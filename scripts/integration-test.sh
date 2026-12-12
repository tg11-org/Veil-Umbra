#!/usr/bin/env bash
# Builds the test image, then runs the integration tests in a container that
# has no network access. Arguments go to unittest, for example: Policy
# BASE selects the distribution, for example: BASE=ubuntu:22.04
set -euo pipefail
cd "$(dirname "$0")/.."
docker build --file tests/integration/Dockerfile --tag veil-umbra-test \
  --build-arg "BASE=${BASE:-debian:bookworm-slim}" .
# NET_ADMIN and NET_RAW apply to the container's own network namespace only.
docker run --rm --network none --cap-add NET_ADMIN --cap-add NET_RAW \
  --sysctl net.ipv6.conf.all.disable_ipv6=0 veil-umbra-test "$@"
