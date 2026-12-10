# syntax=docker/dockerfile:1
# Bases are pinned by digest; Dependabot (docker) bumps tag and digest together.
FROM rust:1.100-bookworm@sha256:e8e9a26557403bec5a37ba8b0c3f57ec0992f984ade7dee820071ab418a86b85 AS chef
# cargo-chef splits the build in two: third-party dependencies (the AWS SDK, minutes of compile) in a
# layer keyed only by Cargo.toml/Cargo.lock, then our own crates. CI caches that layer, so an ordinary
# change recompiles only our code. The version is pinned; the cold result is the same binary.
RUN cargo install cargo-chef --version 0.1.78 --locked
WORKDIR /src

FROM chef AS planner
COPY . .
RUN cargo chef prepare --recipe-path recipe.json

FROM chef AS builder
COPY --from=planner /src/recipe.json recipe.json
RUN cargo chef cook --release --recipe-path recipe.json -p opsagent-brain --bin opsagent-brain
COPY . .
# No BuildKit cache mounts: api, worker and scheduler all build from this file.
RUN cargo build --release -p opsagent-brain --bin opsagent-brain \
    && cp target/release/opsagent-brain /opsagent-brain

# Debian 13: the registry scan's High findings (util-linux, pam, zlib, glibc) have no fix in
# Debian 12. The binary is built on 12 and runs on the newer glibc and OpenSSL 3 here.
FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
# Not distroless: the upgrade below needs a shell and apt.
# `upgrade`: take the security fixes Debian has shipped since the pinned base was built.
RUN apt-get update && apt-get upgrade -y \
    && apt-get install -y --no-install-recommends ca-certificates tzdata libssl3t64 \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --no-create-home opsagent
COPY --from=builder /opsagent-brain /usr/local/bin/opsagent-brain
WORKDIR /app
COPY templates ./templates
# The AWS RDS CA bundle, so DATABASE_URL can carry
# `?sslmode=verify-full&sslrootcert=/etc/ssl/rds/global-bundle.pem` (see deploy/README.md).
COPY deploy/backup/rds-global-bundle.pem /etc/ssl/rds/global-bundle.pem
USER opsagent
ENV APP_ENV=production PORT=3000
EXPOSE 3000
CMD ["opsagent-brain", "start"]
