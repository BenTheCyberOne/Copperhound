# syntax=docker/dockerfile:1

# ---- web UI ---------------------------------------------------------------
# Node 24 / npm 11: the lockfile is npm-11 generated; npm 10.9 hangs on it.
FROM node:26.15.1-bookworm-slim@sha256:91800df00693b328158b9ed5ed77eb28d63afdba500fed37789eed57dc17e214 AS web
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY web/ ./
# Help bundles the docs into the web build (web/src/help/docs.ts).
COPY docs/ /src/docs/
RUN npm run build

# ---- server binary --------------------------------------------------------
FROM rust:1.100-bookworm@sha256:ee8a3230f0354f37138a93947f3e75893448215e160623e125340aa2da114b1d AS build
WORKDIR /src
# cargo-auditable embeds the dependency list in the binary, so image scanners
# (syft, grype, trivy) see the Rust crates.
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    cargo install --locked cargo-auditable@0.7.8
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
# One target directory per platform: a multi-platform build runs this at once for each.
ARG TARGETPLATFORM
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,id=copperhound-target-$TARGETPLATFORM,target=/src/target \
    cargo auditable build --release --locked -p copperhound \
 && cp target/release/copperhound /copperhound

# ---- runtime --------------------------------------------------------------
FROM debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c
ARG VERSION=dev
ARG REVISION=unknown
LABEL org.opencontainers.image.title="CopperHound" \
      org.opencontainers.image.description="Attack-path analysis for Active Directory and Entra ID" \
      org.opencontainers.image.source="https://github.com/BenTheCyberOne/Copperhound" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.version="$VERSION" \
      org.opencontainers.image.revision="$REVISION"
RUN useradd --system --uid 10001 --home-dir /data copperhound \
 && mkdir -p /data /app \
 && chown copperhound:copperhound /data
COPY --from=build /copperhound /usr/local/bin/copperhound
COPY --from=web /src/web/dist /app/web
ENV COPPERHOUND_LISTEN=0.0.0.0:8080 \
    COPPERHOUND_DATA_DIR=/data \
    COPPERHOUND_WEB_DIR=/app/web \
    RUST_LOG=info,tower_http=warn
USER copperhound
VOLUME ["/data"]
EXPOSE 8080
HEALTHCHECK --interval=15s --timeout=5s --start-period=10s --retries=3 CMD ["copperhound", "healthcheck"]
ENTRYPOINT ["copperhound"]
CMD ["serve"]
