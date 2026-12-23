# syntax=docker/dockerfile:1

# ---- web UI ---------------------------------------------------------------
# Node 24 / npm 11: the lockfile is npm-11 generated; npm 10.9 hangs on it.
FROM node:24.15.0-bookworm-slim@sha256:4e6b70dd6cbfc88c8157ba19aa3d9f9cce6ba4703576d55459e45efcbc9c5f5d AS web
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY web/ ./
# Help bundles the docs into the web build (web/src/help/docs.ts).
COPY docs/ /src/docs/
RUN npm run build

# ---- server binary --------------------------------------------------------
FROM rust:1.99-bookworm@sha256:e6f2cff35d0f309acf8433b4f05878ed77092602c5065cc81801177da0bb3a9c AS build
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
FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e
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
