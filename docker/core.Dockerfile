# findex-core: the core server (Agent sync, Catalog, Search Engine, HTTP API) plus the bundled
# Modules as files. Build from the repo root: docker build -f docker/core.Dockerfile -t findex-core .
#
# Volume /data: Catalog, keys, and /data/modules (installed Modules and their state files).
# Put it on an SSD/pool path, not a FUSE user share.
# Modules are not installed by default: the image carries them in /opt/findex/modules; install
# one with `cp /opt/findex/modules/compat_mcp.wasm /data/modules/` and enable it
# (https://findex-search.github.io/operations).
#
# Image tags are pinned to a major line here; pin digests before a release.
FROM rust:1-bookworm AS build
WORKDIR /src
# Install the toolchain rust-toolchain.toml asks for (with the wasm32-wasip2 target) in its own
# layer, so source changes don't download it again.
COPY rust-toolchain.toml ./
RUN rustup show active-toolchain || rustup toolchain install
COPY . .
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target,sharing=locked \
    cargo build --release --locked -p findex-server \
 && mkdir -p /out \
 && cp target/release/findex-server /out/
# First-party Modules, from their repos' releases.
ARG ETP_VERSION=v0.1.0
ARG MCP_VERSION=v0.1.0
ADD https://github.com/findex-search/findex-module-compat-etp/releases/download/${ETP_VERSION}/compat_etp.wasm /out/modules/
ADD https://github.com/findex-search/findex-module-compat-mcp/releases/download/${MCP_VERSION}/compat_mcp.wasm /out/modules/

FROM debian:bookworm-slim
RUN useradd --system --uid 10001 --home-dir /data findex \
 && mkdir -p /data/modules && chown -R findex /data
COPY --from=build /out/findex-server /usr/local/bin/findex-server
COPY --from=build /out/modules /opt/findex/modules
USER findex
# A bind-mounted /data must be writable by uid 10001 (chown it, or run with --user).
# The server stops cleanly on SIGINT.
STOPSIGNAL SIGINT
ENV FINDEX_DATA_DIR=/data \
    FINDEX_HTTP_BIND=0.0.0.0:8480
VOLUME /data
EXPOSE 8480
HEALTHCHECK --interval=30s --timeout=5s CMD ["findex-server", "healthcheck"]
ENTRYPOINT ["findex-server"]
