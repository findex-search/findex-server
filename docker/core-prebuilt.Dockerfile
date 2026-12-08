# findex-core from binaries built outside Docker (glibc 2.41, Debian 13), for hosts that build in
# a toolchain container instead of inside `docker build`. Context: a folder holding
# `findex-server` and `modules/*.wasm` (see scripts/package-core.sh).
FROM debian:trixie-slim
RUN useradd --system --uid 10001 --home-dir /data findex \
 && mkdir -p /data/modules && chown -R findex /data
COPY findex-server /usr/local/bin/findex-server
COPY modules /opt/findex/modules
USER findex
ENV FINDEX_DATA_DIR=/data \
    FINDEX_HTTP_BIND=0.0.0.0:8480
VOLUME /data
EXPOSE 8480
STOPSIGNAL SIGINT
HEALTHCHECK --interval=30s --timeout=5s CMD ["findex-server", "healthcheck"]
ENTRYPOINT ["findex-server"]
