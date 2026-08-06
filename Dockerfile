# syntax=docker/dockerfile:1

# Pinned by digest/tag for reproducible builds across every client deployment.
# To upgrade deliberately: re-pull, grab the new digest with
# `docker inspect <image> --format '{{index .RepoDigests 0}}'`, update here,
# and re-run the full test suite before shipping the bump.

# ---- Stage 1: build cbomkit-theia from source (requires Go 1.26.1+) ----
FROM golang@sha256:1ecb7edf62a0408027bd5729dfd6b1b8766e578e8df93995b225dfd0944eb651 AS theia-build

RUN git clone --branch v1.1.2 --depth 1 https://github.com/cbomkit/cbomkit-theia.git /src/cbomkit-theia
WORKDIR /src/cbomkit-theia
RUN go mod download && go build -o /out/cbomkit-theia .

# ---- Stage 2: runtime, based on the official cdxgen image (cdxgen 12.7.0) ----
FROM ghcr.io/cyclonedx/cdxgen@sha256:98926bdc68417f3aa0ed68420ac5899c57baff35a842d6ca34cf9f8de8c0c9fa

USER root

COPY --from=theia-build /out/cbomkit-theia /usr/local/bin/cbomkit-theia
RUN chmod +x /usr/local/bin/cbomkit-theia

WORKDIR /app
COPY merge_cbom.py entrypoint.sh /app/
RUN chmod +x /app/entrypoint.sh

ENV SCAN_DIR=/workspace
ENV OUTPUT_DIR=/output

ENTRYPOINT ["/app/entrypoint.sh"]
