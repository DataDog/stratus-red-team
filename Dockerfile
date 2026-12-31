# syntax=docker/dockerfile:1
FROM golang:1.27.5-bookworm@sha256:d545147393d9f53226bb60624f0f53a6173493c9d3eb456ec800e15b9152036e AS builder
ARG VERSION=dev-snapshot
WORKDIR /build
COPY . /build
RUN mkdir -p /build/bin \
    && CGO_ENABLED=0 make BUILD_VERSION="${VERSION}"

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab AS runner
LABEL org.opencontainers.image.source="https://github.com/DataDog/stratus-red-team/"

# Stratus downloads Terraform and caches state under $HOME/.stratus-red-team;
# point writable paths to /tmp for UID 65532 (nonroot).
ENV HOME=/tmp \
    TMPDIR=/tmp \
    XDG_CACHE_HOME=/tmp/.cache

COPY --from=builder --chown=65532:65532 /build/bin/stratus /stratus
USER 65532:65532
ENTRYPOINT ["/stratus"]
CMD ["--help"]
