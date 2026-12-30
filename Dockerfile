# One Dockerfile builds every Go image:
#   default (last stage)  -> coollabsio/sentinel       (alpine + sentinel)
#   --target host         -> coollabsio/sentinel-host  (scratch + sentinel)
#   --target flux         -> coollabsio/flux           (alpine + flux)
#
# The builder runs on the build platform and cross-compiles for the target
# platform (GOOS/GOARCH from TARGETOS/TARGETARCH), so a multi-arch build never
# compiles under QEMU. The binaries are pure Go (CGO_ENABLED=0, modernc
# SQLite), so they are static and the same sentinel binary ships in the alpine
# image and in the scratch host image.

FROM --platform=$BUILDPLATFORM golang:1.27.5-alpine3.24 AS build
# `file` checks that the binaries are static.
RUN apk add --no-cache file
WORKDIR /src
ENV CGO_ENABLED=0
# Keyed only on go.mod and go.sum, so a source-only change skips this layer.
# The modules live in the layer, not in a cache mount: the registry cache
# (`cache-to: type=gha`) stores layers only, so a mount would leave every CI
# run downloading all modules again.
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
COPY protocol ./protocol
ARG TARGETOS
ARG TARGETARCH
# Sets internal/version.Version, shown by --version, in logs and by
# /api/version. An empty VERSION (main builds) leaves the release version from
# internal/version.Package. Declared after `go mod download`, so a new VERSION
# does not download the modules again.
ARG VERSION
ENV GOOS=$TARGETOS GOARCH=$TARGETARCH \
    GOFLAGS=-trimpath \
    LDFLAGS="-s -w -X github.com/coollabsio/sentinel/internal/version.Version=${VERSION}"

# One stage per binary: `--target flux` does not compile sentinel, and BuildKit
# builds both stages in parallel for the default target. The shared build
# cache mount keeps the common internal packages compiled once, and keeps
# local rebuilds incremental.
FROM build AS build-sentinel
RUN --mount=type=cache,target=/root/.cache/go-build \
    go build -ldflags "$LDFLAGS" -o /sentinel ./cmd/sentinel && \
    file /sentinel | grep -Eq 'static.*linked'

FROM build AS build-flux
RUN --mount=type=cache,target=/root/.cache/go-build \
    go build -ldflags "$LDFLAGS" -o /flux ./cmd/flux && \
    file /flux | grep -Eq 'static.*linked'

FROM scratch AS host
COPY --from=build-sentinel /sentinel /sentinel

FROM alpine:3.24 AS flux
RUN apk upgrade --no-cache && apk add --no-cache ca-certificates
COPY --from=build-flux /flux /usr/local/bin/flux
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/flux"]

# Default target: keep it last, so a plain `docker build .` builds it.
FROM alpine:3.24 AS sentinel

RUN apk upgrade --no-cache && apk add --no-cache ca-certificates tzdata curl

ENV PORT=8888

COPY --from=build-sentinel /sentinel /app/sentinel

RUN mkdir -p /app/db && chmod 750 /app/db

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD wget --no-verbose --tries=1 --spider "http://127.0.0.1:${PORT}/api/health" || exit 1

CMD ["/app/sentinel"]
