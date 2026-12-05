# syntax=docker/dockerfile:1.7@sha256:a57df69d0ea827fb7266491f2813635de6f17269be881f696fbfdf2d83dda33e
# MailOS image: the server, the worker, the Postgres migrator and the
# bootstrap in one distroless nonroot image. The default target (server) has
# the server as its entrypoint; the others are chosen with `command`. The
# worker target is the same filesystem with the worker as its entrypoint, so
# CI publishes it as mailos-worker:
#
#   docker build -f deployments/Dockerfile -t mailos:dev --build-arg VERSION=$(git describe --tags --always) .
#   docker build -f deployments/Dockerfile --target worker -t mailos-worker:dev .
#   command: ["/app/mailos-worker"]
#   command: ["/app/mailos-migrate-postgres", "up"]
#   command: ["/app/mailos-bootstrap"]   (default templates, sending domain, test send)
#   command: ["/app/mailos-redact-auth-mail"]   (once after the persistence-masking migrations)
#   command: ["/app/mailos-verify-sent", ...]   (evidence custodian: check a copy against the sent hashes)
#
# Read-only root filesystem friendly: nothing is written at runtime. Mount an
# emptyDir at /tmp only if a future feature needs scratch space.

# -------- Build stage --------
FROM --platform=$BUILDPLATFORM golang:1.26.11-alpine@sha256:ecb67f987aa1a57794c91d19ade7ae0209f2f0f5496aaef9e6ae85ddf92d02ab AS builder

WORKDIR /src

# Package set is constrained by the pinned golang alpine base; exact apk=versions churn on every base rebuild.
# hadolint ignore=DL3018
RUN apk add --no-cache ca-certificates tzdata git

COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod \
    go mod download

COPY . .

ARG VERSION=dev
ARG COMMIT=unknown
ARG TARGETOS=linux
ARG TARGETARCH=amd64

RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    set -eu; \
    for b in server worker migrate-postgres bootstrap redact-auth-mail verify-sent; do \
      CGO_ENABLED=0 GOOS="${TARGETOS}" GOARCH="${TARGETARCH}" \
      go build -trimpath \
        -ldflags="-s -w -X main.Version=${VERSION} -X main.Commit=${COMMIT}" \
        -o "/out/mailos-${b}" "./cmd/${b}"; \
    done

# -------- Runtime stage --------
FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab AS runtime

ARG VERSION=dev
ARG COMMIT=unknown

WORKDIR /app

COPY --from=builder /out/mailos-server /app/mailos-server
COPY --from=builder /out/mailos-worker /app/mailos-worker
COPY --from=builder /out/mailos-migrate-postgres /app/mailos-migrate-postgres
COPY --from=builder /out/mailos-bootstrap /app/mailos-bootstrap
COPY --from=builder /out/mailos-redact-auth-mail /app/mailos-redact-auth-mail
COPY --from=builder /out/mailos-verify-sent /app/mailos-verify-sent
# The migrator reads migrations/postgres relative to the working directory.
COPY --from=builder /src/migrations /app/migrations
COPY --from=builder /src/environments /app/environments

USER nonroot:nonroot

# HTTP, gRPC, metrics (METRICS_ADDR).
EXPOSE 8080 9090 9102

ENV APP_ENV=production \
    CONFIG_DIR=/app/environments

LABEL org.opencontainers.image.title="mailos" \
      org.opencontainers.image.description="Razatech MailOS email service" \
      org.opencontainers.image.source="https://github.com/razatechofficial/mail-os" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${COMMIT}" \
      org.opencontainers.image.vendor="razatechofficial"

# -------- Worker (--target worker) --------
FROM runtime AS worker

LABEL org.opencontainers.image.title="mailos-worker" \
      org.opencontainers.image.description="Razatech MailOS worker (queues and schedules)"

# Distroless has no shell or curl: the binary probes its own /readyz on the
# metrics listener (METRICS_ADDR). Kubernetes uses its own probes.
HEALTHCHECK --interval=30s --timeout=5s --start-period=60s --retries=3 \
    CMD ["/app/mailos-worker", "healthcheck"]

ENTRYPOINT ["/app/mailos-worker"]

# -------- Server (default target, last) --------
FROM runtime AS server

# The binary probes its own /ready on the HTTP listener (https with HTTP_TLS_*).
HEALTHCHECK --interval=30s --timeout=5s --start-period=60s --retries=3 \
    CMD ["/app/mailos-server", "healthcheck"]

ENTRYPOINT ["/app/mailos-server"]
