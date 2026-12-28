# Tunnex control-plane API — multi-stage Go build.
# Build context is the repo root (see docker-compose.yml).

FROM golang:1.26.12-alpine@sha256:d8fb4fff81351d1107e8cf6e1e542e556dcb78bb55e70631c65813e4a4e685dd AS build
WORKDIR /src/apps/api

# Download deps first for layer caching. go.sum is created on first build.
COPY apps/api/go.mod apps/api/go.sum* ./
COPY packages/apptransport/ /src/packages/apptransport/
ENV GOFLAGS=-mod=readonly
RUN go mod download

COPY apps/api/ ./
# Edition selector (open-core). Empty (default) = OPEN build — the enterprise policy
# engine is //go:build enterprise-tagged and is NOT linked, so the default image can
# never contain it (the CI edition-isolation guard asserts this on the open build).
# Set TUNNEX_BUILD_TAGS=enterprise to build the ENTERPRISE image reproducibly from
# committed config (Zero Trust policy/enforcement/device-approval) — used for local +
# self-hosted enterprise testing. This replaces the old temporary `sed` hack; the same
# tag `make build-editions`/`test-editions` already compile-check now plumbs into the image.
ARG TUNNEX_BUILD_TAGS=""
RUN CGO_ENABLED=0 GOOS=linux go build -tags "$TUNNEX_BUILD_TAGS" -trimpath -ldflags="-s -w" -o /out/tunnex-api ./cmd/server
# The operator tools ship IN THIS IMAGE deliberately (S11 walk finding WF-S11-1): docs/upgrade.md and
# docs/backup-restore.md instruct an operator to run `preflight` and `backupctl` against a live deployment,
# and the only place they reliably have DATABASE_URL and TUNNEX_MASTER_KEY already in the environment is a
# control-plane container. Shipping the runbook's commands somewhere other than where the runbook runs is how
# a documented procedure becomes an undocumented one.
RUN CGO_ENABLED=0 GOOS=linux go build -tags "$TUNNEX_BUILD_TAGS" -trimpath -ldflags="-s -w" -o /out/preflight ./cmd/preflight \
    && CGO_ENABLED=0 GOOS=linux go build -tags "$TUNNEX_BUILD_TAGS" -trimpath -ldflags="-s -w" -o /out/backupctl ./cmd/backupctl \
    && CGO_ENABLED=0 GOOS=linux go build -tags "$TUNNEX_BUILD_TAGS" -trimpath -ldflags="-s -w" -o /out/releaseverify ./cmd/releaseverify

RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/tunnex-ai-egress ./cmd/ai-egress

FROM alpine:3.24.4@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf
# SCAN-1: version floors lift base-image packages to Alpine's patched builds (busybox, OpenSSL, musl,
# zlib CVEs); a floor the mirror cannot meet fails the build instead of shipping the old package.
RUN apk add --no-cache ca-certificates wget postgresql16-client postgresql17-client postgresql18-client \
    'pcre2>=10.49-r0' 'busybox>=1.37.0-r35' 'busybox-binsh>=1.37.0-r35' 'ssl_client>=1.37.0-r35' \
    'libssl3>=3.5.10-r0' 'libcrypto3>=3.5.10-r0' 'musl>=1.2.6-r3' 'musl-utils>=1.2.6-r3' 'zlib>=1.4-r0' \
    && adduser -D -u 10001 tunnex
# Pre-own the secrets mountpoint as uid 10001 so the named volume inherits uid-10001 on first
# init and the non-root process can write 0600 files.
RUN mkdir -p /var/lib/tunnex/secrets \
    && mkdir -p /var/lib/tunnex/app-restore /var/lib/tunnex/recordings \
    && chown -R 10001:10001 /var/lib/tunnex \
    && chmod 700 /var/lib/tunnex/secrets /var/lib/tunnex/app-restore /var/lib/tunnex/recordings
USER tunnex
COPY --from=build /out/tunnex-ai-egress /usr/local/bin/tunnex-ai-egress
COPY --from=build /out/tunnex-api /usr/local/bin/tunnex-api
COPY --from=build /out/preflight /usr/local/bin/preflight
COPY --from=build /out/backupctl /usr/local/bin/backupctl
COPY --from=build /out/releaseverify /usr/local/bin/releaseverify
# UPG-2: the host files of this release, bound to the image digest that the
# signed release descriptor pins. An installed upgrade.sh copies them out with
# `docker create` + `docker cp` (never running the image) and hands off to this
# release's own upgrade.sh. The list must equal HOST_FILE_LIST in upgrade.sh
# (deploy/host-files-image-contract_test.sh).
COPY deploy/HOST_ABI deploy/upgrade.sh deploy/upgrade-runner.sh deploy/tunnex.yml deploy/ai-bootstrap.sh /usr/share/tunnex/host/
COPY deploy/ai-gateway/config-managed.json /usr/share/tunnex/host/ai-gateway/
COPY deploy/app-access/compose.yml deploy/app-access/restore.py deploy/app-access/tunnex-app-access.py /usr/share/tunnex/host/app-access/
COPY deploy/beam/compose.yml deploy/beam/tunnex-local-sharing.py /usr/share/tunnex/host/beam/
EXPOSE 8080
# Fresh external schemas may need minutes of cross-region migration round trips.
# A successful check ends the grace immediately; running instances retain fast checks.
HEALTHCHECK --interval=10s --timeout=3s --start-period=900s --retries=5 \
  CMD wget -qO- http://127.0.0.1:8080/healthz || exit 1
ENTRYPOINT ["/usr/local/bin/tunnex-api"]
