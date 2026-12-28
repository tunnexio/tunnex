# Optional Beam process; never enabled by the default server stack.
FROM golang:1.26.12-alpine@sha256:d8fb4fff81351d1107e8cf6e1e542e556dcb78bb55e70631c65813e4a4e685dd AS build
WORKDIR /src/apps/app-proxy
COPY packages/apptransport/ /src/packages/apptransport/
COPY apps/app-proxy/ ./
ENV GOFLAGS=-mod=readonly
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/tunnex-beam-proxy ./cmd/beam-proxy

FROM alpine:3.24.4@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf
# SCAN-1: version floors lift base-image packages to Alpine's patched builds (busybox, OpenSSL, musl,
# zlib CVEs); a floor the mirror cannot meet fails the build instead of shipping the old package.
RUN apk add --no-cache ca-certificates \
    'busybox>=1.37.0-r35' 'busybox-binsh>=1.37.0-r35' 'ssl_client>=1.37.0-r35' \
    'libssl3>=3.5.10-r0' 'libcrypto3>=3.5.10-r0' 'musl>=1.2.6-r3' 'musl-utils>=1.2.6-r3' 'zlib>=1.4-r0' \
    && adduser -D -u 10001 tunnex \
    && mkdir -p /var/lib/tunnex/app-restore \
    && chown 10001:10001 /var/lib/tunnex/app-restore \
    && chmod 0700 /var/lib/tunnex/app-restore
USER tunnex
COPY --from=build /out/tunnex-beam-proxy /usr/local/bin/tunnex-beam-proxy
ENTRYPOINT ["/usr/local/bin/tunnex-beam-proxy"]
