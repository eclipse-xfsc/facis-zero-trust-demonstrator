# Rebuild gosu v1.20 with the patched Go toolchain; retain upstream privilege dropping.
FROM --platform=$BUILDPLATFORM golang:1.27.5@sha256:69a66737734b5ce5a8fd0d5f4a6f2cfa052d4c5771d9617947b0603680551deb AS gosu
ARG TARGETOS
ARG TARGETARCH
RUN CGO_ENABLED=0 GOOS=${TARGETOS:-linux} GOARCH=${TARGETARCH:-amd64} \
    go install github.com/tianon/gosu@29b939aa5bd4dc588af765b8248f6e39150d2565 \
 && mkdir /out \
 && if [ -f /go/bin/gosu ]; then cp /go/bin/gosu /out/gosu; else cp /go/bin/${TARGETOS:-linux}_${TARGETARCH:-amd64}/gosu /out/gosu; fi

# PostgreSQL 16.16 on Alpine (16.16-alpine3.24), independent of the local test fixture image.
FROM docker.io/library/postgres@sha256:42914b05f8e415ea80eb523e0e969468b03c9275dbe9de3fe7d465d2b0f3b7c9
COPY --from=gosu /out/gosu /usr/local/bin/gosu

# Apply the distribution security updates for Kerberos, libxml2, libxslt, OpenSSL (CVE-2026-124709,
# fixed in 3.5.9-r2) and BusyBox (CVE-2026-140044, fixed in 1.37.0-r32).
RUN apk upgrade --no-cache krb5-libs libxml2 libxslt libcrypto3 libssl3 busybox busybox-binsh ssl_client
