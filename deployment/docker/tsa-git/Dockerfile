# git daemon for the TSA policy service's start-up clone (deployment/helm/tsa-policy): the TSA's
# in-memory storage must clone a Git repository before it serves; the chart serves it an empty
# bootstrap repository on loopback, so no policy is active until a verified bundle is imported.
FROM docker.io/library/alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f
# libcrypto3/libssl3 3.5.10-r0 carry the CVE-2026-124709 fix (3.5.9-r2 is no longer in the 3.22 repository); the pinned base still ships 3.5.9-r0.
# busybox, busybox-binsh and ssl_client 1.37.0-r23 carry the CVE-2026-140044 fix (1.37.0-r21 is no longer in the 3.22 repository); the pinned base ships -r20.
RUN apk add --no-cache git-daemon=2.49.1-r0 libcrypto3=3.5.10-r0 libssl3=3.5.10-r0 \
    busybox=1.37.0-r23 busybox-binsh=1.37.0-r23 ssl_client=1.37.0-r23
USER 65532:65532
ENTRYPOINT ["git"]
