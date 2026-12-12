# The zone's enrolment server, CMC's estserver (github.com/Fraunhofer-AISEC/cmc), at the version
# go.mod pins: a static Go binary on an empty base, running as a non-root user. In a zone it serves
# the pipeline-signed reference metadata to the zone's attester over TLS and enrols nothing
# (docs/attestation-provisioning.md). Built with the repository root as the context:
#   docker build --platform linux/amd64 -f deployment/docker/estserver/Dockerfile .
# The build follows the attester's (deployment/docker/cmcd): the pinned version read from go.mod, a
# scratch module because the repository module does not carry estserver's own dependencies in its
# go.sum, and the dependencies CMC shares with the repository raised to the versions the repository's
# go.mod pins. CGO is off: the one dependency that wants cgo is the SQLite driver of the TPM
# endorsement-key database, which this deployment never opens (verifyEkCert is off), and without
# cgo it builds as a stub that refuses to open one.
FROM --platform=$BUILDPLATFORM golang:1.27.3@sha256:f20d83a83e18dbd2a4714b8ffd4b30b287b6243962dd75608e86abcc63ba4efc AS build
ARG TARGETOS
ARG TARGETARCH
WORKDIR /src
COPY go.mod go.sum ./
RUN set -eu; v=$(go list -m -f '{{.Version}}' github.com/Fraunhofer-AISEC/cmc); \
    shared="github.com/containerd/containerd/v2 github.com/go-jose/go-jose/v4 github.com/google/go-attestation \
            golang.org/x/crypto golang.org/x/net golang.org/x/text google.golang.org/grpc google.golang.org/protobuf"; \
    pins=""; for m in $shared; do pins="$pins $m@$(go list -m -f '{{.Version}}' "$m")"; done; \
    mkdir /build && cd /build && go mod init estserver-build >/dev/null 2>&1 && \
    go get "github.com/Fraunhofer-AISEC/cmc/tools/estserver@$v" && go get $pins && \
    CGO_ENABLED=0 GOOS=${TARGETOS:-linux} GOARCH=${TARGETARCH:-amd64} go build -trimpath -ldflags='-s -w' -o /out/estserver github.com/Fraunhofer-AISEC/cmc/tools/estserver
FROM scratch
COPY --from=build /out/estserver /estserver
USER 65532:65532
STOPSIGNAL SIGTERM
ENTRYPOINT ["/estserver"]
