# The log redactor (cmd/log-redact): a static Go binary on an empty base, running as a non-root
# user. The ocm-wallet chart runs it as an init container that copies the binary into the signer's
# pod, so the W-Stack signer runs under it and no presentation it verifies reaches its log. Built
# with the repository root as the context:
#
#   docker build --platform linux/amd64 -f deployment/docker/log-redact/Dockerfile .
#
# The build stage runs on the build host's platform and cross-compiles for the target.
FROM --platform=$BUILDPLATFORM golang:1.27.3@sha256:f20d83a83e18dbd2a4714b8ffd4b30b287b6243962dd75608e86abcc63ba4efc AS build
ARG TARGETOS
ARG TARGETARCH
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd/log-redact/ cmd/log-redact/
RUN CGO_ENABLED=0 GOOS=${TARGETOS:-linux} GOARCH=${TARGETARCH:-amd64} \
    go build -trimpath -ldflags='-s -w' -o /out/log-redact ./cmd/log-redact

FROM scratch
COPY --from=build /out/log-redact /log-redact
USER 65532:65532
ENTRYPOINT ["/log-redact"]
