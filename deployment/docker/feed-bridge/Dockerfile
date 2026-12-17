FROM --platform=$BUILDPLATFORM golang:1.27.5@sha256:69a66737734b5ce5a8fd0d5f4a6f2cfa052d4c5771d9617947b0603680551deb AS build
ARG TARGETOS
ARG TARGETARCH
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY internal/ internal/
COPY cmd/feed-bridge/ cmd/feed-bridge/
RUN CGO_ENABLED=0 GOOS=${TARGETOS:-linux} GOARCH=${TARGETARCH:-amd64} go build -trimpath -ldflags='-s -w' -o /out/feed-bridge ./cmd/feed-bridge
FROM scratch
COPY --from=build /out/feed-bridge /feed-bridge
# The event schemas it validates every line against.
COPY docs/contracts/if01-event.v1.schema.json docs/contracts/if01-event.v2.schema.json /contracts/
USER 65532:65532
ENTRYPOINT ["/feed-bridge", "--contracts=/contracts", "--listen=:8090"]
