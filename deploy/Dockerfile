# KingMoat WAF all-in-one image: data plane + console in one process.
# Build:  docker build -f deploy/Dockerfile -t kingmoatwaf:dev .
# Run:    see deploy/docker-compose.yml
#
# Multi-arch: the Go toolchain runs on the builder's own platform
# (--platform=$BUILDPLATFORM) and cross-compiles to TARGETOS/TARGETARCH, so a
# two-platform buildx run costs a native build instead of an emulated one.
# Both stages stay platform-independent: the runtime stage only copies files.
FROM --platform=$BUILDPLATFORM golang:1.26 AS build
ARG TARGETOS
ARG TARGETARCH
# Release builds pass the tag (v1.0.0-stable); the console's upgrade check
# compares it against published release tags, so keep the default for dev.
ARG VERSION=dev
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS="${TARGETOS:-linux}" GOARCH="${TARGETARCH:-$(go env GOARCH)}" \
      go build -trimpath -tags no_fs_access -ldflags "-s -w -X main.version=${VERSION}" -o /out/kingmoatwaf ./cmd/kingmoatwaf \
 && CGO_ENABLED=0 GOOS="${TARGETOS:-linux}" GOARCH="${TARGETARCH:-$(go env GOARCH)}" \
      go build -trimpath -tags no_fs_access -ldflags "-s -w -X main.version=${VERSION}" -o /out/kmwafctl ./cmd/kmwafctl

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/kingmoatwaf /kingmoatwaf
COPY --from=build /out/kmwafctl /kmwafctl
WORKDIR /data
VOLUME /data
# 8080/8443 = data plane (from config.json), 8081 = console (webui + api + metrics)
EXPOSE 8080 8443 8081
ENTRYPOINT ["/kingmoatwaf"]
CMD ["-config", "/data/config.json", "-console-addr", ":8081", "-console-db", "/data/kingmoatwaf.db"]
