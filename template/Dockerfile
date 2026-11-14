# Build context: this directory, with the go.mod of your plugin. The "go" line
# of that go.mod must not be newer than the builder image (this template:
# go 1.26.0), or the build stops: the image does not download toolchains.
#
# Builder pinned by exact version and digest (the digest of the multi-platform
# index of golang:1.26.0, read from the registry on 2026-11-15). Update both
# together when you move to a newer Go.
FROM golang:1.26.0@sha256:fb612b7831d53a89cbc0aaa7855b69ad7b0caf603715860cf538df854d047b84 AS build
ENV GOTOOLCHAIN=local
WORKDIR /src
COPY go.mod go.sum* ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/plugin .

FROM scratch
# CA certificates for HTTPS calls to the provider; scratch has none.
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /out/plugin /plugin
COPY podos-plugin.toml /podos-plugin.toml
# Podos runs the container with a read-only root and a writable /tmp.
USER 65532:65532
ENTRYPOINT ["/plugin"]
