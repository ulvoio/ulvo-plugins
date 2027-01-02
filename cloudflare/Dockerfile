# Build context: the root of ulvo-plugins.
#   buildctl build --frontend dockerfile.v0 --local context=. --local dockerfile=cloudflare \
#     --opt filename=Dockerfile --output type=oci,dest=cloudflare.oci.tar
# Both base images are pinned by digest; cloudflare/UPSTREAM names the
# cloudflared one (the official image, a static binary: no libraries).

FROM golang:1.26.12@sha256:32e4116251cf38ec753a68834050bf4c973d3fd6678ffc02a0d932d1bcd4b0f3 AS build
ENV GOTOOLCHAIN=local
WORKDIR /src
COPY go.mod go.sum* ./
COPY sdk ./sdk
COPY internal ./internal
COPY cloudflare/cmd ./cloudflare/cmd
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/cloudflare ./cloudflare/cmd/cloudflare

FROM cloudflare/cloudflared:2026.12.2@sha256:1984c699f48667554b8249e4f4953bf3d217ec20a9f6974a3770fb79712087e4 AS upstream

# The image is scratch: the adapter, cloudflared, the CA bundle the adapter
# and cloudflared check Cloudflare's certificates with (the golang image's own
# bundle, pinned with it), and the licences. The user is the numeric one the
# official cloudflared image uses.
FROM scratch
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=upstream /usr/local/bin/cloudflared /usr/local/bin/cloudflared
COPY cloudflare/licenses/ /usr/share/licenses/
COPY --from=build /out/cloudflare /usr/local/bin/cloudflare
COPY cloudflare/ulvo-plugin.toml /ulvo-plugin.toml
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/cloudflare"]
