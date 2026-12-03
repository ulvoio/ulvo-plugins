# Build context: the root of podos-plugins.
#   buildctl build --frontend dockerfile.v0 --local context=. --local dockerfile=cloudflare \
#     --opt filename=Dockerfile --output type=oci,dest=cloudflare.oci.tar
# Both base images are pinned by digest; cloudflare/UPSTREAM names the
# cloudflared one (the official image, a static binary: no libraries).

FROM golang:1.26.11@sha256:6e59e17a20f13c102e49d82dffab66d41cffe6c266b225d82794328aea859ab5 AS build
ENV GOTOOLCHAIN=local
WORKDIR /src
COPY go.mod go.sum* ./
COPY sdk ./sdk
COPY internal ./internal
COPY cloudflare/cmd ./cloudflare/cmd
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/cloudflare ./cloudflare/cmd/cloudflare

FROM cloudflare/cloudflared:2026.11.2@sha256:55c7e3e8d89d5e8d20b75a82f3602cbf98e06db406e73e282073cfdc5a9a3af6 AS upstream

# The image is scratch: the adapter, cloudflared, the CA bundle the adapter
# and cloudflared check Cloudflare's certificates with (the golang image's own
# bundle, pinned with it), and the licences. The user is the numeric one the
# official cloudflared image uses.
FROM scratch
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=upstream /usr/local/bin/cloudflared /usr/local/bin/cloudflared
COPY cloudflare/licenses/ /usr/share/licenses/
COPY --from=build /out/cloudflare /usr/local/bin/cloudflare
COPY cloudflare/podos-plugin.toml /podos-plugin.toml
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/cloudflare"]
