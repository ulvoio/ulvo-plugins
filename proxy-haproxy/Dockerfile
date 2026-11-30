# Build context: the root of podos-plugins.
#   buildctl build --frontend dockerfile.v0 --local context=. --local dockerfile=proxy-haproxy \
#     --opt filename=Dockerfile --output type=oci,dest=proxy-haproxy.oci.tar
# Both base images are pinned by digest; proxy-haproxy/UPSTREAM names the
# HAProxy one (the image is the official alpine one, so musl and no glibc).

FROM golang:1.26.11@sha256:6e59e17a20f13c102e49d82dffab66d41cffe6c266b225d82794328aea859ab5 AS build
ENV GOTOOLCHAIN=local
WORKDIR /src
COPY go.mod go.sum* ./
COPY sdk ./sdk
COPY internal ./internal
COPY proxy-haproxy/cmd ./proxy-haproxy/cmd
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/proxy-haproxy ./proxy-haproxy/cmd/proxy-haproxy

# The project's own image. Only the haproxy binary and the libraries it loads
# leave this stage, with the list of the packages they belong to and their
# licences (the texts that are not in licenses/ are named there).
FROM haproxy:3.4.8-alpine@sha256:8aa6458a9d22a8364a2d2ee9ce93de0cc4a2789e3cf63f0b44adc972863724d7 AS upstream
# The official image runs as user haproxy, which cannot write /out. Only
# this stage is root: the image itself is scratch with user 101.
USER root
RUN set -eu; mkdir -p /out/usr/share/licenses; \
    f=/usr/local/sbin/haproxy; \
    cp --parents -L "$f" /out; \
    ldd "$f" | awk '/=>/ {print $3}' | sort -u | while read -r l; do \
      [ -e "$l" ] && cp --parents -L "$l" /out; done; \
    find /out -type f ! -path '*/usr/share/*' | sed 's#^/out##' | while read -r p; do \
      apk info -W "$p" 2>/dev/null; done | sed 's/.* is owned by //' | sort -u > /tmp/owned; \
    { echo "haproxy $(/out/usr/local/sbin/haproxy -v | awk 'NR==1 {sub(/-.*/, "", $3); print $3}') GPL-2.0-or-later (built from source; the official image)"; \
      while read -r o; do \
        awk -v want="$o" \
          'BEGIN {RS=""; FS="\n"} {p=""; v=""; l=""; for (i=1; i<=NF; i++) {if ($i ~ /^P:/) p=substr($i,3); if ($i ~ /^V:/) v=substr($i,3); if ($i ~ /^L:/) l=substr($i,3)} \
           if (p "-" v == want) print p, v, l}' /lib/apk/db/installed; \
      done < /tmp/owned; \
    } > /out/usr/share/licenses/PACKAGES; \
    cat /out/usr/share/licenses/PACKAGES; \
    /out/usr/local/sbin/haproxy -v | head -1

FROM scratch
COPY --from=upstream /out/ /
COPY proxy-haproxy/licenses/ /usr/share/licenses/
COPY --from=build /out/proxy-haproxy /usr/local/bin/proxy-haproxy
COPY proxy-haproxy/podos-plugin.toml /podos-plugin.toml
USER 101:101
ENTRYPOINT ["/usr/local/bin/proxy-haproxy"]
