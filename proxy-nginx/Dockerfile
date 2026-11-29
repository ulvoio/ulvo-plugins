# Build context: the root of podos-plugins.
#   buildctl build --frontend dockerfile.v0 --local context=. --local dockerfile=proxy-nginx \
#     --opt filename=Dockerfile --output type=oci,dest=proxy-nginx.oci.tar
# Both base images are pinned by digest; proxy-nginx/UPSTREAM names the nginx one.

FROM golang:1.26.0@sha256:fb612b7831d53a89cbc0aaa7855b69ad7b0caf603715860cf538df854d047b84 AS build
ENV GOTOOLCHAIN=local
WORKDIR /src
COPY go.mod go.sum* ./
COPY sdk ./sdk
COPY proxy-nginx/cmd ./proxy-nginx/cmd
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/proxy-nginx ./proxy-nginx/cmd/proxy-nginx

# The project's own image. Only the nginx binary, the njs module and the
# libraries they load leave this stage.
FROM nginx@sha256:755983e0e0e568e4c86297cc91485d7a6f9fb73e42d8a19cdba3eac9e8b8cfc9 AS upstream
RUN set -eu; mkdir /out; \
    for f in /usr/sbin/nginx /usr/lib/nginx/modules/ngx_http_js_module.so; do \
      cp --parents -L "$f" /out; \
      ldd "$f" | awk '/=>/ {print $3} /ld-linux/ {print $1}' | sort -u | while read -r l; do \
        [ -e "$l" ] && cp --parents -L "$l" /out; done; \
    done; \
    /out/usr/sbin/nginx -v 2>&1 || true

FROM scratch
COPY --from=upstream /out/ /
COPY --from=build /out/proxy-nginx /usr/local/bin/proxy-nginx
COPY proxy-nginx/podos-plugin.toml /podos-plugin.toml
USER 101:101
ENTRYPOINT ["/usr/local/bin/proxy-nginx"]
