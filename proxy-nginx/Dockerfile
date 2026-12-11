# Build context: the root of ulvo-plugins.
#   buildctl build --frontend dockerfile.v0 --local context=. --local dockerfile=proxy-nginx \
#     --opt filename=Dockerfile --output type=oci,dest=proxy-nginx.oci.tar
# Both base images are pinned by digest; proxy-nginx/UPSTREAM names the nginx one.

FROM golang:1.26.11@sha256:6e59e17a20f13c102e49d82dffab66d41cffe6c266b225d82794328aea859ab5 AS build
ENV GOTOOLCHAIN=local
WORKDIR /src
COPY go.mod go.sum* ./
COPY sdk ./sdk
COPY internal ./internal
COPY proxy-nginx/cmd ./proxy-nginx/cmd
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/proxy-nginx ./proxy-nginx/cmd/proxy-nginx

# The project's own image. Only the nginx binary, the njs module and the
# libraries they load leave this stage.
FROM nginx@sha256:b179244a74b5b647730df8d34d15de47fc5bcdc670b698b7a4f5599b0fcff5dc AS upstream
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
COPY proxy-nginx/ulvo-plugin.toml /ulvo-plugin.toml
USER 101:101
ENTRYPOINT ["/usr/local/bin/proxy-nginx"]
