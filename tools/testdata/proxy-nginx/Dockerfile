# fixture: the two pinned stages of the real proxy-nginx/Dockerfile
FROM golang:1.26.0@sha256:fb612b7831d53a89cbc0aaa7855b69ad7b0caf603715860cf538df854d047b84 AS build
WORKDIR /src
RUN go build -o /out/proxy-nginx ./cmd

FROM nginx@sha256:ec0f7ecb1fbd84959ac114e65fb36074ffc97d4d51db0f18ee925162d889dcef AS upstream
RUN mkdir /out

FROM scratch
COPY --from=upstream /out/ /
USER 101:101
