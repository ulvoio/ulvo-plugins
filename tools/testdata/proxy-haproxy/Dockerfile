# fixture: the two pinned stages of the real proxy-haproxy/Dockerfile
FROM golang:1.26.0@sha256:fb612b7831d53a89cbc0aaa7855b69ad7b0caf603715860cf538df854d047b84 AS build
WORKDIR /src
RUN go build -o /out/proxy-haproxy ./cmd

FROM haproxy:3.4.7-alpine@sha256:b9fe316f718d5015c5cfebd8ca019591f3e44656f61d93cb8b59a1028961e530 AS upstream
RUN mkdir /out

FROM scratch
COPY --from=upstream /out/ /
USER 101:101
