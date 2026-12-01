# podos-plugins

Plugins for [Podos](https://github.com/podos-org/podos), and the Go SDK to
write them. A plugin is a separate program, shipped as an OCI image, that
Podos runs as a container and talks to over two Unix sockets with HTTP and
JSON. The contract is in [PROTOCOL.md](PROTOCOL.md).

**The protocol is unstable until 1.0.** Any version may break the previous
one. Plugins and SDK are versioned together for now.

## Layout

- `sdk/` - the Go SDK (standard library only): protocol types, a client for
  the plugin API, and a runtime (`sdk.Run`) that serves the hooks.
- `sdk/sdktest/` - a fake Podos core and the conformance suite, so you can
  build and test a plugin without a Podos server.
- `template/` - a small working plugin to copy.
- `proxy-nginx/` - the proxy plugin built on the official nginx image (the
  stable line), the default proxy.
- `proxy-haproxy/` - the proxy plugin built on the official HAProxy image (the
  3.4 LTS line, alpine): the same contract and tests, a different engine.
  Both images are `FROM scratch`, pinned by digest in `proxy-*/UPSTREAM`.
  Differences of HAProxy (also in `PROTOCOL.md`, section 14): a table whose
  `limits.header_bytes` is under 15360 is refused (HTTP/2 needs a
  `tune.bufsize` of at least 16384); a raw 8-bit byte in the request line is
  answered 400 by its own parser, with no reason; a chunked body is not limited
  exactly (`body_limit_413`).
- `index.json` - the official plugin index (format 1, no plugins yet).
- `PROTOCOL.md` - a copy of the protocol; the source is in the Podos project.

## Start a plugin from the template

1. Copy `template/` to a new directory.
2. Rename the plugin: the `name` in `podos-plugin.toml`, `pluginName` in
   `main.go`. The name must match `[a-z][a-z0-9-]{1,30}` and must not be a
   Podos command or reserved word (see PROTOCOL.md, section 9).
3. Make it a module that uses the SDK. `go get github.com/podos-org/podos-plugins`
   cannot work before the first release tag exists. Until then point the
   module at a local checkout of this repository:

   ```text
   go mod init example.com/my-plugin
   go mod edit -go=1.26.0     # not newer than the Dockerfile's Go image (1.26.11)
   go mod edit -require=github.com/podos-org/podos-plugins@v0.0.0 \
               -replace=github.com/podos-org/podos-plugins=/path/to/podos-plugins
   go mod tidy
   ```

   The `replace` line must go before you build the image (the image build
   has no access to your checkout; vendor the SDK with `go mod vendor` or wait
   for the first tag).
4. Replace the in-memory fake in `provider.go` with calls to your provider.
   Keep the rules written there (find the zone by asking the provider, mark
   what you create, repeat safely, stop when the context ends).
5. Keep `main_test.go` green. It runs the conformance suite.
6. Build the image with the `Dockerfile` (static binary, `FROM scratch`,
   non-root user).

Rules every plugin follows (the suite checks most of them): the configuration
arrives in `hello`, never in the environment; never log a secret, and never
put one in an error message; every hook is safe to repeat with the same
`operation_id`; stop the work when the context is cancelled.

## Run the tests

```text
make check    # gofmt check, go vet ./..., go test -race ./...
```

The tests use temporary directories only. The conformance suite runs the
plugin inside the test process; it does not build or start your image.
