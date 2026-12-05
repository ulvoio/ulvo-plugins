# ulvo-plugins

Plugins for [Ulvo](https://github.com/ulvoio/ulvo), and the Go SDK to
write them. A plugin is a separate program, shipped as an OCI image, that
Ulvo runs as a container and talks to over two Unix sockets with HTTP and
JSON. The contract is in [PROTOCOL.md](PROTOCOL.md).

**The protocol is unstable until 1.0.** Any version may break the previous
one. Plugins and SDK are versioned together for now.

## Layout

- `sdk/` - the Go SDK (standard library only): protocol types, a client for
  the plugin API, and a runtime (`sdk.Run`) that serves the hooks.
- `sdk/sdktest/` - a fake Ulvo core and the conformance suite, so you can
  build and test a plugin without an Ulvo server.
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
- `PROTOCOL.md` - a copy of the protocol; the source is in the Ulvo project.

## Start a plugin from the template

1. Copy `template/` to a new directory.
2. Rename the plugin: the `name` in `ulvo-plugin.toml`, `pluginName` in
   `main.go`. The name must match `[a-z][a-z0-9-]{1,30}` and must not be an
   Ulvo command or reserved word (see PROTOCOL.md, section 9).
3. Make it a module that uses the SDK. `go get github.com/ulvoio/ulvo-plugins`
   cannot work before the first release tag exists. Until then point the
   module at a local checkout of this repository:

   ```text
   go mod init example.com/my-plugin
   go mod edit -go=1.26.0     # not newer than the Dockerfile's Go image (1.26.11)
   go mod edit -require=github.com/ulvoio/ulvo-plugins@v0.0.0 \
               -replace=github.com/ulvoio/ulvo-plugins=/path/to/ulvo-plugins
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
7. Give the plugin its own pipeline: copy `.github/workflows/proxy-nginx.yml`
   to `.github/workflows/<folder>.yml`, and change the workflow name, the
   folder in both `paths:` lists and `plugin:`. `make tools-test` fails until
   a folder with a `Dockerfile` has that file (see "Pipelines").

Rules every plugin follows (the suite checks most of them): the configuration
arrives in `hello`, never in the environment; never log a secret, and never
put one in an error message; every hook is safe to repeat with the same
`operation_id`; stop the work when the context is cancelled.

## Pipelines

Every plugin has its own GitHub Actions pipeline, named after its folder:
`proxy-nginx.yml`, `proxy-haproxy.yml`, `cloudflare.yml`. Each runs only when
its folder or the shared code (`sdk/`, `internal/`, `tools/`, `go.mod`,
`go.sum`) changes, so a HAProxy version bump builds, tests and publishes only
HAProxy. They are thin: the steps (build, SBOM, scan, tests, and on `main`
push by digest, sign and attest) are in the reusable
`.github/workflows/proxy-image.yml`. `check.yml` runs `make check` and
`make tools-test` for changes of Go code, `tools/` and the workflows.
`upstream-watch.yml` opens a pull request when an upstream release is
available and starts the plugin's pipeline on its branch.

## Run the tests

```text
make check    # gofmt check, go vet ./..., go test -race ./...
make tools-test    # the tools' tests and the one-pipeline-per-plugin guard
```

The tests use temporary directories only. The conformance suite runs the
plugin inside the test process; it does not build or start your image.
