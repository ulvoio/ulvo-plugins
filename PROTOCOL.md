> The source of this document lives in the Ulvo project (`docs/plugin-protocol.md`); this file is a copy of protocol 0.4.

# Ulvo plugin protocol, version 0.4

Status: unstable. Until protocol 1.0 any version may break the previous
one. Version 0.1 is the protocol of provider plugins (sections 1 to 12);
version 0.2 adds the extension point `proxy` and the plugin kind `proxy`
(sections 13 to 16); version 0.3 adds rules by path to it (section 13.12);
version 0.4 adds the extension point `edge` of the provider kind and the
edge listener of the proxy (sections 13.14 and 18). From 0.4 there is one
version number for every plugin: all plugins speak `0.4`, and a plugin
that says an older number is refused.

The words "must" and "may" are requirements on a plugin or on the core.

## 1. Parts

- **Core**: the Ulvo daemon. It installs, starts, supervises and stops
  plugins, and applies everything a plugin asks for.
- **Plugin**: an OCI image with one long-running process. Ulvo runs it as
  a container in the reserved namespace `ulvo-system`.
- **Plugin API**: HTTP calls from the plugin to the core.
- **Hooks**: HTTP calls from the core to the plugin.

## 2. Container contract

- The image holds the manifest at `/ulvo-plugin.toml` (section 9).
- The container runs without added capabilities, without host network or
  host mounts, with a read-only root filesystem and a writable `/tmp`. It
  has outbound network access and DNS. Nothing can reach it from outside.
- Ulvo mounts one directory at `/run/ulvo-plugin` and sets
  `ULVO_PLUGIN_DIR` to that path. It contains:
  - `core.sock`: created by the core before the container starts. The
    plugin connects to it. Each plugin has its own; the socket is the
    plugin's identity, so there is no token.
  - `plugin.sock`: created by the plugin, mode 0600. The core connects. The
    SDK's hook server refuses, before a byte is read, a peer that is inside
    the plugin's own pid namespace (a helper of the plugin, or another
    program of the container such as `cloudflared`): on Linux it reads
    `SO_PEERCRED`, whose pid is translated into the namespace of the reader,
    so the core, outside the container, reads as pid 0 and every process
    inside reads as its pid. Round 14d. `ULVO_PLUGIN_SAME_PIDNS=1` (and
    `sdk.Options.SamePIDNamespace`) turn the check off for tests that run a
    fake core as a process beside the plugin; a plugin in a container never
    sets it.
- The environment and the command line never carry configuration or
  secrets. They arrive in the `hello` answer.
- The process must stop within 10 seconds of `SIGTERM`. Standard output and
  standard error are the plugin's log (`ulvo plugin logs NAME`). A plugin
  must not log secrets.
- Nothing in the container survives a restart. Durable data goes into the
  plugin's key-value store (section 6.6).

## 3. Transport and messages

- HTTP/1.1 over the Unix sockets. Bodies are JSON in UTF-8, with
  `Content-Type: application/json`. Field names use `snake_case`.
- Plugin API paths start with `/plugin/v0/`, hook paths with `/hook/v0/`.
  The `0` is the protocol major.
- A body is at most 1 MiB in either direction; a longer one answers
  `invalid`. Longer output is streamed as newline-delimited JSON only where
  this document says so; a streamed answer has `Content-Type:
  application/x-ndjson`.
- An empty request body means `{}`. Where this document names no answer
  body, a successful answer is status 200 with `{}`; a caller accepts any
  2xx status.
- An unknown path, an unknown hook and a wrong method answer `not_found`.
- Removing something that does not exist succeeds (`DELETE` in the plugin
  API, clean-up hooks).
- Every request from the core carries the header `Ulvo-Request-Id`. A
  plugin should put it in its log lines and must send it back unchanged in
  `Ulvo-Request-Id` on plugin API calls made while handling that hook.
- Receivers must ignore JSON fields they do not know. A list is never
  `null`: an empty list is `[]`, and a receiver may refuse `null`.
- Times are RFC 3339 in UTC. Durations are whole seconds in fields named
  `..._seconds`. Certificates and requests are PEM text.

### Errors

A failed call answers with a 4xx or 5xx status and this body:

```json
{"code": "unavailable", "message": "Cloudflare API answered 429", "retry_after_seconds": 30}
```

| `code` | HTTP status | Meaning |
|---|---|---|
| `invalid` | 400 | The request is wrong; repeating it does not help. |
| `capability_denied` | 403 | The plugin API call needs a capability that was not granted. |
| `not_found` | 404 | Unknown path, key or object. |
| `conflict` | 409 | The state does not allow it (for example a record owned by someone else). |
| `not_applicable` | 422 | A hook answer: this provider does not handle this object; the core uses its own way. |
| `unsupported_version` | 426 | No common protocol version; `supported` lists the versions. |
| `unavailable` | 503 | Temporary; the caller may retry, after `retry_after_seconds` if given. |
| `failed` | 500 | Permanent failure of this operation. |

`message` is for people. It must not contain secrets.

## 4. Start, handshake and versions

1. The core creates the directory and `core.sock`, then starts the
   container.
2. The plugin listens on `plugin.sock`, then calls `POST /plugin/v0/hello`.
3. The core answers. From this moment the plugin is **ready** and the core
   may call hooks.

If `hello` has not succeeded 30 seconds after the start, the core stops the
container and restarts it with a growing delay (1 second doubling to 5
minutes). The same delay applies after a crash. A plugin that keeps failing
stays installed and is shown as failing.

Request:

```json
{
  "name": "cloudflare",
  "version": "0.1.0",
  "protocols": ["0.4"],
  "extension_points": ["dns", "certificates", "ingress-policy"]
}
```

Answer:

```json
{
  "protocol": "0.4",
  "capabilities": ["dns", "certificates", "ingress-policy", "domains-read"],
  "config": {"api_token": "…", "strict": true},
  "secret_fields": ["api_token"],
  "config_version": 7,
  "server": {"ulvo_version": "0.1.0", "tick_seconds": 300}
}
```

- `secret_fields` names the fields of `config` whose manifest type is
  `secret`, so a plugin can keep their values out of its log and its error
  messages without reading its own manifest. It comes with every `config`
  object: here, in `GET /config` and in `config-changed`. It lists every
  secret field of the manifest, also one that has no value in `config`.
- `protocols` lists every version the plugin speaks. The core chooses the
  highest one it also speaks. Without a common version it answers
  `unsupported_version` with `"supported": ["0.4"]`, and the plugin must
  exit with a non-zero status.
- Within one major a higher minor only adds fields, calls and hooks. While
  the major is 0 this is an intention, not a promise.
- `name` and `version` must equal the manifest; otherwise `invalid`.
- `extension_points` must be a subset of the manifest's. The core calls
  only the hooks of extension points that are both listed here and granted.
- `capabilities` is what the administrator granted. It may be less than the
  manifest asked for; the plugin must work with what it got or report the
  problem with `status` (section 6.2).
- `config` in the answer is the configuration to start with. The core
  sends `config-changed` only for later changes, and no hook before it has
  answered `hello`.
- A plugin calls `hello` once. When it fails for another reason than
  `unsupported_version`, the plugin exits with a non-zero status too, and
  the core's restart delay is the retry.

## 5. Rules for every hook

- **Deadline.** Each hook has a deadline (table in section 7). The core
  closes the connection when it passes. A plugin must stop the work when
  the connection closes.
- **Repeats.** The core may send any hook again: after a timeout, after a
  restart of either side, or at any other time. Every hook must be safe to
  repeat. The `proxy` hooks that change something carry an `operation_id`;
  the same `operation_id` means the same operation. It is required, matches
  `[A-Za-z0-9._-]{1,128}`, and a hook without it answers `invalid`. The
  `dns`, `certificates` and `edge` hooks carry none (protocol 0.4): they
  are repeatable by what they say (the same value, the same request, the
  full desired state).
- **Order.** The core sends at most one hook of the same extension point to
  a plugin at a time. Hooks of different extension points may overlap.
- **Failure.** When a hook fails or the plugin is not ready, the state the
  core applied last stays in force. The core repeats with a growing delay
  and shows the failure in `ulvo plugin ls`.
- **Clean-up is best effort.** A clean-up hook for something that no longer
  exists answers success.

## 6. Plugin API (plugin calls core)

All paths are under `/plugin/v0`. A call without the needed capability
answers `capability_denied`.

| Call | Capability | Purpose |
|---|---|---|
| `POST /hello` | none | Handshake (section 4). |
| `PUT /status` | none | Report health to the user. |
| `GET /config` | none | Read the configuration again. |
| `GET /domains` | `domains-read` | The domains of all deployed services. |
| `PUT /ingress-policy` | `ingress-policy` | Desired policy for the public ingress. |
| `DELETE /ingress-policy` | `ingress-policy` | Remove the plugin's policy. |
| `POST /client-certificates` | `ingress-policy` | A client certificate from the Ulvo internal CA. |
| `PUT /firewall-sources/NAME` | `firewall-sources` | A named set of source addresses. |
| `DELETE /firewall-sources/NAME` | `firewall-sources` | Remove the set. |
| `GET`, `PUT`, `DELETE /state/KEY` | none | The plugin's own key-value store. |

### 6.1 `GET /config`

Answers `{"config": {...}, "secret_fields": [...], "config_version": 8}`:
the same objects as in `hello`. Field names and types are those of the manifest (section 9).

### 6.2 `PUT /status`

```json
{"state": "ok", "message": "connected to zone example.com"}
```

`state` is `ok`, `degraded` or `failing`. `message` is one line of at most
200 characters, shown in `ulvo plugin ls`.

### 6.3 `GET /domains`

```json
{"domains": [
  {"name": "app.example.com", "namespace": "shop", "environment": "prod", "tls": "auto"}
]}
```

### 6.4 `PUT /ingress-policy`

The full policy the plugin wants; it replaces the plugin's previous one.

```json
{
  "allowed_sources": ["173.245.48.0/20", "2400:cb00::/32"],
  "visitor_address_header": "CF-Connecting-IP",
  "client_ca_pem": "-----BEGIN CERTIFICATE-----…",
  "valid_seconds": 86400
}
```

- `allowed_sources`: when present, the public ingress ports accept
  connections only from these ranges. At most 1024 entries. An empty list
  is `invalid`: a plugin cannot close the ingress.
- `visitor_address_header`: the proxy takes the visitor's address from this
  header, and only on connections from `allowed_sources`. It needs
  `allowed_sources`.
- `client_ca_pem`: the proxy requires a client certificate signed by this
  CA on port 443.
- `valid_seconds` (required, 60 to 604800): how long the core keeps the
  policy without a refresh. After that the core keeps it in force, marks the
  plugin `degraded` and tells the administrator; it does not open or close
  anything by itself.
- `DELETE /ingress-policy` removes the plugin's policy.

The core validates the policy and applies it on trial: when its own health
probe through the ingress fails afterwards, it restores the previous policy
and answers `conflict`.

### 6.5 `POST /client-certificates`

Request `{"common_name": "cloudflare-origin-pull", "valid_seconds": 7776000}`.
Answer `{"certificate_pem": "…", "private_key_pem": "…", "ca_pem": "…",
"not_after": "2027-02-12T00:00:00Z"}`. `valid_seconds` is required, from
3600 to 31536000 (one year). The certificate is for client
authentication only. It exists for services that must present a client
certificate to the Ulvo ingress (authenticated origin pulls). The plugin
must treat the key as a secret and must not log it.

### 6.6 Key-value store

`PUT /state/KEY` stores the request body (any JSON), `GET` returns it,
`DELETE` removes it, `GET /state` lists the keys as `{"keys": ["a", "b"]}`.
A key matches `[a-z0-9][a-z0-9._-]{0,63}`. At most 64 keys of 64 KiB each:
a 65th key answers `conflict`, a larger value `invalid`. Ulvo stores the
values encrypted and deletes them when the plugin is removed.

### 6.7 `PUT /firewall-sources/NAME`

`{"cidrs": ["173.245.48.0/20"], "valid_seconds": 86400}`. `NAME` matches
the pattern of a key (section 6.6). `cidrs` holds 1 to 1024 entries;
`valid_seconds` is required, 60 to 604800, with the meaning of section 6.4.
The core stores
the set under the plugin's name (`cloudflare/NAME`). An administrator
refers to it in host firewall rules once Ulvo has a host firewall; until
then the set is stored and shown only.

## 7. Hooks (core calls plugin)

All paths are under `/hook/v0`. An extension point's hooks are called only
when the capability of the same name is granted.

| Hook | Extension point | Deadline |
|---|---|---|
| `GET /health` | all | 5 s |
| `POST /config-changed` | all | 10 s |
| `POST /tick` | all | 60 s |
| `POST /action/NAME` | all | 600 s, streamed |
| `POST /dns/present` | `dns` | 120 s |
| `POST /dns/cleanup` | `dns` | 60 s |
| `POST /certificates/sign` | `certificates` | 60 s |
| `POST /edge/converge` | `edge` | 120 s (section 18) |
| `POST /proxy/apply` | `proxy` | 30 s (section 13) |
| `GET /proxy/status` | `proxy` | 5 s (section 13) |

### 7.1 General hooks

- `GET /health` answers 200 with `{}` while the plugin can work. Three
  failures in a row restart the container.
- `POST /config-changed` with `{"config": {...}, "secret_fields": [...],
  "config_version": 8}`: the
  administrator changed the configuration. The plugin applies it without a
  restart, or answers `failed`, and the core restarts the container.
- `POST /tick` with `{}`: sent every `tick_seconds` and once right after
  `hello`. The plugin refreshes whatever it publishes (address ranges,
  policies) and renews what expires.
- `POST /action/NAME`: an action from the manifest, started with
  `ulvo PLUGIN NAME [key=value ...]` or the longer
  `ulvo plugin run PLUGIN NAME [key=value ...]` (section 10.1). Request
  `{"args": {"zone": "example.com"}}`. Every value in `args` is a JSON
  string; the core has checked it against the type the manifest declares
  (`"true"` for a `bool`). The answer is status 200 with
  newline-delimited JSON, one object per line, flushed as it is produced:
  `{"line": "token is valid"}` for output, and as the last line
  `{"done": true}` (protocol 0.4: with an optional `"set"`, section 18.3) or
  `{"error": "message", "code": "unavailable"}`. Since 0.4 `error` is text
  (at most 300 bytes, without secrets) and `code` is one of the codes of
  section 3; before 0.4 `error` was an object. The request also repeats the
  action: `{"action": "check", "args": {...}}`; a name that differs from the
  path is `invalid`. A line is at most 300 bytes for the core.

### 7.2 `dns`

`POST /dns/present` and `POST /dns/cleanup`, for ACME DNS-01 validation. The
core calls them only for a host it serves as `direct` (section 18.4), on the
instance of that host's connection, and builds the name itself:

```json
{"host": "*.app.example.com", "fqdn": "_acme-challenge.app.example.com", "value": "43 characters of base64url"}
```

- `host` is the asked host, `*.name` for a wildcard. `fqdn` is
  `_acme-challenge.` and the base name of the host (the name without
  `*.`), with no trailing dot. `value` is exactly 43 characters of
  base64url. The SDK checks the shape and answers `invalid` otherwise; a
  plugin still refuses an `fqdn` that is not the challenge name of `host`.
- `present` creates the TXT record (TTL 60, marked as made by Ulvo) and
  answers only when the value is visible to the plugin's own resolver. It
  asks the resolver only after the record exists, so that no negative answer
  is cached. Cloudflare's plugin asks at once, then every 2 seconds for at
  most 90 seconds, then once more after 5 seconds, and fails with `failed`
  and "not visible yet" (an ordinary failed order: the core backs off). The
  deadline is 120 seconds. It adds the value next to other values of the same
  name and never replaces them; a repeat of the same value is a success.
- `cleanup` deletes only a TXT record that carries the plugin's mark, with
  that name and that exact value. A value, a record or a zone that does not
  exist is a success. The core calls it for every challenge it presented,
  however the authorization ended.
- The plugin finds the zone by asking the provider for its zones, not by
  cutting the name. A name in no zone of the token answers `not_applicable`
  (`present`); `cleanup` of such a name succeeds.
- The mark of Cloudflare's records is `ulvo:<server id>:<connection id>`
  (section 18.2); an A record adds `:<address>`. A plugin that writes
  records puts its connection's scope into the mark, so that two
  connections with a token for one zone never touch each other's records.

There is no `dns/converge`: the plugin that answers how a host is carried
makes its record in `edge/converge` (section 18.4).

### 7.3 `certificates`

`POST /certificates/sign`. The core calls it only for a host it serves as
`proxied`, on the instance of that host's connection:

```json
{"host": "app.example.com", "csr_pem": "-----BEGIN CERTIFICATE REQUEST-----…"}
```

Answer `{"chain_pem": "-----BEGIN CERTIFICATE-----…"}`, at most 16 KiB.

- The core makes the key (ECDSA P-256) and the request. The private key
  never leaves the core. The request is at most 4 KiB, holds one
  certificate request, and its DNS names are exactly `[host]`; the SDK
  checks that and answers `invalid` otherwise.
- The core checks the answer: a leaf whose public key is the request's, DNS
  names exactly the one asked, not yet expired and at most 100 days long.
  It checks no chain. Otherwise the answer is discarded.
- `not_applicable` means this provider does not issue for this host (a name
  in no zone of the token).
- Cloudflare's plugin sends `POST /certificates` with `request_type:
  origin-ecc`, `hostnames: [host]` and `requested_validity: 90`. A 403 is
  `failed` with "the token lacks SSL and Certificates, Edit". There is no
  revoke call.
- A certificate of this kind is trusted by Cloudflare's edge only; the core
  uses it only for a host the provider answered `proxied`.
- The core asks again at two thirds of the validity; the plugin keeps no
  renewal timer.

### 7.4 `ingress-policy` and `firewall-sources`

These have no hooks of their own. The plugin publishes with the plugin API
(sections 6.4 and 6.7) from `tick`, `config-changed` and actions.

## 8. Capabilities

| Capability | Allows |
|---|---|
| `dns` | The `dns` hooks: Ulvo lets the plugin create and delete the DNS-01 validation records. |
| `certificates` | The `certificates` hook: Ulvo may use certificates signed through the plugin. |
| `ingress-policy` | `PUT`/`DELETE /ingress-policy`, `POST /client-certificates`. |
| `firewall-sources` | `PUT`/`DELETE /firewall-sources/NAME`. |
| `domains-read` | `GET /domains`. |
| `proxy` | The `proxy` hooks, `GET /proxy/certificates/ID` and `POST /proxy/requests` (section 13). Only a plugin of kind `proxy`. |

Capabilities apply to the whole server in version 0.

## 9. Manifest: `/ulvo-plugin.toml`

```toml
kind = "provider"                # "provider" (the default) or "proxy" (section 13)
name = "cloudflare"              # [a-z][a-z0-9-]{1,30}
version = "0.1.0"                # semantic version
description = "DNS, certificates and edge protection through Cloudflare"
protocols = ["0.4"]
extension_points = ["dns", "certificates", "ingress-policy"]
capabilities = ["dns", "certificates", "ingress-policy", "domains-read"]
egress = ["api.cloudflare.com"]  # shown at install; not enforced in version 0

[resources]
memory = "64M"                   # limits of the container
cpus = 0.25

[[config]]
name = "api_token"               # [a-z][a-z0-9_]{0,30}
type = "secret"
label = "API token"
description = "Token with Zone, Zone, Read and Zone, DNS, Edit for the zones to manage."
required = true

[[config]]
name = "strict"
type = "bool"
label = "Require Cloudflare's client certificate"
default = false

[[action]]
name = "check"
description = "Verify the token and list missing permissions."

[[action]]
name = "protect"
description = "Accept web traffic only from Cloudflare."
args = [{ name = "strict", type = "bool" }]
```

`name` is also the plugin's top-level command (section 10.1). It must not
be a core command or a reserved word; the core refuses such a plugin at
install. Reserved in protocol 0.1: every command of the installed Ulvo
version (today `daemon`, `setup`, `login`, `logout`, `context`, `token`,
`whoami`, `ca`, `deploy`, `ps`, `logs`, `releases`, `down`, `env`, `secret`,
`cert`, `init`, `image`, `manifest`, `version`, `help`, `plugin`) and the
words `build`, `run`, `exec`, `start`, `stop`, `restart`, `rollback`,
`status`, `up`, `ui`, `volume`, `backup`, `restore`, `registry`, `node`,
`cluster`, `namespace`, `service`, `job`, `user`, `role`, `config`,
`upgrade`, `install`, `uninstall`, `official`, `ulvo`, `system`.
An action `name` matches `[a-z][a-z0-9-]{0,30}` and must not be `help`.

Config field types: `string`, `int`, `bool`, `enum` (with `values`),
`secret`, `string-list`, `cidr-list`. Optional per field: `label`,
`description`, `required`, `default`, `pattern` (a regular expression for
`string`), `min` and `max` (for `int`), `show_if` (the name of a `bool`
field that must be true). The core validates values against the fields
before it stores them. A `secret` value is never returned by the user API.
The web UI later builds its form from this list.

## 10. Life cycle

| Command | What happens |
|---|---|
| `ulvo plugin install NAME` | Read the official index, pull the image by digest, read the manifest, compare it with the index entry, show the index, capabilities and `egress`, ask for approval, record digest, index and grants. The plugin starts once its required configuration is set. |
| `ulvo plugin install INDEX/NAME` | The same from an index the administrator added (section 11.1). |
| `ulvo plugin install IMAGE@sha256:…` | The same for a plugin outside every index. |
| `ulvo plugin index add NAME URL` / `list` / `remove NAME` | Manage the other indexes (section 11.1). |
| `ulvo plugin config NAME key=value …` | Validate and store; send `config-changed`. |
| `ulvo plugin upgrade NAME` | Look in the index the plugin was installed from, show the old and new digest and the capability difference, ask for approval of new capabilities, start the new version, wait for `hello`, stop the old one. On failure the old version keeps running. |
| `ulvo plugin disable NAME` / `enable NAME` | Stop or start the container. Applied state stays in force while disabled. |
| `ulvo plugin remove NAME` | Stop the container; remove what the core applied for this plugin (ingress policy, address sets), its configuration, secrets and key-value store. Objects at the provider (DNS records) are not removed; the command says so. |
| `ulvo plugin ls`, `logs NAME`, `run NAME ACTION` | Show state and status, show the log, run an action. |

### 10.1 Plugin commands

An installed plugin's name is a top-level command:

```text
ulvo cloudflare check
ulvo cloudflare protect strict=true
ulvo cloudflare --help
```

- `ulvo NAME ACTION [key=value ...]` is the same call as `ulvo plugin run
  NAME ACTION [key=value ...]`, with the same permission (administrator)
  and the same streamed output. The long form always works.
- Core commands win. When the first word is a core command the CLI never
  asks the server. A plugin cannot take a core command's name (section 9),
  and the name of an installed plugin is unique on the server whatever
  index it came from: a second plugin of the same name is refused. When a
  later Ulvo version adds a core command with the name of an installed
  plugin, the core command wins, `ulvo plugin ls` shows a notice, and
  the plugin is reached with `ulvo plugin run`.
- The server resolves the word, so the plugin commands are those of the
  server the current context points at. `ulvo help` lists them under their
  own heading "Plugin commands" when the server answers, and only the core
  commands otherwise. `ulvo NAME --help` lists the actions with the
  descriptions and arguments from the manifest.
- A plugin adds its name and its declared actions, nothing else: no flags
  of its own, no further levels, no change to a core command.
- A disabled or failing plugin keeps its command; the call answers
  `unavailable` with the plugin's status.

## 11. Index: `index.json`

```json
{
  "format": 1,
  "plugins": [
    {
      "name": "cloudflare",
      "description": "DNS, certificates and edge protection through Cloudflare",
      "versions": [
        {
          "version": "0.1.0",
          "image": "ghcr.io/ulvoio/ulvo-plugins/cloudflare",
          "digest": "sha256:…",
          "protocols": ["0.4"],
          "capabilities": ["dns", "certificates", "ingress-policy", "domains-read"],
          "signatures": []
        }
      ]
    }
  ]
}
```

- The core installs only by `digest`. `protocols` lets it refuse a version
  it cannot speak to before pulling.
- `capabilities` must equal the manifest in the image; a difference stops
  the install.
- `signatures` is reserved and must be an empty list in format 1. The
  scheme it is reserved for is minisign (Ed25519), with one public key per
  index; the official key will be built into Ulvo.

### 11.1 Other indexes

The official index is built in under the name `official` and cannot be
removed or replaced. An administrator may add others:

```text
ulvo plugin index add acme https://plugins.acme.example/index.json
ulvo plugin install acme/backup
```

- An index name matches `[a-z][a-z0-9-]{1,30}` and is not `official`. The
  address must be `https`; redirects are followed only to `https`. The file
  is at most 4 MiB and is fetched with a 30 second limit, at install,
  upgrade and `ulvo plugin index list`, never in the background.
- A bare `NAME` always means the official index, and `INDEX/NAME` one
  added index. Ulvo never searches several indexes for a name.
- Inside an index the plugin's `name` is the plain name (`backup`); it is
  also the name on the server and the top-level command. It must be free
  on the server (section 10.1).
- The install screen names the index and its address and says that Ulvo
  did not review the plugin. Capabilities are approved the same way.
- The core records the index name and address with the plugin. An upgrade
  uses only that index. Removing an index does not remove its plugins;
  they keep running and cannot be upgraded until the index is added again
  under the same name and address.
- Until signatures exist, an index is trusted as far as its address:
  whoever serves it chooses the digests.

## 12. Conformance

The SDK contains a fake core and a test suite. A plugin passes when, for
each extension point it implements: `hello` negotiates a version and exits
on `unsupported_version`; every hook is safe to repeat with the same
`operation_id` (proxy) or repeats by what it says; clean-up of a missing
object succeeds; a closed connection stops the work; `dns/present` keeps a
second value of the same name; `dns/cleanup` leaves a record the plugin did
not make alone; `certificates/sign` signs for the host and refuses a request
for another name; no secret from the configuration appears in the log or in
an error `message`.

## 13. The kind `proxy` (protocol 0.3)

A proxy plugin is the public front door of the server: it takes the
connections on ports 80 and 443 and forwards requests to services. Its
manifest has `kind = "proxy"`, `extension_points = ["proxy"]` and
`protocols = ["0.4"]`; in `hello` it sends `protocols: ["0.4"]`,
`extension_points: ["proxy"]` and its `features` (section 13.12), and the answer grants `capabilities:
["proxy"]` with `config: {}`. Which proxy software may run, with which
limits, comes from the core's own table of known proxies, never from the
manifest or from `hello`.

```toml
kind = "proxy"
name = "proxy-nginx"
version = "0.1.0"
protocols = ["0.4"]
extension_points = ["proxy"]
capabilities = ["proxy"]

[proxy]
software = "nginx"              # shown to the user
software_version = "1.30.0"
features = []                   # names of section 13.12: exact, rewrite, answer, response_headers, address, guard, ... weights, edge (13.14), lock (13.15)
```

### 13.1 The container, as it differs from section 2

| | Provider plugin (section 2) | Proxy plugin |
|---|---|---|
| Network | own namespace, outbound only | own namespace on a closed network of its own; no route to the internet, no DNS |
| Reach | the internet | only the backend addresses of the table in force, and the daemon backend; the core's firewall follows the table |
| Public ports | none | the two listeners, bound by the core and handed over as open sockets |
| Keys | none | the private keys of the table's certificates, in memory |
| Image | by digest from an index | by a digest built into Ulvo |

The rest of section 2 holds: not root, no capabilities, `no_new_privs`, a
read-only root file system, a writable memory-backed `/tmp`, `core.sock`
and `plugin.sock` in `ULVO_PLUGIN_DIR`, stop within 10 seconds of
`SIGTERM`. Generated configuration and key files go to the memory-backed
directory with mode 0600. The proxy's own management interface, if any, is
a Unix socket inside the container; no status or admin page on any port.

### 13.2 The listeners socket

`listeners.sock` is a Unix socket in the plugin directory, made by the core.
The plugin connects. The core answers with one line of JSON and closes:

```json
{"names": ["http", "https"]}
```

With the feature `edge` (section 13.14) the line has three names, `edge`
always last: `{"names": ["http", "https", "edge"]}`. The core hands the third
listener only to a proxy that declared `edge` in `hello`, and only when a
provider plugin is enabled at the proxy's start. The SDK's limit is eight
descriptors.

The open listening sockets follow as file descriptors (`SCM_RIGHTS`) in the
same message, in the order of the names. The core answers only after
`hello` and after the first `proxy/apply` was sent, so a proxy never listens
with an empty table. A plugin asks once its first table is applied and
starts the proxy then. The SDK function is `sdk.Listeners(ctx)`.

### 13.3 The hooks

`POST /hook/v0/proxy/apply` carries the whole table (section 13.5); the
answer is `{"generation": N}` once the proxy serves that generation. Limit
of the body: 8 MiB (not 1 MiB). Deadline: 30 seconds. `operation_id` is
required. On an error the table applied last stays in force. A table that
only adds a certificate or a backend must not drop an open connection: a
reload is allowed only when the listeners or the global limits change.

`GET /hook/v0/proxy/status` (5 seconds) answers:

| Field | Meaning |
|---|---|
| `running` | the proxy process runs |
| `software`, `software_version` | for example `nginx`, `1.30.0` |
| `generation` | the generation in force |
| `since` | when this process started (RFC 3339) |
| `routes`, `backends` | counts in the table in force |
| `workers`, `old_workers` | proxy worker processes now, and the ones still finishing after a reload |
| `last_error` | the proxy's own error of the last apply, or `""` |

### 13.4 The two calls

| Call | Purpose |
|---|---|
| `GET /plugin/v0/proxy/certificates/ID` | `{"chain_pem": "…", "private_key_pem": "…"}` for a certificate ID of the table in force or the one being sent. Any other ID answers `not_found`. Never log the answer. |
| `POST /plugin/v0/proxy/requests` | request lines and gauges, as newline-delimited JSON (`application/x-ndjson`), at most 1 MiB per call; the SDK splits a longer batch. Send at least every second or every 500 lines. The core answers 200 always. |

### 13.5 The table

| Field | Type | Meaning |
|---|---|---|
| `operation_id` | string | as section 5 |
| `generation` | number | increases with every table; echoed in the answer |
| `daemon_backend` | string | `host:port` of the Ulvo daemon's backend listener |
| `limits.header_bytes` | number | largest request line plus headers, and the largest URI; over it the request is refused. The core sends 32768 for every proxy, and a head of about 30 KiB must be accepted. A proxy may refuse a table with less than 15360 (HAProxy does, section 14) |
| `limits.header_timeout_seconds` | number | a client must finish its headers in this time |
| `limits.idle_timeout_seconds` | number | idle keep-alive connection |
| `limits.body_idle_timeout_seconds` | number | no body bytes from the client for this long |
| `limits.dial_timeout_seconds` | number | connecting to a backend |
| `limits.dial_attempts` | number | backends tried for one request when a connect fails |
| `limits.http2_max_streams` | number | HTTP/2 concurrent streams per connection (advertised in SETTINGS) |
| `hosts[].host` | string | a name the proxy answers for: exact, or `*.example.com` |
| `hosts[].tls` | `on` or `off` | with `off` the host is absent on 443: no certificate, no routing |
| `hosts[].certificate` | string | certificate ID (`sha256:` and the hex of the leaf), when `tls` is `on` |
| `hosts[].redirect_https` | bool | answer plain HTTP with 308 to the same URL on HTTPS (except routes with `plain_only`) |
| `hosts[].hsts` | bool | send `Strict-Transport-Security` (section 13.8); the core sets it only when the conditions hold |
| `routes[].id` | string | the route's identity in request lines; never a name |
| `routes[].host`, `routes[].path` | string | host and path prefix; the longest prefix wins |
| `routes[].backends[]` | `{addr, weight}` | ready replicas, `host:port` |
| `routes[].to_daemon` | string | `""`, or `server`, `registry`, `acme`, `notice`: no backends, the request goes to `daemon_backend` |
| `routes[].plain_only` | bool | served on port 80 only |
| `routes[].max_body_bytes` | number | body limit; over it the answer is 413 |
| `routes[].response_timeout_seconds` | number | wait for the backend's response |
| `routes[].allow_plain_http` | bool | the route may be served on port 80 |
| `routes[].security_headers` | `default`, `strict`, `off` | section 13.8 |
| `routes[].wake` | bool | the route sleeps: it has no backend and a request wakes it (feature `wake`, section 13.17); false otherwise, and always false for a proxy that does not declare `wake` |
| `routes[].wake_seconds` | number, optional | how long a held request waits for the replica; 0 or absent is 30 (feature `wake`) |
| `routes[].wake_group` | string, optional | opaque value, the same for the routes of one project: the proxy only compares it, to keep one project from filling the places of held requests (feature `wake`) |
| `strip_headers` | list of strings | request header names (lower case) removed from every visitor request (section 13.6) |
| `edge` | object, optional | `{"visitor_header": "cf-connecting-ip"}`: present when the listener `edge` exists (0.4, section 13.14); `visitor_header` is the one request header, in lower case, that the visitor's address is read from on that listener |
| `hosts[].edge_peer` | string, optional | an IPv4 address: the host is an edge host, served on the edge listener to a connection whose peer address is exactly this, and to no other. Never set on a wildcard (0.4, section 13.14) |
| `edge.sources` | list of CIDR, optional | the masked address prefixes, both families, at most 64, that a host marked `proxied` is judged against (feature `lock`, section 13.15) |
| `hosts[].proxied` | `""` (left out), `lock` or `open` | the host is reached through the provider's proxy: `lock` serves it only to a peer inside `edge.sources`, `open` serves it to everybody and ignores the visitor header (feature `lock`, section 13.15). Never set on an edge host or on a host that has a `to_daemon` route |

Without the feature `weights` (below), the backends of a route are served
round robin and `weight` is not looked at; a connect that fails goes to the
next backend, up to `dial_attempts`. Health checks are the core's: only ready
replicas are in the table.

**Weights (feature `weights`).** A plugin that declares `weights` promises:
each request picks a backend with probability `weight` over the sum of the
weights of the route (a weight is 1 to 256; 0 is read as 1; any other value
refuses the table); a connect that fails goes to the next backend in the order
of the list, up to `dial_attempts`; a change of a weight needs no reload and
never touches a connection that is open. The core sends a weight other than 1
only to a plugin that declares the feature. The pick is per request, also on
a kept connection.

### 13.6 Headers, `strip_headers` and the `ulvo-` rule

Before the proxy sets any header of its own, it removes from the visitor's
request every name in `strip_headers`, every header name that contains `_`,
and every `Hop-by-hop` header. Then it sets, on every request to a backend:

- `X-Forwarded-For`: the visitor's address only. It is set, never appended
  to.
- `X-Forwarded-Host` (the `Host` the visitor used), `X-Forwarded-Proto`
  (`http` or `https`) and `X-Request-Id` (a new value for every request;
  the visitor's is discarded). The `Host` header passes unchanged.

**The list rule (0.4).** `strip_headers` is a list of names, never a prefix
and never a pattern: a proxy removes every name of it on EVERY listener, and
a header that is not in the list passes, also when it starts with `cf-`. The
core puts the names Cloudflare documents into the list (so a new name needs a
new Ulvo, not a new plugin image); a proxy that cannot delete by prefix is
therefore as strict as one that can, and the conformance suite holds both to
the same rule. On the edge listener the names are removed AFTER the visitor
header was read (section 13.14).

A request that carries any header whose name starts with `ulvo-`, in any
case, over HTTP/1.1 or HTTP/2, is refused with 400 and reaches no backend.
Only the proxy sets such headers, and only on a request to the daemon
backend (`to_daemon`): `Ulvo-Route` (the key), `Ulvo-Client` (the
visitor's address without port), `Ulvo-Scheme` (`http` or `https`) and
`Ulvo-Request-Id` (the same value as `X-Request-Id`). A request to a
service never carries an `Ulvo-*` header. No other `Ulvo-*` name exists.

A request with `Upgrade` is passed only when it is exactly one `websocket`
upgrade; any other upgrade (such as `h2c`) is refused with a 4xx answer.

### 13.7 Retries and the body

A request is sent to a backend again only when the connect failed and
nothing was sent, for every method. A backend that breaks after the request
began (for example in the middle of its body) has received ONE request, and
the visitor gets 502. A body is streamed to the backend, not stored. A body
over `max_body_bytes` is answered with 413, with `Content-Length` and
chunked alike.

### 13.8 Security headers

On every response of a route to a service, according to `security_headers`.
The application's own value always wins: a header the application sets is
passed unchanged, the proxy only fills in what is missing. `Server` and
`X-Powered-By` of the application are removed in `default` and `strict`.

| Header | `default` | `strict` | `off` |
|---|---|---|---|
| `Strict-Transport-Security` | `max-age=31536000`, only on HTTPS and only when the host has `hsts` | adds `includeSubDomains` | none |
| `X-Content-Type-Options` | `nosniff` | `nosniff` | none |
| `X-Frame-Options` | `SAMEORIGIN` | `DENY` | none |
| `Referrer-Policy` | `strict-origin-when-cross-origin` | same | none |
| `Cross-Origin-Opener-Policy` | none | `same-origin` | none |
| `Permissions-Policy` | none | camera, microphone, geolocation and payment off | none |

`Content-Security-Policy`, cookie flags and `Cross-Origin-*` policies are not
set by the proxy. Responses of the proxy's own redirects carry no
`Strict-Transport-Security`.

### 13.9 TLS and names

TLS 1.2 and 1.3 only, no compression, no renegotiation, a current cipher
list with forward secrecy, session tickets off or with rotated keys. A
connection whose SNI names no host with `tls` `on` (or has no SNI) gets no
certificate: the handshake fails. When the SNI and the `Host` header differ
the answer is 421. An unknown `Host` is answered 404.

### 13.10 The request line

One line for every request that matched a route, sent to
`POST /plugin/v0/proxy/requests`:

| Field | Meaning |
|---|---|
| `id` | the route's `id` |
| `time` | start of the request, RFC 3339 in UTC |
| `method`, `host`, `path` | `path` without the query string |
| `status` | the status sent to the visitor |
| `duration_ms` | total time |
| `bytes_in`, `bytes_out` | bytes WITH headers, both ways (as in the counter line, 13.11). HAProxy's `%B` is 0 for an answer it makes itself, so `bytes_out` of such a line is 0 |
| `client` | the visitor's address, without port |
| `backend` | the `addr` that served it |
| `request_id` | the `X-Request-Id` sent to the backend (the proxy's own, never the visitor's) |
| `reason` | optional: why the request failed, one of `no_backend`, `connect_refused`, `connect_timeout`, `response_timeout`, `backend_closed`, `body_too_large`, `bad_request`, `client_closed`, `refused` (reserved), `rule`, `address`, `origin_lock` (13.15). A proxy sets a reason only when it can tell it for certain; the core drops any other value. `bad_request` is promised only for the 400 of a guarded host (a line with the route's `id`, 13.12); other 400s (an invalid path, a bad `Upgrade`, more than one `Authorization` line, the proxy's own parser) have no line, or may carry it |
| `user_agent` | optional: the `User-Agent` header, cut at 256 bytes (the only header besides `Referer` that is ever sent) |
| `referer` | optional: the `Referer` header as `scheme://host` only (scheme `http` or `https`, no path, no query); an origin over 128 bytes, or one with user information, gives none |
| `upstream_ms` | optional: the backend's time to answer, in milliseconds |

The text fields are cut by the plugin at these sizes (bytes, at a character
boundary): `host` 253, `path` 512, `user_agent` 256, `referer` 128. The
plugin's shared adapter does the cut and, for `referer`, the reduction to
`scheme://host` (a proxy may already have done part of it). The
query string is never sent, in `path` or in `referer`. No other header is
ever sent. A plugin may leave out `reason`, `user_agent`, `referer` and
`upstream_ms` (they are `omitempty`). The table does not say which optional
fields a route keeps: the plugin sends them when it has them and the core
drops what the route does not keep. A plugin that reads its proxy's log lines uses a read buffer and a log line
length of 8192 bytes, with the optional text after the fields every line
needs.

A route of the table has an optional `access`: `all`, `errors` or `off`;
absent means `all`. It lets the plugin avoid sending: with `off` it sends no
request line for the route, with `errors` only a line with status 400 or
above or with a `reason`. The counters of 13.11 count every request in every
mode. The core applies the settings of the route itself to every line it
receives (mode, what is kept of the address, which optional fields) and
does not rely on the plugin having done it.

A gauge line has only `id` and `in_flight`: the requests being served now
on that route. After the load ends the last gauge of a route is 0. The core
drops a line whose `id` is not in the table in force, cuts long values and
bounds the rate; what it drops is counted in the status it shows.

### 13.11 The counter line and the proxy line

Two more kinds of line in the same call, additive in protocol 0.2 (and unchanged in 0.3). They
carry exact totals: the plugin counts EVERY request that reached it,
before it drops or bounds any request line. All numbers are cumulative
since the plugin started and non-negative integers. Send them FIRST in a
call: the core cuts a body at 1 MiB.

A counter line, for a route whose totals changed:

```json
{"id":"r-9c1e","counters":{"status":[0,1200,3,40,2],"latency":[310,402,"… 16 numbers"],
 "bytes_in":812345,"bytes_out":99123456,"by_proxy":2,"lines_skipped":645,
 "backends":{"10.88.3.7:8080":[610,1],"10.88.3.8:8080":[633,1]}}}
```

| Field | Meaning |
|---|---|
| `id` | the route's `id`, of the table in force or the one before |
| `status` | exactly 5 numbers: the classes 1xx to 5xx |
| `latency` | exactly 16 numbers: the buckets with the upper bounds 1, 2.5, 5, 10, 25, 50, 100, 250, 500 ms, 1, 2.5, 5, 10, 30, 60 s and one above 60 s; a request goes into the first bucket whose bound is not below its duration |
| `bytes_in`, `bytes_out` | bytes with headers, both ways. A proxy may report 0 bytes out for an answer it makes itself (HAProxy's `%B` is 0 for its own 404, 308 and 503 answers), so the total may be lower than what the visitors received; bytes in are always counted |
| `by_proxy` | requests answered by the proxy with no backend (no replica chosen; a failed dial is that backend's 5xx, not this) |
| `lines_skipped` | request lines of the route not sent because of the plugin's line bucket (200 a second per route, burst 400) |
| `backends` | replica `addr` of THIS route to `[requests, 5xx]`; left out when the line would pass 16 KiB; an address that is not a backend of the route is dropped by the core |

The duration is from the first byte of the request to the last byte of the
response. A client that left before an answer counts as status 499.

The proxy line, with no `id`:

```json
{"proxy":{"epoch":"k3v9q2","unrouted":[0,0,0,37,0],"unrouted_bytes":[9100,4200],
 "connections_accepted":2210,"proxy_requests":3021,"lines_read":3019,"lines_lost":0,"lines_dropped":0}}
```

| Field | Meaning |
|---|---|
| `epoch` | ONE random value for the whole plugin, set when it starts: 1 to 32 characters of `a-z0-9`. A new epoch is a new baseline from zero; within an epoch a total that falls is refused |
| `unrouted`, `unrouted_bytes` | the classes (5 numbers) and `[bytes in, bytes out]` of requests no route took; their `Host` is never sent |
| `connections_accepted` | connections the proxy accepted |
| `proxy_requests` | the proxy's OWN count of requests (0 if it cannot say) |
| `lines_read` | request lines the plugin read |
| `lines_lost` | the proxy's lines that did not reach the plugin (an estimate for a proxy that cannot count them; 0 if it cannot say) |
| `lines_dropped` | request lines the plugin itself dropped after reading them (its pending lines were full, a call failed); cumulative, 0 if it drops none. Not a new kind of line |

The core keeps the last totals per epoch and route and adds the
difference, so a lost call loses nothing. A line with a wrong array
length, a negative or non-integer number, a bad epoch, or a difference
larger than the core's bound in one call (10^7 requests, 2x10^9 bytes) is
refused and counted. Counter lines are sent with the flush that already
runs, each second while there is traffic; nothing is sent at rest.

### 13.12 Rules by path (protocol 0.3)

Protocol 0.3 is additive. The proxy plugin now speaks `0.3` (manifest
`protocols = ["0.3"]`, `protocols: ["0.3"]` in `hello`; from 0.4 the number
is 0.4 for every plugin, section 19). Provider plugins are unchanged.

**Features.** `hello` of a proxy plugin carries `features`, a list of at most
32 names of at most 32 bytes, each once, from the closed set `exact`,
`rewrite`, `answer`, `response_headers`, `address` and `guard`. The manifest's
`[proxy] features` lists the same names. The core sends a rule field only to
a plugin that named its feature, and answers a rule that needs a feature the
plugin lacks with the route closed. A plugin without `features` serves the
table of 0.2.

**Route fields.** All are optional and already resolved by the core
(inheritance included); the plugin applies them as they are.

| Field | Type | Feature | Meaning |
|---|---|---|---|
| `routes[].exact` | bool | `exact` | the route covers its own path only, with or without one trailing slash; it does not fall through to a prefix |
| `routes[].rewrite` | string | `rewrite` | the path sent to the backend in place of the route's path; `/` strips it |
| `routes[].answer` | `{status, location, keep_path}` | `answer` | the route's own answer instead of a backend's: a refusal (`location` empty, status 400 to 599 except 401 and 407) or a redirect (status 301, 302, 307 or 308; with `keep_path` the rest of the cleaned path and the query are appended) |
| `routes[].response_headers` | `{set, add, remove}` | `response_headers` | changes to the answer's headers; a name of the core's closed list and any `ulvo-` name never appear |
| `routes[].no_default_headers` | list of strings | `response_headers` | lower case names the rule changed; the default security headers leave them alone |
| `routes[].allow`, `routes[].deny` | list of CIDR | `address` | ranges, masked and with IPv4 written as IPv4, at most 32 in `allow` and at most 32 in `deny` (each list on its own); deny wins |
| `routes[].allow_set` | bool | `address` | true with an empty `allow`: everyone is allowed |
| `hosts[].guarded` | bool | `guard` | the proxy answers 400 to a path with an ambiguous spelling (`%2f`, `%5c`, `%2e`, `%25`, `%00`, `%3b`, a raw `\` or `;`, an empty or dot segment) before it routes |
| `routes[].guards` | bool (omitted when false) | `guard` | set by the core on a route whose own rule sets an address rule, a password, a fixed status or redirect, or a rate or `max_requests` on a path other than `/`, and on a route closed because its rule is damaged (see below); on a guarded host the proxy also answers 400 to a path that such a route covers only when case is ignored (below) |

The address checked is the peer of the connection, never a header, except
where 13.14 and 13.15 say the visitor header is the client.

**Matching.** Before it routes, the proxy cleans the path once, with the one
algorithm of the shared vectors file `rules15f.json`: it decodes percent
escapes once, drops empty and `.` segments, applies `..`, and keeps a
trailing slash. The route is chosen on the cleaned path: an exact host never
falls through to its wildcard, and an exact route beats a prefix route of the
same path. The upstream URI and a `Location` are written with one encoding
(upper case `%XX`).

**Order of a request.** The whole order, as a proxy must keep it:

1. `CONNECT` is refused with 405 on every host, before anything else. No
   backend is reached and no tunnel is opened (HTTP/1.1 and HTTP/2 alike): a
   tunnel would carry requests that no rule, no `ulvo-` refusal and no
   `X-Forwarded-*` strip ever sees.
2. The redirect to HTTPS and the ACME path (13.7, 13.9). The body limit is
   not here: it comes after the address check, the password and the rate
   (13.13, step 4).
3. A request line or a header with an `ulvo-` name, a bad `Upgrade` (only one
   header line whose whole value is `websocket` passes; `websocket, h2c`, a
   second line or any other protocol is 400), a path that cannot be cleaned
   or is too long to convert (the decoded path over a third of the buffer is
   400): all 400, no route yet. More than one `Authorization` line is also
   400, on every host (13.13).
4. Guard (400) on a guarded host (the ambiguous spelling, then the path in
   another case), then the route.
5. The address check (403, reason `address`), then the route's own answer
   (reason `rule`), then rewrite and the backend.

**Fail closed.** A failure of the proxy's own machinery (a script error or
out of memory in the address check, the route's answer or the response
header changes) is a 503 and never a pass: the request is not sent to the
backend, and a response whose header changes failed is not sent as it
is. Response headers apply to every answer the proxy
makes for the route, but not to the 400 of the guard. The host's default
security headers (13.8) go on the route's own `status` or `redirect` answer as
on any answer served through the route (a redirect without HSTS is a
downgrade), except the names the rule itself set, added or removed; the
proxy's refusals (400, 403, 413, 503) stay as they are.

A route's own answer (`status` or `redirect`) is a request of that route: it
is counted and logged with the route's `id` and reason `rule`. The 400 of a
guarded host is a request of the route the cleaned path chose: it is counted
for that route and logged with the route's `id` and reason `bad_request`
(`//admin` is a 400 of the route of `/admin`; `/admin;x`, whose segment
`admin;x` no `/admin` rule covers, one of the route that does). An invalid
path (it cannot be cleaned), a bad `Upgrade`, an `ulvo-` header and more than
one `Authorization` line are answered before any route is known: they have no
route `id` and no request line, and are counted as requests no route took
(`unrouted`). The `bad_request` reason is promised for the guarded host's
400 only; a 400 that the proxy's own parser makes may carry it or none. The
redirect to HTTPS of a host is no rule and no route's request either.

**A guarded path in another case (round 15f-3).** Paths are matched by their
exact letters, so a rule on `/admin` does not cover `/ADMIN`, which an
application that ignores case serves as `/admin`. On a guarded host the proxy
answers 400 (reason `bad_request`, the body of the guard's other 400s) when
some route G with `guards` true covers the cleaned path when both are folded,
does not cover it as written, and has a path longer than the path of the route
R that matches as written (R is none when no route matches: a guard on a host
without a route of `/` still refuses). So `/ADMIN`, `/Admin/users` and
`/%41dmin` are 400 beside a guard on `/admin`; `/admin` is matched as before;
a route written for `/Admin` (as long as G) is served as written; a host
without a guard is not touched. The fold is applied to the cleaned path (the
escapes decoded once, as the matcher sees it) and works on bytes: `A` to `Z`
become lower case, and the byte sequences `C4 B0` (U+0130) and `C4 B1`
(U+0131) become `i`, `C5 BF` (U+017F) becomes `s` and `E2 84 AA` (U+212A)
becomes `k`; every other byte, `DF` and `C3 84` included, stays as it is. The
folded strings may be shorter than the written ones; the length rule uses the
written paths. A proxy must not use its language's own lower or upper casing.
Exact routes fold with their exact meaning (`/LOGIN` and `/LOGIN/` are 400
beside an exact guard on `/login`; `/LOGIN/x` is not covered). The check comes
with the other guard 400s: before the address check (403), the password (401)
and the limits. The access line and the counter are those of the other guard
400: the route is the one matched as written (none when none matches), reason
`bad_request`. Response headers, cookie flags, request headers, `max_body` and
rewrite of a route do not follow another spelling: a path in another case that
is served by R gets R's settings.

`guards` is decided by the core from the rule before any closing: a route
guards when its own rule sets an address rule, a password, a fixed status or
redirect, a rate or `max_requests` (a value that sets one, not one that ends an
inherited one). A route that only inherits a guard does not carry the flag,
because the route it inherits from covers every path below it. A route sent
closed (503, no rule field) or one the plugin refuses keeps it. A route whose
stored rule cannot be read, or that is closed below such a rule, carries it too:
what the rule guarded is not known, so another spelling of its path is not
served by a route below. The proxy
uses the flag as sent and derives nothing from the other fields. The fold does
not cover accent-insensitive matching, NFKC or fullwidth letters, overlong
UTF-8 or a second decoding. The conformance group is `rules3_case` (the
vectors file `rules15f.json`, version 3, table `case_hosts` and `case_closed`,
and the pure list `case`).

The 403 of an address rule has the body `403 Forbidden`, no newline, as the
401 and the 429 of 13.13 have theirs.

**A change of the table never opens a path.** A plugin that applies a table
without a reload commits what it holds in more than one piece (HAProxy: one
map file after another). Between the pieces every route that can be chosen
must still have all of its records. The proxy-haproxy order is: (1) the
per-route records as the union of the old and the new table, (2) the routing
maps (host, exact, prefix, ACME) first with what the new table adds and then
what the old one had that the new one drops, (3) the per-route records as the
new table has them. Removing a sub-rule under a refused parent, and a rule
that changes from prefix to exact, are the cases that failed with the
opposite order (a routing map pointing at a route whose address record was
not yet there answered the request as an open route). A route that leaves
while a request runs on it makes no reload: its backend stays until the
request ends, and takes the route back if it returns.

**Peers.** The address rules see the socket's peer. An IPv4 visitor on a
dual-stack listener arrives as an IPv4-mapped address; the plugin unmaps it
before it compares. The conformance suite listens dual-stack where the host
has an IPv6 loopback, so the cases with an IPv6 peer (`::1`) and with a
mapped one run for real; without IPv6 they are skipped with a message.

**Limits.** A rule is at most 8 KiB on the wire, an environment has at most
256 rule routes and 256 KiB of rules, a table at most 4 MiB of rules. The
core checks these; the plugin still refuses a field outside them.

**Per-route failure.** A plugin checks every rule field again. A route whose
field it refuses is installed closed (it answers 503) and listed in the answer
of `apply`; every other route is applied, and the apply does not fail for it:

```json
{"generation": 12, "rule_routes": 3,
 "refused": [{"id": "r-1", "field": "rewrite", "reason": "…"}]}
```

`rule_routes` is the number of routes loaded with rule fields and is always
present (0 is a value). `reason` is at most 200 bytes. The core compares
`rule_routes` with what it sent.

**Request lines.** Two new values of `reason` join the closed list: `rule`
(the route's own status or redirect answered) and `address` (the peer's
address is not allowed).

### 13.13 Round 15f-2: passwords, limits, cookie flags and request headers

The protocol version stays `0.3`. Every new field is optional, is omitted
when empty (a table that uses none of them has the bytes it had before), and
is sent only to a plugin that named its feature.

**Features.** Six names join the closed set of 13.12: `password`, `rate`,
`max_requests`, `cookies`, `request_headers` and `long_timeout`. A plugin
that does not declare one gets no field of it: the core sends the routes
that need it closed (they answer 503). A plugin that still receives such a
field closes the route itself and lists it in `refused`; it never serves the
route without the field. Round 15g adds a thirteenth name, `weights` (13.5):
it adds no field; a plugin without it is sent weight 1 for every backend.

**Fields.**

| Field | Type | Feature | Meaning |
|---|---|---|---|
| `auth[]` (table) | list of records | `password` | the passwords the routes name; only the records some sent route names are sent; at most 32 per environment and 256 on the server |
| `routes[].auth` | string | `password` | the id of a record of `auth[]`: the route asks for a password. The core sends `allow_plain_http` false on such a route |
| `hosts[].strip_basic` | bool | `password` | some route of the host has a password: a `Basic` `Authorization` is removed toward the application on every route of the host, also when it follows another scheme in one comma-joined value (`Bearer t, Basic c`: the whole value goes); a value with no `Basic` element passes |
| `routes[].rate` | `{id, requests, per_seconds}` | `rate` | `requests` 1 to 100,000 per `per_seconds` 1 or 60; `id` is the origin route's id (`r-` and 16 hex digits), so routes that inherit one rate share one count |
| `routes[].max_requests` | `{id, requests}` | `max_requests` | requests in flight, 1 to 10,000; `id` as for `rate` |
| `routes[].cookies` | `{secure, http_only, same_site}` | `cookies` | flags added to each `Set-Cookie` line of the answer when it lacks them; `same_site` is `lax`, `strict` or `none` (`none` needs `secure`); a flag the application wrote is kept |
| `routes[].request_headers` | `{set, remove}` | `request_headers` | changes to the request toward the application, from a closed list of 15 names; `set` is a list of `[name, value]`, `remove` a list of names, both with canonical names and sorted; values are 1 to 1,024 bytes of 0x20 to 0x7E, static, never expanded |
| `routes[].response_timeout_seconds` over 300 | int | `long_timeout` | 301 to 3600 whole seconds, allowed only with `max_requests` of 1 to 100; any other value over 300, and any over 3600, is refused. Every timeout over 300 is the long timeout: a proxy that has fewer tiers than seconds rounds it up to its long one, and never gives its long tier to a route without `max_requests`. A value of 1 to 300 is applied as sent (a proxy with tiers rounds it up to its next tier). 0 on a route to the daemon is the long timeout (the daemon times its own streams); 0 on a service route is the core's default, 60 seconds. An upgraded connection is idle for at most 300 seconds, whatever the route's timeout, and for up to 3600 seconds only on a route with `max_requests` of 1 to 100 (and on a route to the daemon with no timeout) |

An auth record is `{"id", "realm", "key", "users": [{"name", "hash"}]}`. `id`
is `a-` and 16 lower case hex digits. `realm` is 1 to 64 bytes of
`[A-Za-z0-9 ._-]`. `key` is 64 lower case hex digits. `users` holds 0 to 16
entries sorted by name (0: nobody gets in); a `name` is 1 to 32 bytes of
`[A-Za-z0-9._-]`; a `hash` is 64 lower case hex digits:
`hex(HMAC-SHA256(key, name ":" password))`. A plugin checks every record
again; two records of one id refuse the whole table.

**Secrets.** The `key` and the `hash` values are secrets, as are the user
names and any `Authorization` value. The plugin keeps them in memory (or in
its memory-backed directory with mode 0600) and never writes one into a log
line, an error, a `refused` reason, a status or apply answer, or an access
line. A script failure logs a fixed marker, never the text of the exception.
The password itself never crosses the wire.

**The password check.** The credential is an `Authorization` header of
scheme `Basic` (any case of the scheme) whose value is base64 of at most 512
decoded bytes, `user ":" password`; the user is the bytes before the first
`:`. A wrong password and an unknown user take the same work: one keyed hash
of the decoded bytes, then every user of the record is compared in full, with
loops whose length does not depend on the name sent. On a route with a
password the `Authorization` header is never sent to the application, also
when the password is right.

More than one `Authorization` line is 400 on every host, whether or not a
route is found or has a password: which line the application would read is
not for the proxy to guess. It is answered before any route is known, so it
is not counted for the lock, is no failure and has no `password_wrong` line.

A route with a password is never served in clear text on a host with TLS: a
request on port 80 gets the 308 redirect to HTTPS, whatever the route's
redirect flag says (the core sends `allow_plain_http` false on such a route,
and the proxy does not let a flag turn it on), before any password is asked.

**Keys of the counters.** A client key is the peer of the socket, never a
header: an IPv4 address (a v4-mapped peer as its IPv4) is the /32; an IPv6
address is the /64, and for the lock also the /48. The window is fixed and
aligned to Unix time, `floor(now / per)`. The lock counts counted failures
per auth record and client in a window of 60 seconds: 10 from one /32 or
/64 lock that client, 100 from one IPv6 /48 lock the /48, until the window
ends. A counter is written only by a counted failure: a request without
credentials, a request of a client that is already locked and a request of
any other client write none, and a client that is locked stays locked while
thousands of other clients ask once without credentials. A rate counts per origin route (`rate.id`), client key and window.

**Order of a request.** From the route lookup on (it follows the order in
13.12 up to the address check):

1. The address check: 403, reason `address`. It counts nothing below.
2. The password. A locked client gets 429, reason `password`, before any hash
   is computed and whatever it sends (a right password included). No
   `Authorization` of scheme `Basic`: 401, reason `password`, not counted. A
   value that does not decode, is over 512 bytes decoded, names an unknown
   user or has a wrong password: 401, reason `password`, counted as a failure.
   The line of a counted failure has reason `password_wrong`; the 401 without
   `Basic` credentials and the lock's 429 keep `password`. A `password_wrong`
   line is sent to the core in every access-log mode, `off` included, under
   the route's usual line limit (the core counts it for the guessing alarm and
   keeps it only when the mode would); no other line is sent in mode `off`.
3. The rate: the client's count in the window rises by one; over the limit:
   429, reason `rate`. Only requests that passed steps 1 and 2 count.
4. The body limit: 413.
5. The route's own `status` or `redirect` (reason `rule`); it takes no slot of
   `max_requests`.
6. The requests in flight: at the limit, 503, reason `busy`; else the request
   holds a slot until its answer is sent or the client leaves (an upgraded
   connection holds it while open). A route with `max_requests` whose counter
   cannot be taken or tracked answers the same 503. Then the request headers
   are changed and the backend is asked.

**The answers.** Fixed texts and headers:

| Status | Body | Headers | `reason` |
|---|---|---|---|
| 401 | `401 Unauthorized` | `WWW-Authenticate: Basic realm="<realm>", charset="UTF-8"`, `Cache-Control: no-store` | `password` |
| 429, locked | `429 Too Many Requests` | `Retry-After` (the seconds left of the window, 1 to 60), `Cache-Control: no-store` | `password` |
| 429, rate | `429 Too Many Requests` | `Retry-After` (`per_seconds` minus `now` modulo `per_seconds`, 1 to 60), `Cache-Control: no-store` | `rate` |
| 503, busy | `service busy` | no `Retry-After` | `busy` |

These are refusals: they carry neither the route's response headers nor
cookie flags, as the 403 of 13.12.

**The answer from the application.** The answer passes the route's response
headers, then the cookie flags, then on a route with a password the cache
rule, then the host's default headers (13.8). The cache rule: remove `public`
and `s-maxage` from `Cache-Control`; add `private` when neither `private` nor
`no-store` is there; add `Cache-Control: private` when the answer has none.
Cookie flags are added to each `Set-Cookie` line alone, as `; Secure`,
`; HttpOnly`, `; SameSite=Lax`; a line that cannot be parsed is removed
alone and counted.

**The guard.** A host is also sent with `guarded` when any route of it has a
password, or has `rate` or `max_requests` on a path other than `/`.

**Fail closed.** A failure of the plugin's own machinery in the password, the
rate, the requests in flight or the request headers is a 503 and never a
pass. A failure in the cookie or cache step removes every `Set-Cookie` of
that answer and, on a route with a password, sets `Cache-Control: no-store`.
A missing record, or a route whose record is not yet written, answers 503.

**A change never opens a path.** The records a route names are written before
the routes that name them and removed after them (13.12 gives the order for a
plugin that commits in pieces). A changed record is replaced in one write,
never deleted first. If the plugin cannot write a record it deletes the old
one, so that the routes naming it answer 503 and an old password never stays
in force, and it lists those routes in `refused` with the reason
`auth record not written`.

**An apply answers when the change is in force.** The plugin answers an apply
only after every record of the table is in force for every new request: a
request that begins after the answer meets the new key and the new hashes
(an old password is 401, a new one is 200), never a mixture of the old and the
new table. A plugin that applies in the background does not answer before it
has finished. (What the core does between a change of a secret and its apply
is the core's: its call may return before the table is rebuilt and sent.)

**Request lines.** Four values of `reason` join the closed list: `password`
(401 without `Basic` credentials, or 429 for a locked client), `password_wrong`
(401 for a counted failure), `rate` (429) and `busy` (503).

**Status.** The answer of the status hook may carry these counters, all
omitted when zero or empty: `reloads_last_hour` (HAProxy; nginx 0),
`zones_full` (names of the plugin's tables that were full, refused or evicted
an entry at any time since the previous status call, so that a table that
filled and drained between two calls is still named; the names are `authfail`
for the lock's counters, `rate` for the rate counters, `busy` for the
requests in flight, and the plugin's own names for its other tables, sorted;
a plugin that cannot see a table's eviction looks at the table's use itself
while requests flow, and remembers a table that was full until the next call,
also when its entries have expired by then),
`evictions` (counters evicted from a full table: best effort, a plugin that
cannot count them says 0 and names the table in `zones_full`),
`cookie_lines_removed`, `cookie_filter_failed` (answers whose `Set-Cookie`
lines were all removed) and `script_failures` (the fixed markers counted).

A plugin that must restart a worker to change a limit (a table size, a
limit on the zones) may lose the counters of the lock, the rate and the
requests in flight with it; the restart is counted in `reloads_last_hour`.

### 13.14 The edge listener (protocol 0.4, feature `edge`)

A provider plugin (section 18) brings visitors to the server from outside,
through a tunnel, to one extra listener of the proxy: `edge`, on the provider
bridge's gateway address, not public. It is one socket for every provider
instance. A proxy that declares the feature `edge` in `hello` is handed it as
the third descriptor (13.2), and gets `edge` and `hosts[].edge_peer` in the
table (13.5). It serves the listener by six rules; the first to fail answers
as written, and nothing of it reaches a backend.

1. **The peer first.** The peer's address is compared before anything else
   is read. A request whose `Host` is not exactly an edge host (a host with
   `edge_peer`), or whose peer address is not that host's `edge_peer`, is
   421. The visitor header is not read yet: a request with none is 421 too.
   An unknown peer, an unknown host, a name a wildcard would match and a
   host with a port are all 421. A `Host` header with a port answers 421. An
   absolute-URI request target whose authority carries a port answers 421 or
   400 (nginx 421 by its host map; HAProxy's parser refuses an authority that
   differs from `Host` with 400 before any rule, as on the public
   listeners); neither is ever served.
2. **Only routes with backends.** A `to_daemon` route, a `plain_only` route
   and a route without a host answer 421 on this listener. The daemon
   backend is never reached through it (so `Ulvo-Client`, `Ulvo-Scheme` and
   `Ulvo-Route`, which go only to the daemon backend, never appear here).
   **Exception (round 14d, feature `console`):** a proxy that names `console`
   serves one daemon route here: the one of key `server` whose host the core
   marks with `edge_peer` (the own domain behind Cloudflare Access). It admits
   it only from the default connection's container address (rule 1's check,
   unchanged) and sends the daemon the four headers and, beside them,
   `Ulvo-Via: edge` and `Ulvo-Access` (the value of the one
   `Cf-Access-Jwt-Assertion` line; two lines are a 400, none: the header is
   not sent). On every other listener and route neither header is ever sent,
   and a visitor's `Ulvo-*` is still a 400. The daemon, not the proxy,
   verifies the token. Section 13.16 says the rest.
3. **The visitor header.** `edge.visitor_header` must occur exactly once, as
   one line, with one bare address: no list, no port, no brackets, no zone,
   no folded line, no spaces, no CIDR, no leading zeros in an IPv4 octet;
   else 400. An IPv4 address mapped into IPv6 (`::ffff:a.b.c.d`) is
   unmapped. The address read is the client in `X-Forwarded-For` (set,
   never appended), in the request line, in `allow` and `deny`, and in the
   rate keys. Every name in `strip_headers` is removed after the header is
   read, the visitor header itself among them when the core lists it; a name
   that is not listed passes (13.6).
4. **The request is HTTPS.** No 308 even for a host with `redirect_https`;
   `X-Forwarded-Proto: https`, `Ulvo-Scheme: https`, and HSTS as on 443.
5. **The parser's refusals hold.** Every refusal of 13.6, 13.10 and
   section 15 applies here as on 80 and 443: ambiguous framing, `CONNECT`,
   `ulvo-` names, names with an underscore, `Upgrade` other than one
   `websocket`, an oversized head or URI. A tunnel reuses connections across
   visitors; a desync would let one visitor prefix another's request.
6. **An edge host is a TLS host on 80 and 443.** With a stored certificate it
   is served as any such host; without one it is absent on 443 and port 80
   answers 308 to `https://HOST...` (a host with `tls` `off` and
   `redirect_https`). On port 80 a host with an `edge_peer` ALWAYS answers
   308 to https: also when the table says `redirect_https: false`, also when
   it has a certificate, and also when its route has `allow_plain_http`. Only
   its `plain_only` routes (the ACME path among them) are served there.

### 13.15 The origin lock (feature `lock`)

A provider whose proxy carries the visitors (Cloudflare with a proxied
record) reaches the server from a known set of addresses. A proxy that
declares the feature `lock` in `hello` is sent `edge.sources` and
`hosts[].proxied` in the table (13.5) and serves a host marked `proxied` on
the listeners `http` and `https` by six rules, in this order. The core sends
neither to a proxy that did not declare the feature; the wire stays 0.4.
`edge` is present in the table when the table has an edge peer or a host with
`proxied`; the listener `edge` exists only with the feature `edge`.

1. **The peer first.** The peer is the socket's address, an IPv4-mapped one
   (`::ffff:a.b.c.d`) unmapped. It is compared with `edge.sources`, both
   families, before any header of the request is used.
2. **A peer inside.** `edge.visitor_header` must occur exactly once, as one
   line, with one bare address, as 13.14 rule 3 says (no list, no port, no
   brackets, no zone, no folded line, no spaces, no CIDR, no leading zeros);
   else 400. That address is the client for everything a client is used for:
   `X-Forwarded-For` (set, never appended), the request line, the keys of the
   rate limits, `allow` and `deny`. The scheme stays the listener's: the
   request on 80 is plain, and `X-Forwarded-Proto` is not taken from it. The
   header is read before the redirect to HTTPS (a missing one is 400 there
   too). A route that goes to the daemon and a route of no host (they match
   every host: the ACME path) keep the socket's peer as the client, as
   `X-Forwarded-For` and as `Ulvo-Client`, and read no visitor header.
3. **A peer outside, `lock`.** 403 with a fixed body, `reason` `origin_lock`
   in the request line (status 403, counted as answered by the proxy). The
   answer comes before the redirect to HTTPS, the password, the rules and the
   limits, on port 80 too. No backend is dialled and no header of the request
   is read for it.
4. **A peer outside, `open`.** The host is served as any host is: the client
   is the peer, and the visitor header is removed.
5. **A host that is not marked.** Served as before. The Cloudflare headers
   (the visitor header and every name the core lists in `strip_headers`) are
   removed on every listener, after rule 2 has read the visitor header.
6. **No sources.** A `lock` host in a table whose `edge.sources` is empty or
   absent answers 403 to everybody. The core never sends such a table.

The check is per request, by the connection's peer: an HTTP/2 connection that
names two hosts is judged for each, and a peer that is outside for one host is
not outside for an unmarked one.

A proxy refuses the whole table (an `invalid` answer to `apply`, the table in
force stays) when `edge.sources` has more than 64 entries or an entry that
does not parse as a prefix, when a `proxied` value is not `lock` or `open`,
when a host with `proxied` also has an `edge_peer`, when a host with
`proxied` has a route with `to_daemon` other than `notice` (the core sends the
routes of a marked host whose certificate is not ready as `to_daemon: "notice"`:
an outside peer is answered 403 as on any marked host, an inside peer gets the
notice with the socket's peer as the client, never the visitor header's
address), or when a host has `proxied` and the
table has no `edge` section.

The reason `origin_lock` joins the closed list of 13.10.

### 13.16 The console route (round 14d, feature `console`)

The own domain behind Cloudflare Access is the server's web UI. A proxy that
declares `console` in `hello` serves, on the listener `edge` only, ONE daemon
route: the route of `to_daemon` `server` whose host is an edge host (it has an
`edge_peer`). Everything else of 13.14 holds for it unchanged: the peer and
the host first (rule 1), then the visitor header (rule 3). Every other daemon
route (`registry`, `acme`, `notice`), a `plain_only` route, a route without a
host and a wildcard stay 421 on that listener.

For such a request the daemon backend gets the four headers of today
(`Ulvo-Route: server`, `Ulvo-Scheme: https`, `Ulvo-Client` the visitor's
address, `Ulvo-Request-Id`) and, beside them:

- `Ulvo-Via: edge`;
- `Ulvo-Access`: the value of the ONE `Cf-Access-Jwt-Assertion` line, read
  before `strip_headers` removes it. Two or more lines: 400, no backend is
  dialled. No line, a line that does not have the characters of a JWT
  (`A-Za-z0-9._-`) or one over 8192 bytes: `Ulvo-Access` is not sent (the
  daemon refuses or lets the webhook path through; that is its decision).

On every other listener and every other route (the same host on 80 and 443,
every other daemon route, every service) `Ulvo-Via` and `Ulvo-Access` are
never sent: the proxy deletes both, whatever the client sent (a client's own
`Ulvo-*` line is a 400 first). The token is in no access-log field and no
error-log line. A proxy refuses the whole table when a `server` route of an
edge host is `plain_only` or not exact, or when an edge host has two of them.

The suite's group `console` runs only for a proxy that declares the feature:
the marked host from the right peer reaches the daemon with the four headers
and the two; from another peer 421; the same host on 443 (and on 80, where an
edge host answers 308) reaches the daemon without the two, even when the
client sends `Cf-Access-Jwt-Assertion`; two assertion lines 400; a client's
`Ulvo-Via` or `Ulvo-Access` 400; an unmarked `server` host, a `registry`
route, the notice route and an `acme` route on the edge listener 421; a
WebSocket upgrade on the marked host passes.

### 13.17 Waking a sleeping service (round 11a, feature `wake`)

A service with `min = 0` that has been idle has no container. Its route stays
in the table with no backend, `wake` true, `wake_seconds` and `wake_group`. A
proxy that declares `wake` in `hello` promises:

1. **The rules run first.** The address rules, the password, the rate, the
   redirect to HTTPS, the body limit and every other refusal of 13.12 and 13.15
   decide before the hold: a visitor who is refused never wakes the service.
2. **A request for a route with `wake` and no backend is held**, not answered
   503. The proxy calls the core ONCE for the route, however many requests wait
   (`POST /plugin/v0/proxy/wake`, body `{"id": "<route id>"}`; `sdk.Client.
   ProxyWake`), and every held request waits for that call. The id is the
   proxy's own (the route the request matched), never a value of the visitor.
   The core answers `200 {"ready": true}` only when a replica is ready and the
   proxy has answered an `apply` whose table names it; `503` with the reason
   `wake_refused` (no room, a quota, stopped), or `504` with `wake_timeout`
   `wake_seconds` after the call.
3. **The address comes from the proxy's own table.** The answer of the core
   carries no address and none is read from it. When the core said ready, each
   held request is sent to a backend of the table the proxy last applied for
   that route, as an `IP:port` literal; a route that has none ends the request
   in 503, reason `wake_refused`.
4. **Nothing of the request is read during the hold** beyond its head: the
   body is streamed to the backend afterwards (a 5 MiB POST arrives whole). A
   held request counts as in flight (the gauge of 13.11 and `max_requests`).
5. **Failure**: `503`, body `service unavailable` and the header `Retry-After:
   5`, the same bytes in every proxy; the access reason is `wake_timeout`,
   `wake_refused` or `busy` (the closed list of 13.10 gains the first two).
6. **Bounds**: at most 256 held requests per route, 512 in all and 128 per
   `wake_group`; over a bound the request is answered at once as in 5 with the
   reason `busy`. A visitor who leaves frees its place and the wake goes on. A
   proxy that is restarted ends its held requests; the next request is held
   again.
7. A header `Ulvo-Backend` or `Ulvo-Reason` from a visitor is a 400 as every
   `Ulvo-` header is (13.6).

**A table applied during the hold.** The core keeps `wake` on the route while
its start runs. A proxy must all the same not end the held requests of a route
because a later table names it without `wake` and without a backend: only the
core's answer to the one call, or a table that no longer has the route, ends
them. A new request for such a route joins the call that is open.

A route with `wake` and one or more backends is an ordinary route: `wake` is
then ignored. A proxy that does not declare `wake` never gets `wake`,
`wake_seconds` or `wake_group`, and the core never puts a service to sleep
while it runs.

The Go adapters share `internal/adapter.WakeHub` for 2 to 6: a Unix socket
`wake.sock` (mode 0600) in the plugin's directory, one path `GET /wake?id=`,
answered `200` with `Ulvo-Backend: IP:port` or `503` with `Ulvo-Reason`.

## 14. The proxy conformance suite

`sdktest.RunProxyConformance(t, sdktest.ProxyTarget{...})` runs the real
plugin process (and the proxy it brings) against the SDK's fake core. The
fake core owns two real listening sockets and hands them over on
`listeners.sock`; it serves certificates from a test CA; the suite starts
its own backends and makes real HTTP, HTTPS and HTTP/2 requests. Every case
starts a fresh plugin.

| Case | What it checks |
|---|---|
| `hello_and_status` | hello says 0.4 and `proxy`; the listeners are asked for; status describes the table in force |
| `apply_rules` | `operation_id` is required; the same operation twice gives the same answer |
| `routing_by_host_and_longest_path` | host, then the longest path prefix, on HTTP and HTTPS |
| `unknown_host_404` | an unknown `Host` is 404 and reaches no backend |
| `to_daemon_headers` | a `to_daemon` route arrives at the daemon backend with the four `Ulvo-*` headers and the visitor's address; a service gets none |
| `visitor_ulvo_header_400` | an `Ulvo-*` header in any case, over HTTP/1.1, TLS and HTTP/2, is 400 |
| `strip_headers_and_forwarded_for` | every name of `strip_headers` and every name with `_` is gone; `X-Forwarded-For` is set, not appended |
| `request_id` | a new `X-Request-Id` for every request; the visitor's is discarded |
| `only_websocket_upgrades` | `h2c` and other upgrades are refused; a WebSocket upgrade carries data |
| `round_robin_and_next_on_refused_dial` | requests spread over three backends; a refused dial goes to the next |
| `dead_backend_mid_body_one_request` | a backend that dies in the middle of a body gets ONE request, the visitor 502 (Content-Length and chunked) |
| `third_dial_never_after_a_taken_request` | replicas `[refuses, dies after taking the request, third]` in every rotation: the visitor gets 502 and the third replica gets nothing; only when the third is the first replica does it answer 200 |
| `third_dial_never_after_a_closed_request` | the same where the second replica reads the whole body and closes the connection without answering |
| `idle_websocket_outlives_response_timeout` | a WebSocket silent for 7 s with `response_timeout_seconds` of 2 stays open on HTTP and HTTPS: that timeout is for the response's headers |
| `refused_requests_have_request_lines` | a route with no replica (503) and a body over `max_body_bytes` (413) each leave a request line with the route's `id` and that status |
| `body_limit_413` | 413 over `max_body_bytes` with `Content-Length` and chunked; bodies within the limit pass |
| `redirect_https_308_flagged_hosts_only` | 308 to HTTPS only for hosts with `redirect_https`, method and query kept |
| `tls_off_host_absent_on_443` | a host with `tls` `off` is served on 80, gets no certificate and no routing on 443 |
| `unknown_sni_no_certificate` | an unknown or missing SNI gets no certificate |
| `sni_host_mismatch_421` | SNI and `Host` differ: 421 |
| `certificate_replaced_under_load` | a new apply with a new certificate: the new one is served, no request fails meanwhile |
| `hundred_applies_websocket_alive` | 100 applies; an open WebSocket still carries data |
| `request_lines` | a line for every request with the route's `id`, no query string, the backend and the request id |
| `in_flight_gauges_return_to_zero` | gauges above 0 under load, 0 afterwards |
| `security_headers_default` | section 13.8 in `default`, HSTS only on HTTPS for a host with `hsts` |
| `security_headers_strict` | section 13.8 in `strict` |
| `security_headers_off` | no header added in `off` |
| `security_headers_application_value_wins` | the application's own values pass unchanged |
| `server_and_powered_by_removed` | the application's `Server` and `X-Powered-By` are removed |
| `head_within_limit_accepted` | with `header_bytes` at 32768, a head of about 30 KiB (one long header value, and separately six headers adding up to it) is accepted and arrives intact, on HTTP/1.1 and HTTP/2 |

A plugin that cannot pass a case lists it in `ProxyTarget.Skip` with the
reason; every such entry is a known gap, not a pass.

`sdktest.RunProxyRules` runs the cases of rules by path (13.12) after the ones
above; a plugin that does not declare a case's feature skips it. Each case runs
the vector group of the same name: the shared file `rules15f.json` holds the
groups 1 and 2 and the `clean`, `encode`, `accept` and `refuse` lists; the other
requests are written in Go beside the cases (`proxycases_round15f_data.go`) and
are not part of the shared JSON. The 14 cases:
`rules_features_hello`, `rules_clean_path_guarded`, `rules_clean_path_unguarded`,
`rules_exact_and_prefix`, `rules_exact_host_no_wildcard`, `rules_host_spellings`,
`rules_rewrite`, `rules_redirect`, `rules_response_headers`, `rules_addresses`,
`rules_order`, `rules_limits`, `rules_failure_modes`, `rules_refuse_vectors`.
Every request that has a route is also checked for its request line (status and
reason, in order) and for its counter; a 400 that no route took is checked
against the `unrouted` counters.

The cases of 13.13 run after them (`rules2_...`; the ones a plugin has no
feature for are skipped). The ones of the fixes after the reviews:
`rules2_password_lock_visitors` (a locked client stays locked while 9,000
other clients ask once without credentials),
`rules2_authorization_lines` (two `Authorization` lines are 400 on every
host, not counted, no `password_wrong`), `rules2_password_plain_http` (a
password route on a TLS host is 308 on port 80 whatever the redirect flag
says), `rules2_guard_400_counted` (the 400 of the guard, `//admin` and
`/admin;x` included, is a line with the id of the chosen route and reason
`bad_request`), `rules2_zones_full` (20,000 clients with a counted failure name `authfail` in
`zones_full`), `rules2_403_not_rate_counted` (a 403 of an address rule counts
nothing for the rate). The drill fix adds `rules2_secret_rotation_in_force`
(after each of 30 rotations of a record's key and password the very next
request with the old password is 401 and with the new one 200) and
`rules2_zones_full_rate` (60,000 distinct clients on a route with a rate of 10
a minute are all answered, 200 or 503, and `rate` is in `zones_full`).
`rules2_long_timeout` also checks that 301 and 1800
seconds are refused without `max_requests`, and `rules2_cookie_flags` and
`rules2_strip_basic` that a refusal carries neither the route's headers nor a
cookie flag, and that `Bearer t, Basic c` loses its whole value.

The cases of round 15f-3 follow (`rules3_...`; skipped, with the reason
printed, by a plugin that does not declare `guard`): `rules3_case` (the vectors
group of that name: every request of the tables `case_hosts` and `case_closed`
compared in status, route, backend, upstream and reason, with the counter and
the line of the 400, as `rules2_guard_400_counted` does),
`rules3_case_table_change` (`/ADMIN` is 200, then 400 once a table with a guard
on `/admin` is applied, never 200 while that table is applied again under load,
and 200 again after the table without it) and `rules3_case_refused_route_guards`
(a route the plugin refuses that carries `guards`: `/admin` is 503, `/ADMIN`,
`/Admin/users` and `/%41dmin` are still 400).

The case of round 15g (`weights_split_and_change`; skipped, with the reason
printed, by a plugin that does not declare `weights`): a route with two
backends of weights 1 and 3 gets 400 requests, on new connections and on one
kept connection, and each share is within 4 points of 25 and 75; a new table
with 3 and 1 turns the split around for the next 400; a request that is in
flight when the table changes is answered.

**The cases of waking (round 11a, group `wake`; skipped, with the reason
printed, by a plugin that does not declare `wake`).** The fake core answers
`POST /proxy/wake` as a test says: after a delay it applies the same table with
a backend and says ready, or refuses, or times out. A route unknown to the
tables in force is a 404. The cases: `wake_holds_and_forwards` (the request is
held until the table with the backend is applied, one core call with the
route's id, the path and query reach the backend, a second request is not
held), `wake_many_at_once_one_call` (20 requests at once, one core call, 20
answers 200 from the backend), `wake_refused_is_503` and `wake_timeout_is_503`
(503, `Retry-After: 5`, `service unavailable`, the access reason; no backend
is dialled), `wake_post_body_arrives_whole` (a 5 MiB POST, length and SHA-256
equal at the backend), `wake_rule_runs_before_the_hold` (a route with a
password: no password or a wrong one is 401 and the core is never called; the
right one wakes it; needs `password`) and `wake_visitor_cannot_send_ulvo_backend`
(`Ulvo-Backend` and `Ulvo-Reason` from a visitor are 400, nothing is dialled
or woken).

Listed difference of HAProxy: a raw 8-bit byte in the request line is answered
400 by HAProxy's own parser (the percent-encoded form agrees with nginx and the
vectors); the reason of such a 400 is none.

Listed difference of HAProxy: it needs a `tune.bufsize` of at least 16384 for
HTTP/2, which is `limits.header_bytes` plus 1024, so its plugin refuses a table
whose `header_bytes` is under 15360 (the table in force stays). The core sends
32768. The other proxies accept `header_bytes` from 4096.

**The cases of the edge listener (0.4).** `sdktest.RunProxyEdge` runs after
the others, as `edge/...` in `RunProxyConformance`; a plugin whose manifest
does not name the feature `edge` skips the whole group with the reason
printed. The fake core then owns a third listener, `edge`, on `127.0.0.1`,
and hands it over as the third descriptor. The cases connect to it FROM a
chosen source address, with a `net.Dialer` whose `LocalAddr` is the peer: the
loopback aliases `127.0.0.2` and `127.0.0.3` stand for two provider instances
(any `127.0.0.0/8` address is local on Linux; a host that cannot bind one
skips the case). The fixture has two edge hosts (one per peer), an edge host
without a certificate, an ordinary host, a wildcard, and on the first edge
host a `to_daemon` route, an `acme` route and a `plain_only` route. The 13
cases: `edge_hello_declares_feature_and_listener`,
`edge_serves_a_host_to_its_peer`,
`edge_421_wrong_unknown_peer_unknown_host_wildcard` (rule 1: a wrong peer, an
unknown peer, the daemon's own loopback address, an unknown host, a host that
is not an edge host, a wildcard, a port in `Host`; each with and without a
visitor header; and an absolute-URI target whose authority carries a port,
which may be answered 421 or 400 and is never served),
`edge_421_daemon_and_plain_only_routes` (rule 2), `edge_visitor_header_400`
(rule 3: missing, empty, doubled, a list, bracketed, a port, a zone, folded,
not an address, a CIDR, spaces, leading zeros, each 400; a bare IPv6 address
is served. One sub-case is looser, because the edge listener refuses what
the public listeners refuse, no more and no less: a value folded after an
EMPTY first line, `CF-Connecting-IP:` then `\r\n 203.0.113.7`, may be
answered 400 or served with exactly that one address as the client, which is
what HAProxy's parser does with any such fold; nothing else passes), `edge_ipv4_mapped_address_unmapped`, `edge_address_set_not_appended`
(the visitor's `X-Forwarded-For` lines and `X-Real-IP` never reach the
backend; the request line's client is the visitor),
`edge_allow_rule_reads_the_visitor` (needs the feature `address`; `allow`
and `deny` are checked against the visitor, mapped addresses included),
`edge_is_https_no_308_hsts` (rule 4), `edge_strip_headers_after_visitor_read`
(every listed name removed on the edge and on 80 and 443, the visitor header
read first, an unlisted `cf-x-new` passes everywhere),
`edge_host_is_a_tls_host_on_80_and_443` (rule 6),
`edge_host_with_certificate_always_308_on_80` (rule 6: an edge host WITH a
certificate and `redirect_https` false answers 308 to `https://HOST...` on
port 80, never reaching a backend, while its `plain_only` route is served
there) and
`edge_parser_refusals_hold` (rule 5: the `ulvo-` names, Transfer-Encoding
with Content-Length (it follows the public case
`transfer_encoding_with_content_length_refused`, and is not checked where a
plugin lists that case in `Skip`, as HAProxy does), two `Host` headers of
two different values (as `doubled_host_refused`), `CONNECT`, `Upgrade: h2c`, an
oversized URI and header, and an underscore name dropped; each request has a
good visitor header, so the refusal is the parser's). These are the
refusals of 13.6, 13.10 and 15 written for this listener; the other cases
of this section run against 80 and 443 only. `Ulvo-Client` and
`Ulvo-Scheme` on the edge cannot be observed (rule 2) and are asserted
absent at a service backend.

`sdktest.NewFakeEdge` is a provider (section 18) that answers from a map and
records its requests; `FakeEdge.Plugin` is a plugin that serves it, so a test
can run a provider beside a real proxy or beside the core under test.

A proxy may skip `body_limit_413` when it cannot limit a body sent in chunks
exactly (HAProxy cannot: the limit of a chunked body is then left to the
application). That is the only skip meant for this reason. A body with a
`Content-Length` over `max_body_bytes` is always refused exactly, and stays
tested by `refused_requests_have_request_lines`, which no proxy may skip.
The skip is a known difference to be named in the proxy's documentation.

## 15. The proxy hardening suite

`sdktest.RunProxyHardening` runs against the same target. Each case is a
line of the list "what the proxy is told".

| Case | What it checks |
|---|---|
| `tls_1_0_and_1_1_refused` | TLS 1.0 and 1.1 are refused; 1.2 and 1.3 work |
| `no_version_in_server_or_error_pages` | no software name or version in `Server` or in error pages |
| `transfer_encoding_with_content_length_refused` | both headers in one request: 400 or closed, nothing reaches the backend |
| `transfer_encoding_with_content_length_framed_once` | runs only when the plugin lists the refusing case above in `Skip`: the proxy follows RFC 9112 6.3 instead, so the backend gets exactly one `Transfer-Encoding` and no `Content-Length`, and the client connection is closed after the answer. A proxy may not simply skip the pair |
| `doubled_host_refused` | two `Host` headers: 400 or closed |
| `header_name_with_underscore_dropped` | such a header never reaches the backend |
| `oversized_header_refused` | a header or a header count over the limit: 4xx or closed |
| `oversized_uri_refused` | a URI over `header_bytes`: 4xx or closed |
| `http2_max_streams_honoured` | the proxy advertises `SETTINGS_MAX_CONCURRENT_STREAMS` of at most `http2_max_streams` |
| `slow_headers_cut_at_the_timeout` | a client that never ends its headers is cut after `header_timeout_seconds` |

## 16. Changes from 0.1

- New extension point and capability `proxy`; new manifest keys `kind` and
  `[proxy]`; new hooks `proxy/apply` and `proxy/status`; new plugin calls
  `proxy/certificates/ID` and `proxy/requests`; new socket `listeners.sock`.
- The body limit of one hook (`proxy/apply`) is 8 MiB.
- Provider plugins are unchanged and keep speaking 0.1.

## 17. Changes from 0.2

- Proxy plugins speak 0.3 (section 13.12). `hello` carries `features`; the
  route has `exact`, `rewrite`, `answer`, `response_headers`,
  `no_default_headers`, `allow`, `allow_set` and `deny`; the host has
  `guarded`.
- The answer of `apply` has `rule_routes` and `refused`; a refused rule field
  closes its route and no longer fails the apply.
- The request-line reasons `rule` and `address` are new.
- Round 15g, still `0.3`: the feature `weights` joins the closed set; a plugin
  that names it honours `routes[].backends[].weight` as 13.5 says.
- Round 11a, still `0.4`: the feature `wake` joins the closed set (13.17);
  `routes[].wake`, `wake_seconds` and `wake_group` are sent to a plugin that
  names it; the call `POST /plugin/v0/proxy/wake`; the reasons `wake_timeout`
  and `wake_refused`.

## 18. The kind `provider` and the point `edge` (protocol 0.4)

A provider plugin (manifest `kind = "provider"`, the kind of sections 1 to
12) may list the extension point `edge`: it brings visitors to the server from
outside, for example through a tunnel, to the proxy's edge listener
(section 13.14), or it makes the DNS records that point visitors at the
server's address. The first such plugin is Cloudflare. A provider may also
list `dns` and `certificates` (sections 7.2 and 7.3). The capabilities are the
points' names; the hooks are `POST /hook/v0/edge/converge`, `dns/present`,
`dns/cleanup` and `certificates/sign`. What a provider instance
may do, with which limits, and the one request header its visitors' addresses
come in, are in the core's own table of known providers, never in the
manifest or in `hello`.

### 18.1 One instance per connection

A provider **instance** is one plugin and one connection (the server's default
or a project's own). Each instance has its own container, its own address on
the provider bridge, its own sockets and its own `hello`. It sees its own
connection's settings only. An instance cannot reach another one. The
`edge` listener tells instances apart by their source address (13.14, rule 1).

### 18.2 `hello` of an instance

`hello` is as in section 4 with `protocols: ["0.4"]` and
`extension_points` as the plugin lists them (Cloudflare: `["edge", "dns",
"certificates"]`). The answer grants the capabilities of the core's table
entry for that plugin (no longer a fixed list); an image that does not list
every point of the entry is refused. Its `config` is not the manifest's flat set of fields but:

| Key | Meaning |
|---|---|
| `settings` | object of text: the connection's non-secret values |
| `secrets` | object of text: the secret values. Only in the FIRST `hello` of a container run; a second `hello` of the same run (the run is the container, not the socket connection) is answered without it |
| `server_id` | 32 lower-case hex digits, the server's id. Never a secret. A restored server makes a new one |
| `connection` | `default` or `project/NAME`: a label for words only |
| `connection_id` | the connection's scope: `default` for the server's own, else the project's ID (never its name). A plugin that writes records puts it into their mark. At most the plugin's own limit for a comment applies: Cloudflare's plugin keeps an id of up to 40 characters as it is and shortens a longer one to its first 31 characters, `~` and 8 hex digits of its SHA-256 |
| `edge_target` | `host:port` of the edge listener, for the plugin's tunnel |

`secret_fields` is always `["secrets"]`, also when `secrets` is absent. The
SDK reads these with `Config.Settings`, `Config.Secret(name)`,
`Config.ServerID`, `Config.Connection`, `Config.ConnectionID` and
`Config.EdgeTarget`; a printed
`Config` shows `secrets` as `[redacted]`, and every value inside it is removed
from log lines, errors and action output (sections 3 and 5).

### 18.3 Actions, and the `set` of the last line

The commands of a provider (`connect`, `status`, `disconnect`) are actions
(section 7.1). The request carries `{"action": NAME, "args": {...}}`. The
core keeps no state for the plugin; the plugin has no key-value store for
this. The last line of an action may therefore carry `set`:

```json
{"done": true, "set": {"account_id": "...", "tunnel_id": "..."}}
```

`set` is text to text, at most 16 entries, a key of at most 64 bytes and a
value of at most 3,500 (`sdk.MaxSetValue`; the line must fit 4 KiB). A list that
does not fit is ended with the element `...` (Cloudflare's `zones`; the core
then never believes a host outside the list). It is only on a `done` line; an
error line has none. The
core stores a key only when its table names it as a non-secret field of that
plugin, and drops every other key. The SDK function is `sdk.SetResult(out,
map)`, called from the action before it returns; the last call wins.

The last line may also carry `reveal` (round 14d): a secret the action shows
once, such as a new service token's id and secret. It is text to text, at most
4 entries (`sdk.MaxReveal`), a key and a value of at most 256 bytes each
(`sdk.MaxRevealBytes`), on a `done` line only. The core hands it to the
caller of that one request and puts it nowhere else: not in a log, an audit
row, an event or the store. The SDK function is `sdk.RevealResult(out, map)`;
a revealed value is not redacted. Additive: the protocol stays 0.4.

### 18.4 `POST /edge/converge`

```json
{"server_id": "…", "hosts": [{"host": "app.example.com", "project": "shop", "environment": "prod"}], "address": "203.0.113.10"}
```

`hosts` is the FULL desired state of this connection (at most 2000 hosts); the
instance makes the provider hold exactly these and nothing else Ulvo made
for this server id and connection. The core sends only hosts that its project
uses this connection for and is allowed to (the core's own rules), never the
server's own name or the registry's. A host whose TLS mode is not `auto` is
sent with `"keep": true` (optional; absent is false; the protocol stays 0.4):
the instance makes nothing for it and never deletes a record of its own that
exists for it (see "A host with `keep`" below). A host may be a wildcard `*.name` when the connection has the point `dns` and
the tunnel is off. `address` is the connection's public IPv4 address (empty
when the tunnel is on): a connection is a tunnel or records, never both.
Deadline 120 seconds. The answer:

```json
{"hosts": [{"host": "app.example.com", "kind": "proxied", "detail": "record made by Ulvo"}],
 "sources": ["173.245.48.0/20", "2400:cb00::/32"]}
```

`console` (round 14d, additive, protocol 0.4) is in the request only for the
default connection with the console on: `{"host": "ulvo.example.com",
"team": "name.cloudflareaccess.com", "aud": "..."}`; the host is NOT in
`hosts`. The instance, read-only, proves that the Access application of that
host exists with that AUD and exactly Ulvo's policies, and that the
organization's auth domain is `team` (which must match
`^[a-z0-9-]{1,63}\.cloudflareaccess\.com$`); it fetches the keys from
`https://TEAM/cdn-cgi/access/certs` without ever sending its API token there;
only then does it make the route and the record, as for an edge host. The
answer carries `"console": {"kind": "edge|pending|refused", "detail": "...",
"error": "...", "keys": [{"kid": "...", "n": "base64url", "e": "base64url"}]}`
with at most 8 keys; the core drops a `kind` outside the three.

`sources` is optional: the provider's own address ranges, the ones its proxy
connects from (section 13.15). At most 64 entries of at most 64 bytes; the
core cuts a longer list and checks the rest (each a prefix, none too wide,
none private) and takes the list whole or not at all. Cloudflare's plugin
sends its ranges when the tunnel is off and none when it is on.

| `kind` | Meaning |
|---|---|
| `edge` | the host is served through the tunnel |
| `proxied` | a record points at `address` and the provider's proxy carries the visitors |
| `direct` | a record points at `address`; visitors reach the server itself ("DNS only") |
| `outside` | the name is not carried by this connection: no zone of the token holds it, an NS record of that name exists, or a route that is not ours |
| `pending` | work is under way; the core asks again |
| `refused` | the provider cannot serve the host; `error` says why (a missing permission, a wildcard through the tunnel). It holds the host: use `outside` when a working host must keep its way |

`error` with `proxied` or `direct` is a fault the host is served with (the
zone's SSL/TLS mode, in the list below). `detail` and `error` are text of at most
300 bytes, without secrets. An answer for a host that was not asked, and a
`kind` outside the list, are dropped by the core. The call is repeatable; an
answer never makes the core remove a working path (the core's rules).

Cloudflare's plugin, with the tunnel off, per asked host in a zone of the
token lists every record of that exact name:

- No record, or only types other than A, AAAA, CNAME and NS: it makes
  `A host -> address`, `proxied: true`, `ttl: 1`, comment
  `ulvo:<server id>:<connection id>:<address>` (at most 100 characters),
  and answers `pending`; the next call answers `proxied`.
- A record of ours (that comment for this server and connection, type A,
  content equal to the address in the comment): kept. When the request's
  address differs, content and comment are changed in one call. `proxied` is
  never written again, so a record turned grey in the dashboard stays grey.
  The answer, `proxied` or `direct`, follows the record's field, with the
  detail "record made by Ulvo".
- Any other A, AAAA or CNAME of that name: never changed or deleted; the
  answer follows its `proxied` field with the detail "record not made by
  Ulvo". An NS record of the name: `outside`.
- A wildcard host is a record named `*.name` by the same rules. With the
  tunnel on a wildcard is `refused` ("a wildcard cannot go through the
  tunnel").
- A host that left the request: our A record is deleted (comment and type A;
  the content is not asked).
- A host with `keep`: never a record, route or CNAME is made for it. A record
  of ours for the name (the three marks) is not deleted; its content and
  comment follow the request's address as for any record of ours, and the
  answer, `proxied` or `direct`, follows its field. In every other case (no
  record, a record that is not ours, an NS record, no zone of the token) the
  answer is `outside` and nothing is changed. A failure while handling it
  never deletes. It costs no call beyond the one list per zone, and no read of
  the zone's SSL mode. With the tunnel on a `keep` host is not carried: it is
  treated as a host that left (its route and CNAME go) and answered
  `outside`. The core stores a row for a `keep` host only for `proxied` or
  `direct`.
- When the plugin MAKES the record for a name that Cloudflare's free
  certificate does not cover (two or more levels under the zone, or a
  wildcard below the first level such as `*.a.example.com`), it makes it
  `proxied: false` and answers `direct` with the detail "record made by
  Ulvo, DNS only: Cloudflare's free certificate does not cover this name".
  `*.example.com` stays proxied. A record that exists is read as it is.
- Without an address, every host is `outside` with the detail "this
  connection has no address: run ulvo cloudflare connect again" (never
  `refused`: a refusal holds the host and a working host would lose its
  renewals).
- Once per zone and call it reads `GET /zones/ID/settings/ssl` and never sets
  it. The mode `flexible` puts "the zone's SSL/TLS mode is Flexible: visitors
  get a redirect loop; set it to Full (strict) in Cloudflare" into `error` of
  every `proxied` host of the zone; the mode `off` puts "the zone's SSL/TLS
  mode is Off: visitors cannot use HTTPS; set it to Full (strict) in
  Cloudflare". A token
  that cannot read the setting (code 9109 or 403) puts "the token lacks Zone
  Settings, Read: the zone's SSL/TLS mode is not checked" into `detail`.

`status` lists per host the kind and the record, per zone the mode, and each
missing permission by name. `disconnect`, after removing the tunnel's things,
deletes every A and TXT record that carries this server's and this
connection's mark in the token's zones, whether the tunnel is on or off; a
record made by hand or by another connection stays, and the action says so.

## 19. Changes from 0.3

- One version number: every plugin, provider or proxy, speaks `0.4`
  (`sdk.ProtocolVersion`; `sdk.ProxyProtocol` is gone). A plugin that says
  `0.1`, `0.2` or `0.3` is refused with `unsupported_version`. There are no
  conversions.
- New extension point and capability `edge` (provider kind), hook
  `POST /edge/converge`, the instance's `hello` config (section 18).
- The action request carries `action`; the last line of an action is
  `{"done": true, "set": {...}}` or `{"error": "text", "code": "..."}` (the
  error is text, no longer an object); a line is at most 300 bytes for the
  core (section 7.1, 18.3).
- Proxy plugins: the feature `edge`, `listeners.sock` may carry a third name
  `edge`, the table has `edge` and `hosts[].edge_peer` (sections 13.2, 13.5,
  13.14).
- `strip_headers` is a list of names applied on every listener, never a
  prefix; an unlisted `cf-*` name passes (section 13.6).
- Round 14b, still `0.4`: the instance's `hello` config gains `connection_id`
  (`Config.ConnectionID`); `EdgeRequest.address`; the kinds `proxied` and
  `direct`; `hosts` may hold a wildcard (section 18.4). `dns/present` and
  `dns/cleanup` take `{host, fqdn, value}`, `certificates/sign` takes `{host,
  csr_pem}` and answers `{chain_pem}`; none carries an `operation_id`, and the
  deadline of `dns/present` is 120 seconds (sections 7.2, 7.3). `dns/converge`
  and its records, and `publicly_trusted` and `not_after` of
  `certificates/sign`, are gone.
