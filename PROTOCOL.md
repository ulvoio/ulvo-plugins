> The source of this document lives in the Podos project (`docs/plugin-protocol.md`); this file is a copy of protocol 0.1.

# Podos plugin protocol, version 0.1

Status: confirmed by the owner with ADR 0009 (accepted 2026-11-14); plugin
work may start against it. Unstable: until protocol
1.0 any version may break the previous one. A copy of this file goes into
`podos-org/podos-plugins` with the SDK (step P1); this file is the source.

The words "must" and "may" are requirements on a plugin or on the core.

## 1. Parts

- **Core**: the Podos daemon. It installs, starts, supervises and stops
  plugins, and applies everything a plugin asks for.
- **Plugin**: an OCI image with one long-running process. Podos runs it as
  a container in the reserved namespace `podos-system`.
- **Plugin API**: HTTP calls from the plugin to the core.
- **Hooks**: HTTP calls from the core to the plugin.

## 2. Container contract

- The image holds the manifest at `/podos-plugin.toml` (section 9).
- The container runs without added capabilities, without host network or
  host mounts, with a read-only root filesystem and a writable `/tmp`. It
  has outbound network access and DNS. Nothing can reach it from outside.
- Podos mounts one directory at `/run/podos-plugin` and sets
  `PODOS_PLUGIN_DIR` to that path. It contains:
  - `core.sock`: created by the core before the container starts. The
    plugin connects to it. Each plugin has its own; the socket is the
    plugin's identity, so there is no token.
  - `plugin.sock`: created by the plugin, mode 0600. The core connects.
- The environment and the command line never carry configuration or
  secrets. They arrive in the `hello` answer.
- The process must stop within 10 seconds of `SIGTERM`. Standard output and
  standard error are the plugin's log (`podos plugin logs NAME`). A plugin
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
- Every request from the core carries the header `Podos-Request-Id`. A
  plugin should put it in its log lines and must send it back unchanged in
  `Podos-Request-Id` on plugin API calls made while handling that hook.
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
  "protocols": ["0.1"],
  "extension_points": ["dns", "certificates", "ingress-policy"]
}
```

Answer:

```json
{
  "protocol": "0.1",
  "capabilities": ["dns", "certificates", "ingress-policy", "domains-read"],
  "config": {"api_token": "…", "strict": true},
  "secret_fields": ["api_token"],
  "config_version": 7,
  "server": {"podos_version": "0.1.0", "tick_seconds": 300}
}
```

- `secret_fields` names the fields of `config` whose manifest type is
  `secret`, so a plugin can keep their values out of its log and its error
  messages without reading its own manifest. It comes with every `config`
  object: here, in `GET /config` and in `config-changed`. It lists every
  secret field of the manifest, also one that has no value in `config`.
- `protocols` lists every version the plugin speaks. The core chooses the
  highest one it also speaks. Without a common version it answers
  `unsupported_version` with `"supported": ["0.1"]`, and the plugin must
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
  repeat. Hooks that change something carry an `operation_id`; the same
  `operation_id` means the same operation. It is required, matches
  `[A-Za-z0-9._-]{1,128}`, and a hook without it answers `invalid`.
- **Order.** The core sends at most one hook of the same extension point to
  a plugin at a time. Hooks of different extension points may overlap.
- **Failure.** When a hook fails or the plugin is not ready, the state the
  core applied last stays in force. The core repeats with a growing delay
  and shows the failure in `podos plugin list`.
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
| `POST /client-certificates` | `ingress-policy` | A client certificate from the Podos internal CA. |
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
200 characters, shown in `podos plugin list`.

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
certificate to the Podos ingress (authenticated origin pulls). The plugin
must treat the key as a secret and must not log it.

### 6.6 Key-value store

`PUT /state/KEY` stores the request body (any JSON), `GET` returns it,
`DELETE` removes it, `GET /state` lists the keys as `{"keys": ["a", "b"]}`.
A key matches `[a-z0-9][a-z0-9._-]{0,63}`. At most 64 keys of 64 KiB each:
a 65th key answers `conflict`, a larger value `invalid`. Podos stores the
values encrypted and deletes them when the plugin is removed.

### 6.7 `PUT /firewall-sources/NAME`

`{"cidrs": ["173.245.48.0/20"], "valid_seconds": 86400}`. `NAME` matches
the pattern of a key (section 6.6). `cidrs` holds 1 to 1024 entries;
`valid_seconds` is required, 60 to 604800, with the meaning of section 6.4.
The core stores
the set under the plugin's name (`cloudflare/NAME`). An administrator
refers to it in host firewall rules once Podos has a host firewall; until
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
| `POST /dns/present` | `dns` | 60 s |
| `POST /dns/cleanup` | `dns` | 60 s |
| `POST /dns/converge` | `dns` | 120 s |
| `POST /certificates/sign` | `certificates` | 60 s |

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
  `podos PLUGIN NAME [key=value ...]` or the longer
  `podos plugin run PLUGIN NAME [key=value ...]` (section 10.1). Request
  `{"args": {"zone": "example.com"}}`. Every value in `args` is a JSON
  string; the core has checked it against the type the manifest declares
  (`"true"` for a `bool`). The answer is status 200 with
  newline-delimited JSON, one object per line, flushed as it is produced:
  `{"line": "token is valid"}` for output, and as the last line
  `{"done": true}` or `{"error": {"code": "...", "message": "..."}}`.

### 7.2 `dns`

`POST /dns/present` and `POST /dns/cleanup`, for ACME DNS validation:

```json
{"operation_id": "7f3c…", "fqdn": "_acme-challenge.app.example.com.", "value": "gfj9Xq…"}
```

- `present` must have created the TXT record at the provider before it
  answers. It adds the value next to other values of the same name and
  never replaces them (a wildcard and its apex need two values).
- `cleanup` removes exactly this value. A value or a zone that does not
  exist is a success.
- `fqdn` and `value` are required.
- The plugin finds the zone by asking the provider for its zones, not by
  cutting the name.
- A name in no zone of the account answers `not_applicable`.
- The core waits for the record to be visible itself; the plugin does not.

`POST /dns/converge`, for the records of manifest `domains`:

```json
{
  "operation_id": "a91e…",
  "records": [
    {"name": "app.example.com.", "type": "A", "value": "203.0.113.10"},
    {"name": "app.example.com.", "type": "AAAA", "value": "2001:db8::10"}
  ]
}
```

Answer:

```json
{"records": [
  {"name": "app.example.com.", "type": "A", "state": "ok", "proxied": true},
  {"name": "app.example.com.", "type": "AAAA", "state": "conflict", "message": "record exists and is not managed by Podos"}
]}
```

- `records` is the complete set Podos wants at this provider. `type` is
  `A`, `AAAA` or `CNAME` in protocol 0.1. `converge` never creates, changes
  or deletes a TXT record: those belong to `present` and `cleanup`.
- The plugin marks every record it creates as owned by Podos, in the
  provider's own way (a comment or a tag), and changes or deletes only
  records with that mark. A record of the same name and type without the
  mark is a `conflict` and stays untouched.
- Owned records that are no longer in the set are deleted.
- `state` is `ok`, `conflict`, `not_applicable` (no zone for this name) or
  `failed`. `proxied` tells the core that visitors reach the server through
  the provider's proxy, which matters for certificates.

### 7.3 `certificates`

`POST /certificates/sign`:

```json
{"operation_id": "c02b…", "domains": ["app.example.com"], "csr_pem": "-----BEGIN CERTIFICATE REQUEST-----…"}
```

Answer `{"chain_pem": "…", "not_after": "2041-11-10T00:00:00Z", "publicly_trusted": false}`.

- The core makes the key and the request. The private key never leaves the
  core.
- The core checks the answer: the chain matches its key, covers exactly
  `domains` and is valid now. Otherwise it is discarded.
- `not_applicable` means this provider does not issue for these domains;
  the core then uses ACME (with `dns` validation when a `dns` provider is
  granted) or the service's other TLS mode.
- `publicly_trusted: false` marks a certificate browsers do not accept (for
  example a Cloudflare Origin CA certificate). The core uses such a
  certificate only for a domain whose record a `dns` provider reported as
  `proxied`.
- The core asks again before `not_after`; the plugin keeps no renewal
  timer.

### 7.4 `ingress-policy` and `firewall-sources`

These have no hooks of their own. The plugin publishes with the plugin API
(sections 6.4 and 6.7) from `tick`, `config-changed` and actions.

## 8. Capabilities

| Capability | Allows |
|---|---|
| `dns` | The `dns` hooks: Podos lets the plugin create validation records and the records of deployed domains. |
| `certificates` | The `certificates` hook: Podos may use certificates signed through the plugin. |
| `ingress-policy` | `PUT`/`DELETE /ingress-policy`, `POST /client-certificates`. |
| `firewall-sources` | `PUT`/`DELETE /firewall-sources/NAME`. |
| `domains-read` | `GET /domains`. |

Capabilities apply to the whole server in version 0.

## 9. Manifest: `/podos-plugin.toml`

```toml
name = "cloudflare"              # [a-z][a-z0-9-]{1,30}
version = "0.1.0"                # semantic version
description = "DNS, certificates and edge protection through Cloudflare"
protocols = ["0.1"]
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
description = "Token with Zone:Read and DNS:Edit for the zones to manage."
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
install. Reserved in protocol 0.1: every command of the installed Podos
version (today `daemon`, `setup`, `login`, `logout`, `context`, `token`,
`whoami`, `ca`, `deploy`, `ps`, `logs`, `releases`, `down`, `env`, `secret`,
`cert`, `init`, `image`, `manifest`, `version`, `help`, `plugin`) and the
words `build`, `run`, `exec`, `start`, `stop`, `restart`, `rollback`,
`status`, `up`, `ui`, `volume`, `backup`, `restore`, `registry`, `node`,
`cluster`, `namespace`, `service`, `job`, `user`, `role`, `config`,
`upgrade`, `install`, `uninstall`, `official`, `podos`, `system`.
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
| `podos plugin install NAME` | Read the official index, pull the image by digest, read the manifest, compare it with the index entry, show the index, capabilities and `egress`, ask for approval, record digest, index and grants. The plugin starts once its required configuration is set. |
| `podos plugin install INDEX/NAME` | The same from an index the administrator added (section 11.1). |
| `podos plugin install IMAGE@sha256:…` | The same for a plugin outside every index. |
| `podos plugin index add NAME URL` / `list` / `remove NAME` | Manage the other indexes (section 11.1). |
| `podos plugin config NAME key=value …` | Validate and store; send `config-changed`. |
| `podos plugin upgrade NAME` | Look in the index the plugin was installed from, show the old and new digest and the capability difference, ask for approval of new capabilities, start the new version, wait for `hello`, stop the old one. On failure the old version keeps running. |
| `podos plugin disable NAME` / `enable NAME` | Stop or start the container. Applied state stays in force while disabled. |
| `podos plugin remove NAME` | Stop the container; remove what the core applied for this plugin (ingress policy, address sets), its configuration, secrets and key-value store. Objects at the provider (DNS records) are not removed; the command says so. |
| `podos plugin list`, `logs NAME`, `run NAME ACTION` | Show state and status, show the log, run an action. |

### 10.1 Plugin commands

An installed plugin's name is a top-level command:

```text
podos cloudflare check
podos cloudflare protect strict=true
podos cloudflare --help
```

- `podos NAME ACTION [key=value ...]` is the same call as `podos plugin run
  NAME ACTION [key=value ...]`, with the same permission (administrator)
  and the same streamed output. The long form always works.
- Core commands win. When the first word is a core command the CLI never
  asks the server. A plugin cannot take a core command's name (section 9),
  and the name of an installed plugin is unique on the server whatever
  index it came from: a second plugin of the same name is refused. When a
  later Podos version adds a core command with the name of an installed
  plugin, the core command wins, `podos plugin list` shows a notice, and
  the plugin is reached with `podos plugin run`.
- The server resolves the word, so the plugin commands are those of the
  server the current context points at. `podos help` lists them under their
  own heading "Plugin commands" when the server answers, and only the core
  commands otherwise. `podos NAME --help` lists the actions with the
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
          "image": "ghcr.io/podos-org/plugin-cloudflare",
          "digest": "sha256:…",
          "protocols": ["0.1"],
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
  index; the official key will be built into Podos.

### 11.1 Other indexes

The official index is built in under the name `official` and cannot be
removed or replaced. An administrator may add others:

```text
podos plugin index add acme https://plugins.acme.example/index.json
podos plugin install acme/backup
```

- An index name matches `[a-z][a-z0-9-]{1,30}` and is not `official`. The
  address must be `https`; redirects are followed only to `https`. The file
  is at most 4 MiB and is fetched with a 30 second limit, at install,
  upgrade and `podos plugin index list`, never in the background.
- A bare `NAME` always means the official index, and `INDEX/NAME` one
  added index. Podos never searches several indexes for a name.
- Inside an index the plugin's `name` is the plain name (`backup`); it is
  also the name on the server and the top-level command. It must be free
  on the server (section 10.1).
- The install screen names the index and its address and says that Podos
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
`operation_id`; clean-up of a missing object succeeds; a closed connection
stops the work; `dns/present` keeps a second value of the same name;
`dns/converge` leaves unmarked records alone; no secret from the
configuration appears in the log or in an error `message`.
