# busbar-auth-admin-tokens

[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Busbar](https://img.shields.io/badge/busbar-1.6.0-0A66C2)](https://getbusbar.com)
[![Plugin kind](https://img.shields.io/badge/kind-auth-2ea043)](https://github.com/GetBusbar/busbar/blob/main/docs/plugins.md)

The operator admin token for Busbar's admin API: a `kind: auth` plugin (canonical name
`busbar-auth-admin-tokens`, config alias `admin-tokens`) that accepts `Authorization: Bearer <token>`
and compares the token's SHA-256 digest in constant time against the digests you configure. It is
**linked into the default Busbar 1.6.0 distribution** and can also be packaged as a signed plugin
tarball for core-only builds.

| kind | alias | canonical name | crates | busbar | license |
|---|---|---|---|---|---|
| `auth` | `admin-tokens` | `busbar-auth-admin-tokens` | `busbar-auth-admin-tokens` (logic, rlib), `busbar-auth-admin-tokens-plugin` (cdylib) | 1.6.0 | Apache-2.0 |

## Installation

The default `busbar` 1.6.0 binary links this plugin, so you do not need `plugins.enabled: true` to
use it. Name `admin-tokens` as the `module:` of an identity provider and reference that provider from
`auth.admin_auth:`.

For a minimal or core-only Busbar build, this repository also produces the droppable image: the
`busbar-auth-admin-tokens-plugin` cdylib exports the same plugin header as its single symbol,
`busbar_plugin`. Package it as a signed `.tar.gz`, put it in `plugins.dir`, and set
`plugins: { enabled: true }`. With plugins disabled (the default), a build that does not link this
plugin refuses an identity provider whose `module:` is `admin-tokens`. Busbar's embedded release
Ed25519 key verifies first-party signed tarballs. Use `busbar --list-plugins` to inventory the
tarballs in the plugins directory from their manifests (it loads nothing and also lists untrusted or
invalid tarballs), and use `busbar --validate` to check a configuration. See
[docs/plugins.md](https://github.com/GetBusbar/busbar/blob/main/docs/plugins.md) and
[docs/verify.md](https://github.com/GetBusbar/busbar/blob/main/docs/verify.md).

## Configuration

```yaml
identity-providers:
  operator-token:                 # the instance name; `module:` is the plugin behind it
    module: admin-tokens
    settings:
      sha256: "<SHA-256 hex digest of your generated admin token>"

auth:
  admin_auth: [operator-token]    # the admin API's auth chain
```

The placeholder is deliberately invalid. To generate a random token and its digest locally, run:

```sh
token=$(openssl rand -base64 32 | tr '+/' '-_' | tr -d '=')
echo "Admin token: $token"
echo "sha256: $(printf %s "$token" | openssl dgst -sha256 -r | cut -d' ' -f1)"
```

Store the token as an operator secret. Put only its digest in the configuration.

### Settings

The settings document is an object with exactly one member. No other key is accepted.

| Key | Type | Required | Constraints |
|---|---|---|---|
| `sha256` | string, or array of strings | yes | Each digest must be exactly 64 lowercase hex characters (`^[0-9a-f]{64}$`). An array must hold 1 to 8 distinct digests. The digest of the empty token (`e3b0c442…b855`) is refused. |

The key and digests may use JSON string escapes (`\u0061` for `a`); they are read as decoded, as the
schema reads them. Every refusal is reported as a configuration error, and the message never echoes
the supplied value.
The schema embedded in the plugin's describe answer
([`auth-admin-tokens/settings.schema.json`](auth-admin-tokens/settings.schema.json)) marks every value
`writeOnly`.

Always hash the token before you configure it. A raw token that is itself 64 lowercase hex characters
cannot be told apart from a digest, so the plugin would read it as one.

### Rotation

To rotate without a gap, list the new digest alongside the old one:

```yaml
settings:
  sha256:
    - "<old token SHA-256 digest>"
    - "<new token SHA-256 digest>"
```

Reload Busbar so that it accepts both tokens, then switch clients to the new token. Once every client
has switched, remove the old digest and reload again. To rotate immediately, replace the single
digest and reload once.

A reload is a new `open`. The old instance keeps serving until the new one takes over, and from then
on any digest the new settings omit is rejected. Verdicts are never cached, because the identity is
answered with a cache lifetime of 0.

### Earlier settings shapes

The plugin migrates its own earlier settings shapes each time it opens, both at start-up and on a
configuration reload. It emits the canonical `{ "sha256": "<digest>" }` object in its `open`
answer, but Busbar's auth loader does not write that object back to the configuration file. The
earlier shape, including a `token` literal, stays on disk and is converted again on every open, so
replace it with the canonical `sha256` form yourself. The conversion is logged at info, and the log
never includes the token.

- **Bare digest string.** A 64-hex string becomes `{ "sha256": "<digest>" }`. Surrounding
  whitespace is trimmed and either case is accepted, then the digest is normalized to lowercase. The
  digest of the empty token is refused.
- **`{ "token": ... }` object.** This must be the object's only member. A string token is replaced
  by its SHA-256 digest, hashed over every byte of the string. An empty string, or one of only
  whitespace, is refused. So is a string holding any character an `Authorization` header cannot
  carry (anything but tab and printable ASCII, such as a newline or a non-ASCII character), since no
  request could ever present it. An object at `token` is treated as a secret reference: the plugin declares
  `/token` as a secret-reference path, so Busbar resolves `{ env: ... }` or `{ file: ... }` to a
  string before the plugin opens. `check` (`busbar --validate`) accepts any non-empty object at
  `token` without validating its reference fields, and hashes nothing. `open` refuses any object
  that reaches it unresolved, because there is no token to hash. An empty object
  (`{ "token": {} }`) and any other non-string value are refused.

Migration also refuses a literal or resolved token that starts with an ASCII space (the Bearer
parser consumes all such spaces after the scheme) or ends with an ASCII space or tab (HTTP/1.1
header parsers strip trailing optional whitespace). Rotate the token and set `sha256` to the new
token's digest. Existing `sha256` objects are loaded as written, with no conversion. For
release-to-release changes, see the
[1.6 migration guide](https://getbusbar.com/docs/migration-1-6/).

## Behavior

**Carrier.** The plugin reads the token only from `Authorization: Bearer <token>`, and matches the
scheme case-insensitively. Bearer is the only admin scheme. The plugin reads no other header,
`X-Admin-Token` included.

- One or more ASCII spaces separate the scheme from the token (RFC 6750 §2.1), so `Bearer <token>`
  and `Bearer   <token>` present the same token. Only that run of spaces is consumed, and every token
  byte after it is preserved. Whitespace inside the token remains part of the credential (HTTP/1.1
  parsers strip trailing space and tab from header values, so migration refuses legacy tokens ending
  in a space or tab).
- A leading space leaves no scheme, and a tab does not count as a separator.
- A line whose value is not header text (visible ASCII, space or tab) is read as absent. So is a
  Bearer with no token: nothing, or only spaces and tabs, after the separator. Both cases are logged
  at info, and the log never includes the value. Another scheme is absent and is not logged.
- The plugin reads every `Authorization` line in the request. The request matches only if every
  presented Bearer copy matches.

**Verdicts.** The plugin hashes every presented copy with the host's SHA-256, then compares each
digest in constant time against every configured digest. Neither loop stops early.

| Outcome | Result |
|---|---|
| Every presented copy matches a configured digest | Identity `admin`, with full admin scope, cache lifetime 0. |
| Every copy hashes and at least one does not match | Reject (bad credential), which stops the admin chain. A JWS/JWT-shaped wrong token is rejected too and is not passed to the next `admin_auth` module. Logged at info as `admin token refused: token mismatch`. |
| SHA-256 fails for any copy | After every copy is evaluated, the call fails with the first digest error: `F_LIMIT` for a host limit refusal, and `F_UNAVAILABLE` for any other error. |
| No credential presented | Pass (not mine). If every module in the chain passes, the chain denies the request. |

**Strip.** The plugin declares `authorization` as its credential carrier, so Busbar strips that line
upstream whatever the verdict.

## Security

- **Digests, never tokens.** The canonical settings hold only SHA-256 digests. Busbar does not
  rewrite a legacy `token` literal on disk, so replace it with its digest. Presented tokens are
  hashed before the comparison, so the constant-time compare runs over fixed-length digests and
  reveals neither the configured token's length nor a partial match. Hashing still reads every byte
  of the presented token, so total verification time can vary with the presented token's length.
- **No value echoes.** Settings refusals, absence logs and mismatch logs never include a token or a
  digest. `Debug` is redacted on the plugin instance and on the migration types.
- **Credential custody during migration.** The plugin parses a `token` literal into zeroed
  `SecureVec` buffers. After classifying the shape, it zeroes 76 KiB of stack below the parser to
  clear any token fragments the parser spilled.
- **Fail-closed.** A presented Bearer token that does not match a configured digest, whatever its
  shape (JWT-shaped included), is a terminal Reject. A line that is not header text, or a Bearer
  with no token, is read as absent: if no other Bearer is presented the verdict is Pass, and a chain
  in which every module passes denies the request. If a digest cannot be computed, the call fails
  rather than passing.
- **No `unsafe`.** Both crates are `#![forbid(unsafe_code)]`. The cdylib exports exactly one symbol,
  `busbar_plugin`.
- **Signed distribution.** First-party tarballs are verified against Busbar's embedded release key.
  See [docs/verify.md](https://github.com/GetBusbar/busbar/blob/main/docs/verify.md).

To report a vulnerability, see [SECURITY.md](SECURITY.md).

## Build and test

```bash
cargo test --workspace --locked
cargo build --release --locked -p busbar-auth-admin-tokens-plugin --lib
```

Unit tests cover the settings reader, the migration, the Bearer parser, the verdict fold and the
schema. `testing/conformance/cases.toml` states the behavior at the plugin boundary as data: describe,
open, verify, the settings migrations and the refusals. Busbar's plugin conformance runner executes
those cases against the built image. `auth-admin-tokens-plugin/tests/wire_golden.txt` records the
image's wire answers.

## Contributing and license

See [CONTRIBUTING.md](CONTRIBUTING.md). Licensed under Apache-2.0; see [LICENSE](LICENSE) and [NOTICE](NOTICE).
