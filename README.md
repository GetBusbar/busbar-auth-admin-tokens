<!-- fleet:header:begin (rendered by `busbar-release plugin heal` from example-private/busbar-release template/ and busbar's plugins.yaml; edit it there) -->
# busbar-auth-admin-tokens

First-party signed kind:auth plugin cdylib: the built-in admin-tokens admin-auth module (the single operator admin token, compared in constant time), packaged as a droppable busbar plugin.

| kind | alias | crate | busbar | license |
|---|---|---|---|---|
| `auth` | `admin-tokens` | `busbar-auth-admin-tokens-plugin` | 1.6.0 (pinned in `.busbar-ref`) | Apache-2.0 |

<!-- fleet:header:end -->

## What it is for

`busbar-auth-admin-tokens` is a `kind: auth` busbar plugin.

## Config

Configured under the `admin-tokens` module name (an `admin_auth:` chain entry).

**Settings** are an object with one member, `sha256`: the lower-case SHA-256 hex digest of the admin
token (exactly 64 lower-case hex characters). Anything else is refused with a diagnostic that never
echoes the value: a document that is not that one-member object, a `sha256` that is not 64
lower-case hex characters, and the digest of an empty token. Configure only the digest, never the
raw token. A raw token that is itself 64 hex characters cannot be distinguished from a digest and is
interpreted as one; hash it before configuration too.

```json
{ "sha256": "<SHA-256 hex digest of your generated admin token>" }
```

That placeholder is deliberately invalid. Generate a random token and its digest locally, for
example with:

```sh
token=$(openssl rand -base64 32 | tr '+/' '-_' | tr -d '=')
echo "Admin token: $token"
echo "sha256: $(printf %s "$token" | openssl dgst -sha256 -r | cut -d' ' -f1)"
```

Store the generated admin token as an operator secret. Put only the digest in the configuration.

**Migration.** The plugin migrates its own earlier settings shapes every time it opens (at start-up
and on a configuration reload): the bare digest string this plugin took before the object becomes
`{ "sha256": "<digest>" }`, and a 1.5 `token` is replaced by its SHA-256 digest, whether it was
written as a literal string or as a secret reference (`{ env: .. }`, `{ file: .. }`; busbar resolves
the reference before the plugin opens). The plugin hands the object back to busbar, which writes it
to the configuration; if that write does not happen, the next open converts again. A reference that
does not resolve is refused: there is no token to hash. Settings already in the object shape are
left alone.

**Rotation.** To rotate the admin token, configure the new digest object: it takes effect when busbar opens
the `admin-tokens` module with the new settings (at start-up, or on a configuration reload, which
rebuilds the admin chain). There is no grace period: from the moment the new instance serves, the
new token is accepted and the old one refused. Verdicts are never cached, so nothing remembers the
old token.

**Carrier.** The token is read off one line only: `Authorization: Bearer <token>` (scheme matched
case-insensitively). Bearer is the only admin scheme in 1.6.0: the 1.5 `X-Admin-Token` header is
not a carrier and is ignored (it presents nothing, right or wrong). The Bearer scheme is followed by
one or more ASCII spaces, as RFC 6750 §2.1 specifies: `Bearer <token>` and `Bearer  <token>` present
the same token. Only that separator run is consumed; subsequent token bytes are preserved. A leading
space leaves no scheme and a tab is no separator. Trailing whitespace or whitespace within a token
remains part of the credential. This corrects 1.5.5's first-single-space Bearer parser in 1.6.0. A
line that is not header text (visible ASCII, space or tab) or a Bearer with no token is read as
absent and logged at info (never the value); another scheme is a silent absence. Every
`Authorization` line a request repeats is read: the Bearer matches only if every presented copy
does.

**Verdicts.** The verifier hashes every presented copy and compares each successful SHA-256 digest
in constant time. It evaluates every copy regardless of which ones match.

- SHA-256 fails for any presented copy. The admin chain stops after the verifier processes every
  copy, and the admin endpoint returns verifier unavailable (HTTP 503).
- Every presented copy matches a configured digest. The verifier returns identity `admin` with full
  admin scope.
- Every copy hashes successfully and at least one fails to match a configured digest. The verifier
  returns `Reject` and stops the admin chain, including for dotted, JWS-like tokens.
- No credential presented. The verifier returns `Pass`, and the chain denies access if every module
  passes. See Carrier for which lines count as absent.

**Strips.** Whatever the verdict, the `authorization` line is named for the transport to strip: it
is this module's credential line.

## Build

```bash
cargo build --release -p busbar-auth-admin-tokens-plugin
```

## Tests

The plugin's integration tests load the freshly built cdylib, named by `BUSBAR_PLUGIN_CDYLIB`
(`.dylib` on macOS):

```bash
cargo build --release --locked -p busbar-auth-admin-tokens-plugin --lib
BUSBAR_PLUGIN_CDYLIB="$PWD/target/release/libbusbar_auth_admin_tokens_plugin.so" cargo test --release --workspace --locked
```

## License

Apache-2.0. See [LICENSE](LICENSE).
