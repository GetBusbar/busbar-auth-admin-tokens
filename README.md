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

**Settings** are an object with one member, `sha256`. Set it to one SHA-256 digest string or an
array of 1 to 8 distinct digest strings. Each digest is exactly 64 lowercase hex characters. The
plugin rejects the digest of an empty token and reports invalid settings without echoing their
values. Always hash the raw token before configuring it. If the token itself is 64 lowercase hex
characters, the plugin would interpret that string as a digest.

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
does not resolve is refused because there is no token to hash. The plugin loads existing `sha256`
objects directly, using the digests as supplied.

Migration hashes every byte of the literal token. In 1.6, the Bearer parser consumes the full run
of ASCII spaces after `Bearer`, so a leading ASCII space in a token becomes part of the separator.
If your 1.5 token starts with an ASCII space, rotate to a token you can send as Bearer, such as one
generated above, while 1.5 is still serving.

**Rotation.** Add the new digest alongside the old one. Replace the non-secret placeholders below
with the corresponding digests.

```json
{ "sha256": ["<old token SHA-256 digest>", "<new token SHA-256 digest>"] }
```

Reload busbar to accept both tokens, then switch clients to the new token. Once all clients have
switched, remove the old digest and reload again.

For immediate rotation from a single digest, replace the digest string in `sha256` and reload once.
With either method, the new instance rejects the old token as soon as it takes over with settings
that omit the old digest. Verdicts are never cached.

**Carrier.** The token is read off one line only: `Authorization: Bearer <token>` (scheme matched
case-insensitively). Bearer is the only admin scheme in 1.6.0: the 1.5 `X-Admin-Token` header is
not a carrier and is ignored (it presents nothing, right or wrong). The Bearer scheme is followed by
one or more ASCII spaces, as RFC 6750 §2.1 specifies: `Bearer <token>` and `Bearer  <token>` present
the same token. Only that separator run is consumed; subsequent token bytes are preserved. A leading
space leaves no scheme and a tab is no separator. Trailing whitespace or whitespace within a token
remains part of the credential. This corrects 1.5.5's first-single-space Bearer parser in 1.6.0. A
line that is not header text (visible ASCII, space or tab) or a Bearer with no token (nothing, or
only spaces and tabs, after the separator) is read as
absent and logged at info (never the value); another scheme is a silent absence. Every
`Authorization` line a request repeats is read: the Bearer matches only if every presented copy
does.

**Verdicts.** The verifier hashes every presented copy and compares each successful SHA-256 digest
in constant time. It evaluates every copy regardless of which ones match.

- SHA-256 fails for any presented copy. The admin chain stops after the verifier processes every
  copy, and the verifier fails the call with the first digest error: a host limit refusal is
  reported as a limit failure (`F_LIMIT`), and any other digest error as verifier unavailable
  (`F_UNAVAILABLE`, HTTP 503).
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

Unit tests are plain `cargo test`. Behaviour through the plugin door (describe, open, verify, the settings
migrations) is stated as data in `testing/conformance/cases.toml` and run by busbar-release's
`busbar-plugin-conformance` against the built library:

```bash
cargo test --workspace --locked
cargo build --release --locked -p busbar-auth-admin-tokens-plugin --lib
busbar-plugin-conformance --image target/release/libbusbar_auth_admin_tokens_plugin.so --kind auth \
  --cases testing/conformance/cases.toml --out target/conformance/kind
```

## License

Apache-2.0. See [LICENSE](LICENSE).
