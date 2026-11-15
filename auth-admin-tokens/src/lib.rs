// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The built-in `admin-tokens` ADMIN auth PLUGIN.
//!
//! A module for the `admin_auth:` chain (the parallel chain gating `/admin/v1/*`): the single
//! operator admin token, presented as `Authorization: Bearer` or `X-Admin-Token`. Architecturally a
//! peer of any external admin module (AD/OIDC); this one is credential-compare only. An admin
//! credential legitimately arrives on two carriers, and the constant-time both-carriers fold lives
//! INSIDE the module: selecting a carrier before the compare would reintroduce the timing observable
//! the fold kills.
//!
//! ## One door
//!
//! [`door::door`] is the plugin's door, built by `plugin_door!` (the SDK's `auth_verify_door!` shape plus a `migrate` slot) over
//! [`AdminTokens`]: a `kind: auth` plugin that states `CAP_INBOUND` only, reads its two credential
//! lines (`authorization` for the Bearer, and `x-admin-token`), names both for the transport to strip
//! whatever its verdict, and judges on the spot. A build that LINKS this crate registers that door as
//! its `admin-tokens` row; the dropped-in build (`busbar-auth-admin-tokens-plugin`) exports the SAME
//! door as `busbar_plugin_door`. The crate holds no `unsafe`.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use busbar_contract::abi::auth::{AuthPoints, AuthTail};
use busbar_contract::abi::mechanism::door::{MarkWord, Statement};
use busbar_contract::abi::sdk::auth_door::{
    carrier, strip_field, verify_tail, with_operator, with_tail, Answer, Strip, Verdict,
    VerifiedIdentity, VerifyOp, VerifyPlugin, VerifyView,
};
use busbar_contract::abi::sdk::door::statement;
use busbar_contract::abi::sdk::hmac::sha256;
use busbar_contract::abi::sdk::life::Refusal;
use busbar_contract::constant_time_eq;
use busbar_contract::secure::{SecureArray, SecureString};
use std::task::Poll;

/// The fixed principal id the operator admin token identifies as. The built-in operator credential
/// carries FULL admin scope by definition (it is the root credential the deployment was born with);
/// group-mapped external principals get their scope from `group_map:` instead.
pub(crate) const ADMIN_TOKENS_PRINCIPAL_ID: &str = "admin";

/// The module name: the `admin_auth:` chain entry this module answers.
pub(crate) const ADMIN_TOKENS_MODULE_NAME: &str = "admin-tokens";

/// The second carrier the operator token may arrive on (lower-case); the first is the Bearer.
pub(crate) const ADMIN_TOKEN_HEADER: &str = "x-admin-token";

/// The line the Bearer arrives on (lower-case), as `Bearer <token>`.
pub(crate) const AUTHORIZATION_HEADER: &str = "authorization";

/// The length of a SHA-256 digest in hex: the configured digest's, and each presented token's.
const DIGEST_HEX_LEN: usize = 64;

/// A field value as header text (as `HeaderValue::to_str`): visible ASCII, space or tab; any other
/// byte makes the value no text at all.
fn header_text(value: &[u8]) -> Option<&str> {
    if !value
        .iter()
        .all(|&b| b == b'\t' || (0x20..0x7f).contains(&b))
    {
        return None;
    }
    std::str::from_utf8(value).ok()
}

/// The token of an `Authorization` value already known to be header text, in the Bearer scheme:
/// the scheme matched case-insensitively, the token non-empty. The Bearer scheme's separator
/// is one or more ASCII spaces (RFC 6750 §2.1); consume that run, preserving all subsequent token
/// bytes. A tab is not a scheme separator, and a leading space leaves the scheme empty.
fn bearer_of_text(text: &str) -> Option<&str> {
    let (scheme, token) = text.split_once(' ')?;
    let token = token.trim_start_matches(' ');
    (scheme.eq_ignore_ascii_case("bearer") && !token.is_empty()).then_some(token)
}

/// The operator identity.
fn operator() -> VerifiedIdentity {
    VerifiedIdentity {
        subject: ADMIN_TOKENS_PRINCIPAL_ID.to_string(),
        ..VerifiedIdentity::default()
    }
}

/// Judge every presented line of each carrier (`bearers` off the `authorization` lines, `headers`
/// off the `x-admin-token` lines) against the configured admin token hash (the lower-case SHA-256
/// hex [`digest_of`] reads off the settings), comparing each with `matches` ([`token_matches`]; the
/// parameter is the seam that lets a test count the compares).
///
/// Timing stance: once any credential is presented, BOTH carriers are hashed and compared
/// unconditionally (an absent one against a fixed placeholder whose result is discarded) and the
/// results fold with bitwise-OR, so "Bearer matched", "Bearer missed, header matched" and "only one
/// carrier presented" are indistinguishable. Candidates are SHA-256-hashed before the constant-time
/// compare, so it runs over fixed-length digests and reveals neither the configured token's length
/// nor a partial match.
///
/// No credential presented ⇒ `Pass` (a chain that ends all-`Pass` is denied, fail-closed).
///
/// A credential presented and not matching is a wrong credential, whatever its shape: `Reject`,
/// terminal in the admin chain. A JWS/JWT-shaped wrong token is not passed on to the next
/// `admin_auth:` module.
fn judge(
    configured_hash: &str,
    bearers: &[&str],
    headers: &[&str],
    matches: impl Fn(&str, &str) -> bool,
) -> Verdict {
    if bearers.is_empty() && headers.is_empty() {
        return Verdict::Pass;
    }
    let bearer_match = carrier_matches(bearers, configured_hash, &matches);
    let header_match = carrier_matches(headers, configured_hash, &matches);
    if std::hint::black_box(bearer_match | header_match) != 0 {
        return Verdict::Identity(operator());
    }
    // A credential was presented and no carrier matched. Neither the token nor the digest is
    // logged.
    tracing::info!(
        module = ADMIN_TOKENS_MODULE_NAME,
        "admin token refused: token mismatch"
    );
    Verdict::Reject
}

/// Whether `token` is the configured admin token: its SHA-256 digest in lower-case hex, compared
/// with `configured_hash` in constant time. The digest and its hex are derived from the presented
/// secret, so both are wiped when the compare is done.
fn token_matches(token: &str, configured_hash: &str) -> bool {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digest = sha256(&[token.as_bytes()]);
    let mut hex = SecureArray::<DIGEST_HEX_LEN>::zeroed();
    for (pair, &b) in hex.as_chunks_mut::<2>().0.iter_mut().zip(digest.iter()) {
        *pair = [HEX[usize::from(b >> 4)], HEX[usize::from(b & 0xf)]];
    }
    constant_time_eq(&hex, configured_hash)
}

/// What an absent carrier is compared as, so a request presenting one carrier costs what one
/// presenting both does. Its result is discarded: an absent carrier never matches.
const ABSENT_PLACEHOLDER: &str = "";

/// One carrier's fold: `1` when at least one line of it was presented and EVERY presented line
/// matches (a carrier presented twice, once wrong, is a wrong credential), else `0`. Every copy is
/// compared, with no short circuit; an absent carrier is compared once as [`ABSENT_PLACEHOLDER`].
fn carrier_matches(
    copies: &[&str],
    configured_hash: &str,
    matches: &impl Fn(&str, &str) -> bool,
) -> u8 {
    let presented = !copies.is_empty();
    let compared: &[&str] = if presented {
        copies
    } else {
        &[ABSENT_PLACEHOLDER]
    };
    let mut every = 1u8;
    for &token in compared {
        every &= std::hint::black_box(u8::from(matches(token, configured_hash)));
    }
    u8::from(presented) & every
}

/// The refusal of a settings document that is not the one-member object this plugin takes. It never
/// echoes what it was given.
pub(crate) const SETTINGS_SHAPE: &str = "settings: must be an object {\"sha256\": \"<64 lowercase \
                                hex characters>\"}, the SHA-256 digest of the admin token and \
                                nothing else (the value is not echoed)";

/// The refusal of a `sha256` that is not 64 lower-case hex characters. It never echoes what it was
/// given.
pub(crate) const NOT_A_DIGEST: &str = "settings: sha256 must be the admin token's SHA-256 digest \
                                as 64 lowercase hex characters (the value is not echoed)";

/// The refusal of the digest of an empty token: a blank admin token is refused. It never echoes
/// what it was given.
pub(crate) const EMPTY_TOKEN: &str = "settings: sha256 is the digest of an empty token, which is \
                               refused (the value is not echoed)";

/// SHA-256 of the empty string: the digest of a blank admin token.
const EMPTY_TOKEN_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

/// Whether `text` is a SHA-256 digest as this plugin takes it: 64 lower-case hex characters.
pub(crate) fn is_digest(text: &str) -> bool {
    text.len() == DIGEST_HEX_LEN
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}

/// The configured digest out of the settings document: exactly the object `{"sha256": "<64
/// lower-case hex characters>"}`, with JSON whitespace allowed around the object, its key, the
/// colon and its value. Fail-closed: anything else is refused. Always hash the token before
/// configuring it: a raw token that is itself 64 hex characters is indistinguishable from a digest
/// and would be interpreted as one.
///
/// The document is read in place and the digest copied once, into one wiping buffer.
///
/// # Errors
/// [`SETTINGS_SHAPE`] for any other document; [`NOT_A_DIGEST`] for a `sha256` that is not 64
/// lower-case hex characters; [`EMPTY_TOKEN`] for the digest of an empty token.
pub(crate) fn digest_of(settings: &[u8]) -> Result<SecureString, &'static str> {
    let digest = digest_text(settings).ok_or(SETTINGS_SHAPE)?;
    if !is_digest(digest) {
        return Err(NOT_A_DIGEST);
    }
    if digest == EMPTY_TOKEN_SHA256 {
        return Err(EMPTY_TOKEN);
    }
    Ok(SecureString::from(digest))
}

/// JSON whitespace: the four characters RFC 8259 allows between tokens.
const fn json_space(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\n' | '\r')
}

/// The text of the one member's value, borrowed out of `settings`, when the document is exactly
/// `{"sha256": "<value>"}` (JSON whitespace between tokens) and nothing else. The value is the text
/// up to the next quote: a value holding a backslash or a control character is no digest, so the
/// caller's digest check refuses it, and an escaped quote ends the value early and leaves the rest
/// of the document unmatched.
fn digest_text(settings: &[u8]) -> Option<&str> {
    let rest = std::str::from_utf8(settings)
        .ok()?
        .trim_start_matches(json_space)
        .strip_prefix('{')?
        .trim_start_matches(json_space)
        .strip_prefix("\"sha256\"")?
        .trim_start_matches(json_space)
        .strip_prefix(':')?
        .trim_start_matches(json_space)
        .strip_prefix('"')?;
    let (value, rest) = rest.split_once('"')?;
    rest.trim_start_matches(json_space)
        .strip_prefix('}')?
        .trim_start_matches(json_space)
        .is_empty()
        .then_some(value)
}

/// The Bearer off one `authorization` line. A value that is not header text, or a Bearer with no
/// token, is read as absent and says so in the log (never the value). Another scheme is a silent
/// absence.
fn bearer_line(value: &[u8]) -> Option<&str> {
    let Some(text) = header_text(value) else {
        note_malformed(AUTHORIZATION_HEADER);
        return None;
    };
    let token = bearer_of_text(text);
    if token.is_none() {
        let scheme = text.split_once(' ').map_or(text, |(scheme, _)| scheme);
        if scheme.eq_ignore_ascii_case("bearer") {
            note_no_token(AUTHORIZATION_HEADER);
        }
    }
    token
}

/// The token off one `X-Admin-Token` line, verbatim (as 1.5.5 compared it: a padded value is a
/// different credential). A value that is not header text, or is empty, is read as absent, never a
/// presented wrong credential, and says so in the log (never the value).
fn header_line(value: &[u8]) -> Option<&str> {
    let Some(text) = header_text(value) else {
        note_malformed(ADMIN_TOKEN_HEADER);
        return None;
    };
    if text.is_empty() {
        note_no_token(ADMIN_TOKEN_HEADER);
        return None;
    }
    Some(text)
}

/// The log line for a credential line that is not header text.
fn note_malformed(line: &str) {
    tracing::info!(
        module = ADMIN_TOKENS_MODULE_NAME,
        line,
        "admin token line is not header text and is read as absent"
    );
}

/// The log line for a credential line that is present but carries no token.
fn note_no_token(line: &str) {
    tracing::info!(
        module = ADMIN_TOKENS_MODULE_NAME,
        line,
        "admin token line carries no token and is read as absent"
    );
}

/// The plugin: the configured admin token's SHA-256 hex digest (never the raw token).
///
/// The digest sits behind a lock so a `reload` carrying a ROTATED digest replaces it in place: the
/// new token is accepted and the old one refused without a re-open. The digest is held wiping: a
/// replaced or dropped digest is zeroed.
///
/// `Debug` is implemented by hand and never prints the digest.
pub(crate) struct AdminTokens {
    configured_hash: std::sync::RwLock<SecureString>,
}

impl AdminTokens {
    /// The digest this instance judges against now.
    fn digest(&self) -> std::sync::RwLockReadGuard<'_, SecureString> {
        self.configured_hash
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

impl std::fmt::Debug for AdminTokens {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AdminTokens").finish_non_exhaustive()
    }
}

impl VerifyPlugin for AdminTokens {
    fn validate(settings: &[u8]) -> Result<(), Refusal> {
        digest_of(settings).map(|_| ()).map_err(Refusal::failed)
    }

    fn open_refusing(settings: &[u8], _secrets: &[&[u8]]) -> Result<Self, Refusal> {
        Ok(Self {
            configured_hash: std::sync::RwLock::new(digest_of(settings).map_err(Refusal::failed)?),
        })
    }

    /// A reload (the host's `refresh`): the settings it carries are read as `open` reads them, so a
    /// rotated digest replaces the one held and is judged from the next request on. Settings that
    /// are not a digest are refused (FAILED, never echoing the value) and logged, and the digest
    /// held stands: dropping to no digest would answer `Pass`, and a held instance never stops
    /// judging. Nothing is cached, so nothing is dropped: `0`.
    fn reload(&self, settings: &[u8], _secrets: &[&[u8]]) -> Result<u64, Refusal> {
        match digest_of(settings) {
            Ok(digest) => {
                *self
                    .configured_hash
                    .write()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = digest;
                Ok(0)
            }
            Err(reason) => {
                tracing::warn!(
                    module = ADMIN_TOKENS_MODULE_NAME,
                    reason,
                    "admin token refresh refused: the held digest stands"
                );
                Err(Refusal::failed(reason))
            }
        }
    }

    /// Every presented `authorization` line (for its Bearer) and `X-Admin-Token` line is put to the
    /// fold in one call, so the fold is the module's own: a carrier sent on more than one line
    /// matches only if every copy does. Whatever the verdict, both lines are named for the transport
    /// to strip: they are this module's credential lines.
    fn verify_ticketed(&self, request: &VerifyView<'_>, _op: &VerifyOp) -> Poll<Answer> {
        // Snapshot the digest and release the lock before parsing carriers or invoking arbitrary
        // tracing subscribers. The snapshot is a wiping stack copy, not a heap clone: the held
        // digest is always `DIGEST_HEX_LEN` hex characters (`digest_of`); anything else is judged
        // against an empty digest, which no presented token's digest ever equals.
        let mut snapshot = SecureArray::<DIGEST_HEX_LEN>::zeroed();
        let whole = {
            let held = self.digest();
            let held = held.as_bytes();
            let whole = held.len() == DIGEST_HEX_LEN;
            if whole {
                snapshot.copy_from_slice(held);
            }
            whole
        };
        let digest = if whole {
            std::str::from_utf8(&snapshot[..]).unwrap_or_default()
        } else {
            ""
        };
        let mut bearers = Copies::new();
        let mut headers = Copies::new();
        for (name, value) in request.lines() {
            if name.eq_ignore_ascii_case(AUTHORIZATION_HEADER.as_bytes()) {
                bearers.extend(bearer_line(value));
            } else if name.eq_ignore_ascii_case(ADMIN_TOKEN_HEADER.as_bytes()) {
                headers.extend(header_line(value));
            }
        }
        let verdict = judge(
            digest,
            bearers.as_slice(),
            headers.as_slice(),
            token_matches,
        );
        Poll::Ready(Answer {
            fixed_strips: STRIPS,
            ..verdict.into()
        })
    }
}

/// The lines every answer names for the transport to strip, whatever the verdict: this module's
/// two credential lines, as a `const` list so an answer allocates none.
const STRIPS: &[Strip] = &[
    strip_field(AUTHORIZATION_HEADER),
    strip_field(ADMIN_TOKEN_HEADER),
];

/// The presented copies of one carrier, in order: inline for the usual one or two lines, spilled to
/// the heap only for a request repeating a carrier more often, so the common verify collects its
/// carriers without allocating.
struct Copies<'a> {
    /// The first [`Copies::INLINE`] copies, while nothing has spilled.
    inline: [&'a str; Copies::INLINE],
    /// How many of `inline` are filled.
    len: usize,
    /// Every copy, once more than [`Copies::INLINE`] were presented.
    spilled: Vec<&'a str>,
}

impl<'a> Copies<'a> {
    /// How many copies are held without allocating.
    const INLINE: usize = 2;

    const fn new() -> Self {
        Self {
            inline: [""; Self::INLINE],
            len: 0,
            spilled: Vec::new(),
        }
    }

    /// Append `copy`, if any.
    fn extend(&mut self, copy: Option<&'a str>) {
        let Some(copy) = copy else { return };
        if self.spilled.is_empty() && self.len < Self::INLINE {
            self.inline[self.len] = copy;
            self.len += 1;
        } else {
            if self.spilled.is_empty() {
                self.spilled.reserve(Self::INLINE * 2);
                self.spilled.extend_from_slice(&self.inline[..self.len]);
            }
            self.spilled.push(copy);
        }
    }

    /// Every copy, in the order presented.
    fn as_slice(&self) -> &[&'a str] {
        if self.spilled.is_empty() {
            &self.inline[..self.len]
        } else {
            &self.spilled
        }
    }
}

/// The credential lines `verify` reads, the Statement's carrier word marks: the host lends exactly
/// these.
const CARRIERS: &[MarkWord] = &[carrier(AUTHORIZATION_HEADER), carrier(ADMIN_TOKEN_HEADER)];

/// The auth tail: inbound only, judged on the spot, nothing cached (a compare against a value the
/// operator can rotate is never worth caching), reading its two credential lines. It states that it
/// IS the operator credential, and the principal id its identity carries: the host finds the
/// operator credential's row by this fact, never by its name.
const TAIL: &AuthTail = &with_operator(verify_tail(0, AuthPoints::HEAD), ADMIN_TOKENS_PRINCIPAL_ID);

/// The concurrency the plugin states it serves.
pub(crate) const CONCURRENCY: u32 = 1024;

/// JSON Schema for the lifecycle settings document, embedded in the signed Statement.
const SETTINGS_SCHEMA: &[u8] = include_bytes!("../settings.schema.json");

/// What the plugin states: its name, version, the concurrency it serves ([`CONCURRENCY`]: a pure
/// compare holding only the rotatable digest, like the other verifiers) and its two carriers.
pub(crate) const STATEMENT: Statement = with_tail(
    Statement {
        settings_schema: busbar_contract::abi::mechanism::call::Blob::json(SETTINGS_SCHEMA),
        mark_words: CARRIERS.as_ptr(),
        mark_words_len: CARRIERS.len(),
        ..statement(
            ADMIN_TOKENS_MODULE_NAME,
            env!("CARGO_PKG_VERSION"),
            CONCURRENCY,
        )
    },
    TAIL,
);

/// The door: `door::door`, the plugin's `DoorFn`. A build that links this crate registers it as the
/// `admin-tokens` row; `busbar-auth-admin-tokens-plugin` exports it as `busbar_plugin_door`.
// busbar:request-path
#[cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
mod door {
    // `auth_verify_door!`'s own expansion with this plugin's `migrate:` slot added (the SDK's verify-only
    // macro takes none): earlier settings shapes become the `{sha256}` object through the door. The
    // shape check `auth_verify_door!` runs over the Statement is unsafe to call, so it is not repeated
    // here; the Statement test pins the same fact (`CAP_INBOUND` only).

    busbar_contract::plugin_door! {
        ops: busbar_contract::abi::auth::Ops,
        statement: super::STATEMENT,
        lifecycle: life(busbar_contract::abi::sdk::auth_door::Verifier<super::AdminTokens>),
        migrate: busbar_contract::abi::sdk::migrate::Migrator<super::migrate::AdminTokensMigration>,
        kind_ops: {
            verify: busbar_contract::abi::sdk::Safe<
                busbar_contract::abi::sdk::auth_door::Verify<super::AdminTokens>>,
            begin_login: busbar_contract::abi::sdk::Safe<busbar_contract::abi::sdk::auth_door::NotServed<
                super::AdminTokens, busbar_contract::abi::auth::BeginLoginIn,
                busbar_contract::abi::auth::BeginLoginOut>>,
            complete_login: busbar_contract::abi::sdk::Safe<busbar_contract::abi::sdk::auth_door::NotServed<
                super::AdminTokens, busbar_contract::abi::auth::CompleteLoginIn,
                busbar_contract::abi::auth::IdentifyOut>>,
            open_outbound: busbar_contract::abi::sdk::Safe<busbar_contract::abi::sdk::auth_door::NotServed<
                super::AdminTokens, busbar_contract::abi::auth::OpenOutboundIn,
                busbar_contract::abi::auth::OpenOutboundOut>>,
            outbound_ready: busbar_contract::abi::sdk::Safe<busbar_contract::abi::sdk::auth_door::NotServed<
                super::AdminTokens, busbar_contract::abi::auth::OutboundReadyIn,
                busbar_contract::abi::auth::OutboundReadyOut>>,
            fields: busbar_contract::abi::sdk::Safe<busbar_contract::abi::sdk::auth_door::NotServed<
                super::AdminTokens, busbar_contract::abi::auth::FieldsIn,
                busbar_contract::abi::auth::FieldsOut>>,
            // No `CAP_PROVISION`: the provisioning mount answers REFUSED.
            serve: busbar_contract::abi::sdk::Safe<busbar_contract::abi::sdk::auth_door::NotServed<
                super::AdminTokens, busbar_contract::abi::auth::ServeIn,
                busbar_contract::abi::auth::ServeOut>>,
        },
    }
}

mod migrate;

#[cfg(test)]
#[path = "tests/lib_tests.rs"]
mod tests;

#[cfg(test)]
mod settings_schema_tests;

#[cfg(test)]
#[path = "tests/migrate_tests.rs"]
mod migrate_tests;

/// The plugin ABI entry and generated registration constant.
pub use door::{door, MACRO_DOOR};
