// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The built-in `admin-tokens` ADMIN auth PLUGIN (MIN-3, `kind: auth`).
//!
//! A module for the admin auth chain (`admin_auth:`, the chain core runs for its admin API): the single
//! operator admin token, presented as `Authorization: Bearer` (the only admin scheme, busbar#314;
//! ADMIN-API 1.6 §8.1: the 1.5 `X-Admin-Token` carrier is removed). Architecturally a peer of any
//! external admin module (AD/OIDC); this one is credential-compare only.
//!
//! ## One plugin, one `verify`
//!
//! [`AdminTokens`] implements the SDK's `Auth` kind trait (`verify` only: pure compute, no Need) and
//! `Open`. It declares its credential line with `D_CARRIER` (core strips it upstream whatever
//! the verdict, so the plugin names no strip of its own), declares `FB_OPERATOR` (the operator
//! credential), and answers `ID_SUBJECT` `admin` with `F_CACHE_S` 0 (a compare against a value the
//! operator can rotate is never worth caching). Core owns the verdict cache, the redaction and every
//! retry: this crate holds none of them.
//!
//! ## `open` is the migration
//!
//! Settings are the `{"sha256": "<64 lower-case hex>"}` object, or `{"sha256": [..]}` with 1 to 8
//! distinct digests, any of whose tokens is accepted (ADMIN-TOKEN-MIGRATE r3.1 §6). Earlier shapes (a bare digest string,
//! a 1.5 literal `token`) are converted by [`migrate`] on every load path and handed back through
//! `Open::settled` as the canonical object; the 1.5 `token` reference form arrives resolved through
//! `D_REF_PATH`. A reload is a new `open`: a rotated digest is a new instance, the old one serving
//! until the swap. The crate holds no `unsafe`.

#![forbid(unsafe_code)]
#![doc(test(attr(forbid(unsafe_code))))]
#![deny(missing_docs)]

use std::borrow::Cow;

use busbar_plugin_sdk::codec;
use busbar_plugin_sdk::typed::auth::{
    Answer, Auth, DescribeAuth, Facts, Methods, Now, Request, Verdict as Admit,
};
use busbar_plugin_sdk::typed::{refused, Ctx, Describe, Endpoints, Fail, Full, Plugin, Settled};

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
mod verify;
// The cold sibling of the marked module: the log lines and failures a request raises off its
// success path, kept out of line and outside the marker.
mod cold;
// Load-time only (`open` and `check`), outside the request-path marker.
mod migrate;

#[cfg(test)]
#[path = "tests/lib_tests.rs"]
mod tests;

#[cfg(test)]
mod settings_schema_tests;

#[cfg(test)]
#[path = "tests/migrate_tests.rs"]
mod migrate_tests;

#[cfg(test)]
mod credential_custody;

#[cfg(test)]
#[path = "tests/dependency_guard_tests.rs"]
mod dependency_guard_tests;

/// The fixed principal id the operator admin token identifies as. The built-in operator credential
/// carries FULL admin scope by definition (it is the root credential the deployment was born with);
/// group-mapped external principals get their scope from `group_map:` instead.
pub(crate) const ADMIN_TOKENS_PRINCIPAL_ID: &str = "admin";

/// The line the Bearer arrives on (lower-case), as `Bearer <token>`.
pub(crate) const AUTHORIZATION_HEADER: &str = "authorization";

/// The scheme word the `authorization` line's value starts with (the carrier's DC_SCHEME).
pub(crate) const BEARER_SCHEME: &str = "Bearer";

/// The length of a SHA-256 digest in hex.
pub(crate) const DIGEST_HEX_LEN: usize = 64;

/// A SHA-256 digest as bytes: the configured digest, and what each presented token hashes to.
pub(crate) type Sha256 = [u8; 32];

/// JSON Schema for the settings document, embedded in the describe answer. It covers every shape
/// `open` takes: the canonical object and the older ones `open` converts, with a 1.5 `token` as the
/// string its reference resolves to. `check` also accepts a `token` still written as a reference
/// object, which the schema does not describe.
const SETTINGS_SCHEMA: &str = include_str!("../settings.schema.json");

/// The refusal of a settings document that is not a shape this plugin takes. It never echoes what it
/// was given.
pub(crate) const SETTINGS_SHAPE: &str = "settings: expected an object with a single sha256 field \
                                containing one SHA-256 digest string or an array of 1 to 8 distinct \
                                digests, each written as 64 lowercase hex characters";

/// The refusal of a `sha256` that is not 64 lower-case hex characters. It never echoes what it was
/// given.
pub(crate) const NOT_A_DIGEST: &str = "settings: sha256 must be the admin token's SHA-256 digest \
                                as 64 lowercase hex characters (the value is not echoed)";

/// The refusal of the digest of an empty token: a blank admin token is refused. It never echoes
/// what it was given.
pub(crate) const EMPTY_TOKEN: &str = "settings: sha256 is the digest of an empty token, which is \
                               refused (the value is not echoed)";

/// SHA-256 of the empty string: the digest of a blank admin token.
pub(crate) const EMPTY_TOKEN_SHA256: &str =
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

/// Whether `text` is a SHA-256 digest as this plugin takes it: 64 lower-case hex characters.
pub(crate) fn is_digest(text: &str) -> bool {
    text.len() == DIGEST_HEX_LEN
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}

/// The digest bytes of 64 hex characters the caller has already checked ([`is_digest`], or the bare
/// string's either-case check in [`migrate`]).
fn digest_bytes(text: &str) -> Sha256 {
    codec::hex_decode(text.as_bytes())
        .and_then(|bytes| Sha256::try_from(bytes.as_slice()).ok())
        .unwrap_or_default()
}

/// The canonical settings object for `digest`, `{"sha256":"<64 lower-case hex characters>"}`.
fn canonical(digest: &Sha256) -> Vec<u8> {
    format!("{{\"sha256\":\"{}\"}}", codec::hex_lower(digest)).into_bytes()
}

/// The configured digest out of the canonical settings object: exactly `{"sha256": "<64 lower-case
/// hex characters>"}`, with JSON whitespace allowed around the object, its key, the colon and its
/// value. `Ok(None)` is a document that is not that object (an older shape for [`migrate`], or
/// nothing this plugin takes); `Err` is the canonical object holding a value that is no digest.
/// Always hash the token before configuring it: a raw token that is itself 64 hex characters is
/// indistinguishable from a digest and would be interpreted as one.
///
/// # Errors
/// [`NOT_A_DIGEST`] for a `sha256` that is not 64 lower-case hex characters; [`EMPTY_TOKEN`] for the
/// digest of an empty token.
pub(crate) fn canonical_digest(settings: &[u8]) -> Result<Option<Sha256>, &'static str> {
    let Some(text) = digest_text(settings) else {
        return Ok(None);
    };
    let text = &*text;
    if !is_digest(text) {
        return Err(NOT_A_DIGEST);
    }
    if text == EMPTY_TOKEN_SHA256 {
        return Err(EMPTY_TOKEN);
    }
    Ok(Some(digest_bytes(text)))
}

/// The most digests one `sha256` list holds (r3.1 §6).
pub(crate) const MAX_DIGESTS: usize = 8;

/// The refusal of a `sha256` list that is empty or longer than [`MAX_DIGESTS`]. It never echoes what
/// it was given.
pub(crate) const DIGEST_COUNT: &str =
    "settings: a sha256 list holds 1 to 8 digests (the values are \
                                not echoed)";

/// The refusal of a `sha256` list naming one digest twice. It never echoes what it was given.
pub(crate) const DUPLICATE_DIGEST: &str =
    "settings: a sha256 list names a digest twice (the values \
                                   are not echoed)";

/// The configured digests: one, or a list of up to [`MAX_DIGESTS`] distinct ones (any of their
/// tokens is accepted, so a token rotates without a gap). Digests are not secrets, but `Debug` is
/// not derived so no log line ever carries them.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Digests {
    entries: [Sha256; MAX_DIGESTS],
    len: usize,
}

impl Digests {
    /// The one digest `digest`.
    pub(crate) fn one(digest: Sha256) -> Self {
        let mut entries = [[0; 32]; MAX_DIGESTS];
        entries[0] = digest;
        Digests { entries, len: 1 }
    }

    /// The configured digests, in configured order.
    pub(crate) fn as_slice(&self) -> &[Sha256] {
        &self.entries[..self.len]
    }
}

/// The configured digests out of the canonical settings object: `{"sha256": "<digest>"}` (as
/// [`canonical_digest`]) or `{"sha256": ["<digest>", ...]}` with 1 to [`MAX_DIGESTS`] distinct
/// digests. `Ok(None)` is a document that is neither (an older shape for [`migrate`], or nothing this
/// plugin takes).
///
/// # Errors
/// [`NOT_A_DIGEST`] or [`EMPTY_TOKEN`] for an entry that is no usable digest; [`DIGEST_COUNT`] for an
/// empty or over-long list; [`DUPLICATE_DIGEST`] for a list naming one digest twice.
pub(crate) fn canonical_digests(settings: &[u8]) -> Result<Option<Digests>, &'static str> {
    if let Some(digest) = canonical_digest(settings)? {
        return Ok(Some(Digests::one(digest)));
    }
    let Some(texts) = digest_list_text(settings).transpose()? else {
        return Ok(None);
    };
    if texts.is_empty() {
        return Err(DIGEST_COUNT);
    }
    let mut digests = Digests {
        entries: [[0; 32]; MAX_DIGESTS],
        len: 0,
    };
    for text in &texts {
        let text = &**text;
        if !is_digest(text) {
            return Err(NOT_A_DIGEST);
        }
        if text == EMPTY_TOKEN_SHA256 {
            return Err(EMPTY_TOKEN);
        }
        let digest = digest_bytes(text);
        if digests.as_slice().contains(&digest) {
            return Err(DUPLICATE_DIGEST);
        }
        digests.entries[digests.len] = digest;
        digests.len += 1;
    }
    Ok(Some(digests))
}

/// The list entries, decoded as [`json_string`], when the document is exactly `{"sha256": ["<value>",
/// ...]}` (JSON whitespace between tokens). A non-string within the limit leaves it unmatched.
/// Refuse an overlong list before decoding the first excess entry.
fn digest_list_text(settings: &[u8]) -> Option<Result<Vec<Cow<'_, str>>, &'static str>> {
    let mut rest = sha256_member(settings)?
        .strip_prefix('[')?
        .trim_start_matches(json_space);
    let mut texts = Vec::new();
    if let Some(after) = rest.strip_prefix(']') {
        rest = after;
    } else {
        loop {
            if texts.len() == MAX_DIGESTS && !rest.is_empty() && !rest.starts_with(']') {
                return Some(Err(DIGEST_COUNT));
            }
            let (value, after) = json_string(rest)?;
            texts.push(value);
            let after = after.trim_start_matches(json_space);
            if let Some(after) = after.strip_prefix(']') {
                rest = after;
                break;
            }
            rest = after.strip_prefix(',')?.trim_start_matches(json_space);
        }
    }
    rest.trim_start_matches(json_space)
        .strip_prefix('}')?
        .trim_start_matches(json_space)
        .is_empty()
        .then_some(Ok(texts))
}

/// JSON whitespace: the four characters RFC 8259 allows between tokens.
const fn json_space(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\n' | '\r')
}

/// The text after `{"sha256":` (JSON whitespace between tokens, and the key spelled with or without
/// escapes, as the schema reads it), trimmed of leading JSON whitespace.
fn sha256_member(settings: &[u8]) -> Option<&str> {
    let rest = std::str::from_utf8(settings)
        .ok()?
        .trim_start_matches(json_space)
        .strip_prefix('{')?
        .trim_start_matches(json_space);
    let (key, rest) = json_string(rest)?;
    if key != "sha256" {
        return None;
    }
    Some(
        rest.trim_start_matches(json_space)
            .strip_prefix(':')?
            .trim_start_matches(json_space),
    )
}

/// The JSON string opening `text` and the text after its closing quote. A value with no backslash is
/// borrowed as written; an escaped one is decoded as a JSON parser decodes it, or kept raw if it does
/// not decode, so the caller's digest check refuses it.
fn json_string(text: &str) -> Option<(Cow<'_, str>, &str)> {
    let body = text.strip_prefix('"')?.as_bytes();
    let mut at = 0;
    while *body.get(at)? != b'"' {
        at += if body[at] == b'\\' { 2 } else { 1 };
    }
    // `body[at]` is the closing quote, so `text[..at + 2]` is the whole quoted string.
    let (quoted, rest) = text.split_at(at + 2);
    let value = &quoted[1..=at];
    if !value.contains('\\') {
        return Some((Cow::Borrowed(value), rest));
    }
    let decoded = unescape(value).map_or(Cow::Borrowed(value), Cow::Owned);
    Some((decoded, rest))
}

/// `value` with its RFC 8259 escapes decoded (a `\u` surrogate pair joined), or `None` for an escape
/// JSON does not allow or a lone surrogate.
fn unescape(value: &str) -> Option<String> {
    let mut out = String::with_capacity(value.len());
    let mut chars = value.chars();
    let hex4 = |chars: &mut std::str::Chars<'_>| -> Option<u32> {
        let digits = chars.as_str().get(..4)?;
        let unit = u32::from_str_radix(digits, 16).ok()?;
        chars.nth(3);
        digits
            .bytes()
            .all(|b| b.is_ascii_hexdigit())
            .then_some(unit)
    };
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        out.push(match chars.next()? {
            c @ ('"' | '\\' | '/') => c,
            'b' => '\u{8}',
            'f' => '\u{c}',
            'n' => '\n',
            'r' => '\r',
            't' => '\t',
            'u' => {
                let high = hex4(&mut chars)?;
                if (0xd800..0xdc00).contains(&high) {
                    let low = chars.as_str().strip_prefix("\\u")?;
                    chars = low.chars();
                    let low = hex4(&mut chars)?;
                    if !(0xdc00..0xe000).contains(&low) {
                        return None;
                    }
                    char::from_u32(0x10000 + ((high - 0xd800) << 10) + (low - 0xdc00))?
                } else {
                    char::from_u32(high)?
                }
            }
            _ => return None,
        });
    }
    Some(out)
}

/// The text of the one member's value, decoded as [`json_string`], when the document is exactly
/// `{"sha256": "<value>"}` (JSON whitespace between tokens) and nothing else. A value holding a
/// control character or an escape that does not decode is no digest, so the caller refuses it.
fn digest_text(settings: &[u8]) -> Option<Cow<'_, str>> {
    let (value, rest) = json_string(sha256_member(settings)?)?;
    rest.trim_start_matches(json_space)
        .strip_prefix('}')?
        .trim_start_matches(json_space)
        .is_empty()
        .then_some(value)
}

/// The refusal of settings no supported shape matches, as `R_CONFIG` text naming the document.
pub(crate) fn config_refusal(text: &'static str) -> Fail {
    Fail::refused_because(refused::R_CONFIG, text)
}

/// The plugin: the configured admin token's SHA-256 digest (never the raw token).
///
/// Immutable: a reload carrying a rotated digest is a new `open`, the old instance serving until the
/// swap, so no lock guards the digest. `Debug` is implemented by hand and never prints it.
pub(crate) struct AdminTokens {
    /// The digests this instance judges against.
    digests: Digests,
    /// Whether `open` converted an older settings shape (always a single digest), so `settled` hands
    /// the canonical object back.
    converted: bool,
}

impl std::fmt::Debug for AdminTokens {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AdminTokens").finish_non_exhaustive()
    }
}

impl Plugin for AdminTokens {
    const SCHEMA: &'static str = SETTINGS_SCHEMA;

    /// The canonical object first, then [`migrate`]'s earlier shapes, converted.
    fn open(cx: Ctx<'static>, settings: &[u8]) -> Result<Self, Fail> {
        match canonical_digests(settings).map_err(config_refusal)? {
            Some(digests) => Ok(Self {
                digests,
                converted: false,
            }),
            None => migrate::convert(cx.services(), settings),
        }
    }

    fn settled(&self, out: &mut Settled<'_, '_>) -> Result<(), Full> {
        if self.converted {
            out.config(&canonical(&self.digests.as_slice()[0]))
        } else {
            Ok(())
        }
    }

    /// A DRY_RUN judges the shape only and calls no host service (a config-only CHECK may call none
    /// but the deployment id: busbar 694764d34e, acb72dd8e2): an earlier shape is classified, never
    /// hashed, and a 1.5 `token` still written as a reference is a shape that will resolve.
    fn check(_cx: Ctx<'static>, settings: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
        match canonical_digests(settings).map_err(config_refusal)? {
            Some(_) => Ok(()),
            None => migrate::classify(settings).map(|_| ()),
        }
    }

    fn describe(d: &mut Describe<'_>) {
        // The credential line: core strips it upstream whatever the verdict.
        d.ref_path("/token")
            .carrier(AUTHORIZATION_HEADER, Some(BEARER_SCHEME), false);
    }
}

impl Auth for AdminTokens {
    const METHODS: Methods = Methods::VERIFY;
    const FACTS: Facts = Facts::OPERATOR;

    /// Every presented `authorization` line (for its Bearer) is put to the fold in one call, so the
    /// fold is the module's own: a Bearer sent on more than one line matches only if every copy
    /// does. The line is declared as a carrier, so core strips it upstream whatever the verdict.
    /// No other line is read: `X-Admin-Token` is not a carrier (busbar#314).
    fn verify<'w>(
        &self,
        cx: Ctx<'_>,
        req: &Request<'_>,
        v: Admit<'w, Now<'_>>,
    ) -> Result<Answer<'w>, Fail> {
        verify::verify(&self.digests, cx, req, v)
    }
}

busbar_plugin_sdk::typed_plugin!(Auth, AdminTokens, former_names: "admin-tokens");

#[cfg(test)]
#[path = "tests/rc1_promises.rs"]
mod rc1_promises;
