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
#![deny(missing_docs)]

use busbar_plugin_sdk::auth::{self, AuthReq};
use busbar_plugin_sdk::fail::{failed, refused, Fail};
use busbar_plugin_sdk::host::{level, CryptoErr, Digest, Hash, Host, HostExt};
use busbar_plugin_sdk::need::ChainBytes;
use busbar_plugin_sdk::plugin::{Describe, Endpoints, Open};
use busbar_plugin_sdk::records::{settled, tag, Full, Out, Writer};
use busbar_plugin_sdk::Auth;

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
const BEARER_SCHEME: &str = "Bearer";

/// The length of a SHA-256 digest in hex.
pub(crate) const DIGEST_HEX_LEN: usize = 64;

/// A SHA-256 digest as bytes: the configured digest, and what each presented token hashes to.
pub(crate) type Sha256 = [u8; 32];

/// JSON Schema for the settings document, embedded in the describe answer. It covers every shape
/// `open` takes: the canonical object and the older ones `open` converts, with a 1.5 `token` as the
/// string its reference resolves to. `check` also accepts a `token` still written as a reference
/// object, which the schema does not describe.
const SETTINGS_SCHEMA: &str = include_str!("../settings.schema.json");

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

/// The log line for an `authorization` value that is not header text (never the value).
const NOT_TEXT: &str = "admin token line authorization is not header text and is read as absent";

/// The log line for a Bearer that carries no token.
const NO_TOKEN: &str = "admin token line authorization carries no token and is read as absent";

/// The Bearer token off one `authorization` line: the scheme matched case-insensitively, then the
/// scheme's separator, one or more ASCII spaces (RFC 6750 §2.1), consumed as a run; every token byte
/// after it is preserved. A tab is not a separator, and a leading space leaves the scheme empty.
/// `Ok(None)` is another scheme, a silent absence. `Err` is a line read as absent that says why in
/// the log: a value that is not header text, or a Bearer with no token. A token of only spaces and
/// tabs (the only whitespace header text holds) is blank: no token, never compared.
fn bearer_line(value: &[u8]) -> Result<Option<&str>, &'static str> {
    let text = header_text(value).ok_or(NOT_TEXT)?;
    let (scheme, rest) = text.split_once(' ').unwrap_or((text, ""));
    if !scheme.eq_ignore_ascii_case(BEARER_SCHEME) {
        return Ok(None);
    }
    let token = rest.trim_start_matches(' ');
    if token.bytes().all(|b| b == b' ' || b == b'\t') {
        return Err(NO_TOKEN);
    }
    Ok(Some(token))
}

/// What the fold decides.
#[derive(Debug, PartialEq, Eq)]
enum Verdict {
    /// No credential presented: not this plugin's (a chain that ends all-`Pass` is denied).
    Pass,
    /// The operator identity.
    Identity,
    /// A credential was presented and does not match.
    Reject,
}

/// Judge every presented Bearer (`bearers`, off the `authorization` lines), asking `matches`
/// ([`token_matches`] against the configured digest) of each as it is read: nothing is collected.
///
/// Timing stance: every presented copy is evaluated, with no short circuit. Successful comparisons
/// fold with bitwise AND, so the count of compares does not depend on which copies match. Candidates
/// are SHA-256-hashed before the constant-time compare, so it runs over fixed-length digests and
/// reveals neither the configured token's length nor a partial match.
///
/// No credential presented is `Pass`. The Bearer presented on more than one line matches only if
/// every copy does. A credential presented and not matching is a wrong credential, whatever its
/// shape: `Reject`, terminal in the admin chain. A JWS/JWT-shaped wrong token is not passed on to
/// the next `admin_auth:` module. The first digest error takes precedence over any credential
/// verdict after every copy has been evaluated.
fn judge<'a>(
    bearers: impl Iterator<Item = &'a str>,
    mut matches: impl FnMut(&str) -> Result<bool, CryptoErr>,
) -> Result<Verdict, Fail> {
    let mut presented = false;
    let mut every = 1u8;
    let mut digest_error = None;
    for token in bearers {
        presented = true;
        match matches(token) {
            Ok(matched) => every &= std::hint::black_box(u8::from(matched)),
            Err(error) => {
                digest_error.get_or_insert(error);
            }
        }
    }
    if let Some(error) = digest_error {
        let code = match error {
            CryptoErr::Limit => failed::F_LIMIT,
            _ => failed::F_UNAVAILABLE,
        };
        return Err(Fail::failed_because(
            code,
            "admin token verification could not compute SHA-256",
        ));
    }
    Ok(if !presented {
        Verdict::Pass
    } else if std::hint::black_box(every) != 0 {
        Verdict::Identity
    } else {
        Verdict::Reject
    })
}

/// Whether `token` is one of the configured admin tokens: its SHA-256 digest (through the host's
/// crypto), hashed once and compared in constant time with every configured digest, with no short
/// circuit, so the work depends only on how many digests are configured. Returns the host error if
/// the digest could not be computed.
fn token_matches(h: &Host, token: &str, configured: &Digests) -> Result<bool, CryptoErr> {
    let mut digest = Digest::empty();
    h.digest_into(Hash::Sha256, token.as_bytes(), &mut digest)?;
    Ok(configured.matches_any(|entry| digest.ct_eq(entry)))
}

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
    let mut out = [0u8; 32];
    for (byte, pair) in out.iter_mut().zip(text.as_bytes().as_chunks::<2>().0) {
        *byte = (nibble(pair[0]) << 4) | nibble(pair[1]);
    }
    out
}

/// One hex digit's value, either case (0 for anything else; callers pass checked text).
const fn nibble(c: u8) -> u8 {
    match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        b'A'..=b'F' => c - b'A' + 10,
        _ => 0,
    }
}

/// The canonical settings object for `digest`, `{"sha256":"<64 lower-case hex characters>"}`, built
/// on the stack.
fn canonical(digest: &Sha256) -> [u8; 77] {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut object =
        *b"{\"sha256\":\"0000000000000000000000000000000000000000000000000000000000000000\"}";
    for (pair, &b) in object[11..75].as_chunks_mut::<2>().0.iter_mut().zip(digest) {
        *pair = [HEX[usize::from(b >> 4)], HEX[usize::from(b & 0xf)]];
    }
    object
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

    /// Calls the predicate once per digest in configured order, including after a match.
    fn matches_any(&self, mut matches: impl FnMut(&Sha256) -> bool) -> bool {
        let mut any = 0u8;
        for entry in self.as_slice() {
            any |= std::hint::black_box(u8::from(matches(entry)));
        }
        std::hint::black_box(any) != 0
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
    let Some(texts) = digest_list_text(settings) else {
        return Ok(None);
    };
    if texts.is_empty() || texts.len() > MAX_DIGESTS {
        return Err(DIGEST_COUNT);
    }
    let mut digests = Digests {
        entries: [[0; 32]; MAX_DIGESTS],
        len: 0,
    };
    for text in texts {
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

/// The texts of a list member's string entries, borrowed out of `settings`, when the document is
/// exactly `{"sha256": ["<value>", ...]}` (JSON whitespace between tokens) and nothing else. As in
/// [`digest_text`], a value is the text up to the next quote. Any other entry (a number, a nested
/// list) leaves the document unmatched. More than [`MAX_DIGESTS`] + 1 entries are not collected.
fn digest_list_text(settings: &[u8]) -> Option<Vec<&str>> {
    let mut rest = std::str::from_utf8(settings)
        .ok()?
        .trim_start_matches(json_space)
        .strip_prefix('{')?
        .trim_start_matches(json_space)
        .strip_prefix("\"sha256\"")?
        .trim_start_matches(json_space)
        .strip_prefix(':')?
        .trim_start_matches(json_space)
        .strip_prefix('[')?
        .trim_start_matches(json_space);
    let mut texts = Vec::new();
    if let Some(after) = rest.strip_prefix(']') {
        rest = after;
    } else {
        loop {
            let (value, after) = rest.strip_prefix('"')?.split_once('"')?;
            if texts.len() <= MAX_DIGESTS {
                texts.push(value);
            }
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
        .then_some(texts)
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

impl Open for AdminTokens {
    /// The canonical object first, then [`migrate`]'s earlier shapes, converted.
    async fn open(h: &'static Host, config: ChainBytes) -> Result<Self, Fail> {
        config.with(
            |settings| match canonical_digests(settings).map_err(config_refusal)? {
                Some(digests) => Ok(Self {
                    digests,
                    converted: false,
                }),
                None => migrate::convert(h, settings),
            },
        )
    }

    fn settled(&self, w: &mut Out<'_>) -> Result<(), Full> {
        if self.converted {
            settled::config(w, &canonical(&self.digests.as_slice()[0]))
        } else {
            Ok(())
        }
    }

    /// A DRY_RUN judges the shape only and calls no host service (a config-only CHECK may call none
    /// but the deployment id: busbar 694764d34e, acb72dd8e2): an earlier shape is classified, never
    /// hashed, and a 1.5 `token` still written as a reference is a shape that will resolve.
    fn check(_h: &Host, config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
        match canonical_digests(config).map_err(config_refusal)? {
            Some(_) => Ok(()),
            None => migrate::classify(config).map(|_| ()),
        }
    }

    fn describe(d: &mut Describe<'_>) {
        d.methods(auth::M_VERIFY)
            .facts(auth::FB_OPERATOR)
            .schema(SETTINGS_SCHEMA)
            .ref_path("/token")
            // The credential line (D_CARRIER): core strips it upstream whatever the verdict.
            .item_pod_nested(
                auth::tag::D_CARRIER,
                &auth::CarrierRec {
                    place: auth::CF_HEADER,
                    flags: 0,
                },
                |carrier| {
                    carrier.put_text(auth::tag::DC_FIELD, AUTHORIZATION_HEADER)?;
                    carrier.put_text(auth::tag::DC_SCHEME, BEARER_SCHEME)
                },
            );
    }
}

impl Auth for AdminTokens {
    /// Every presented `authorization` line (for its Bearer) is put to the fold in one call, so the
    /// fold is the module's own: a Bearer sent on more than one line matches only if every copy
    /// does. The line is declared (`D_CARRIER`), so core strips it upstream whatever the verdict.
    /// No other line is read: `X-Admin-Token` is not a carrier (busbar#314).
    fn verify(&self, h: &Host, req: &AuthReq<'_>, out: &mut Out<'_>) -> Result<(), Fail> {
        let lines = req.headers.get().iter();
        let bearers = lines
            .filter(|pair| pair.name.get().eq_ignore_ascii_case(AUTHORIZATION_HEADER))
            .filter_map(|pair| {
                bearer_line(pair.value.get()).unwrap_or_else(|absent| {
                    h.log(level::INFO, absent);
                    None
                })
            });
        match judge(bearers, |token| token_matches(h, token, &self.digests))? {
            Verdict::Pass => Err(Fail::refused(auth::NOT_MINE)),
            Verdict::Reject => {
                // Neither the token nor the digest is logged.
                h.log(level::INFO, "admin token refused: token mismatch");
                Err(Fail::refused(auth::BAD_CREDENTIAL))
            }
            Verdict::Identity => {
                out.put_text(tag::ID_SUBJECT, ADMIN_TOKENS_PRINCIPAL_ID)?;
                out.put_fact(auth::F_CACHE_S, 0)?;
                Ok(())
            }
        }
    }
}

busbar_plugin_sdk::plugin!(Auth, AdminTokens, former_names: "admin-tokens");
