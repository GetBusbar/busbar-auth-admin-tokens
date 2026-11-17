// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The built-in `admin-tokens` ADMIN auth PLUGIN (MIN-3, `kind: auth`).
//!
//! A module for the `admin_auth:` chain (the parallel chain gating `/admin/v1/*`): the single
//! operator admin token, presented as `Authorization: Bearer` or `X-Admin-Token`. Architecturally a
//! peer of any external admin module (AD/OIDC); this one is credential-compare only. An admin
//! credential legitimately arrives on two carriers, and the constant-time both-carriers fold lives
//! INSIDE the module: selecting a carrier before the compare would reintroduce the timing observable
//! the fold kills.
//!
//! ## One plugin, one `verify`
//!
//! [`AdminTokens`] implements the SDK's `Auth` kind trait (`verify` only: pure compute, no Need) and
//! `Open`. It declares both credential lines with `D_CRED_HEADER` (core strips them upstream whatever
//! the verdict, so the plugin names no strip of its own), declares `FB_OPERATOR` (the operator
//! credential), and answers `ID_SUBJECT` `admin` with `F_CACHE_S` 0 (a compare against a value the
//! operator can rotate is never worth caching). Core owns the verdict cache, the redaction and every
//! retry: this crate holds none of them.
//!
//! ## `open` is the migration
//!
//! Settings are the `{"sha256": "<64 lower-case hex>"}` object. Earlier shapes (a bare digest string,
//! a 1.5 literal `token`) are converted by [`migrate`] on every load path and handed back through
//! `Open::settled` as the canonical object; the 1.5 `token` reference form arrives resolved through
//! `D_REF_PATH`. A reload is a new `open`: a rotated digest is a new instance, the old one serving
//! until the swap. The crate holds no `unsafe`.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use busbar_plugin_abi::auth::{self, AuthReq};
use busbar_plugin_abi::fail::{refused, Fail};
use busbar_plugin_abi::host::{level, Hash, Host, HostExt};
use busbar_plugin_abi::need::ChainBytes;
use busbar_plugin_abi::plugin::{Describe, Endpoints, Open};
use busbar_plugin_abi::records::{settled, tag, Full, Out, Writer};
use busbar_plugin_abi::Auth;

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

/// The fixed principal id the operator admin token identifies as. The built-in operator credential
/// carries FULL admin scope by definition (it is the root credential the deployment was born with);
/// group-mapped external principals get their scope from `group_map:` instead.
pub(crate) const ADMIN_TOKENS_PRINCIPAL_ID: &str = "admin";

/// The second carrier the operator token may arrive on (lower-case); the first is the Bearer.
pub(crate) const ADMIN_TOKEN_HEADER: &str = "x-admin-token";

/// The line the Bearer arrives on (lower-case), as `Bearer <token>`.
pub(crate) const AUTHORIZATION_HEADER: &str = "authorization";

/// The length of a SHA-256 digest in hex.
pub(crate) const DIGEST_HEX_LEN: usize = 64;

/// A SHA-256 digest as bytes: the configured digest, and what each presented token hashes to.
pub(crate) type Sha256 = [u8; 32];

/// JSON Schema for the settings document, embedded in the describe answer. It covers every shape
/// `check` accepts (the canonical object and the older ones `open` converts).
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

/// The token of an `Authorization` value already known to be header text, in the Bearer scheme:
/// the scheme matched case-insensitively, the token non-empty. The Bearer scheme's separator
/// is one or more ASCII spaces (RFC 6750 §2.1); consume that run, preserving all subsequent token
/// bytes. A tab is not a scheme separator, and a leading space leaves the scheme empty.
fn bearer_of_text(text: &str) -> Option<&str> {
    let (scheme, token) = text.split_once(' ')?;
    let token = token.trim_start_matches(' ');
    (scheme.eq_ignore_ascii_case("bearer") && !token.is_empty()).then_some(token)
}

/// What one presented credential line comes to.
#[derive(Debug, PartialEq, Eq)]
enum Line<'a> {
    /// The credential this line carries.
    Token(&'a str),
    /// A line this plugin does not read (another scheme): silently absent.
    Other,
    /// A value that is not header text: read as absent, and logged (never the value).
    NotText,
    /// A line that is present and carries no token: read as absent, and logged.
    NoToken,
}

/// The Bearer off one `authorization` line. Another scheme is a silent absence.
fn bearer_line(value: &[u8]) -> Line<'_> {
    let Some(text) = header_text(value) else {
        return Line::NotText;
    };
    match bearer_of_text(text) {
        Some(token) => Line::Token(token),
        None => {
            let scheme = text.split_once(' ').map_or(text, |(scheme, _)| scheme);
            if scheme.eq_ignore_ascii_case("bearer") {
                Line::NoToken
            } else {
                Line::Other
            }
        }
    }
}

/// The token off one `X-Admin-Token` line, verbatim (as 1.5.5 compared it: a padded value is a
/// different credential). A value that is not header text, or is empty, is read as absent, never a
/// presented wrong credential.
fn header_line(value: &[u8]) -> Line<'_> {
    match header_text(value) {
        None => Line::NotText,
        Some("") => Line::NoToken,
        Some(text) => Line::Token(text),
    }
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

/// Judge every presented line of each carrier (`bearers` off the `authorization` lines, `headers`
/// off the `x-admin-token` lines) against the configured admin token digest, comparing each with
/// `matches` ([`token_matches`]; the parameter is the seam that lets a test count the compares).
///
/// Timing stance: once any credential is presented, BOTH carriers are hashed and compared
/// unconditionally (an absent one against a fixed placeholder whose result is discarded) and the
/// results fold with bitwise-OR, so "Bearer matched", "Bearer missed, header matched" and "only one
/// carrier presented" are indistinguishable. Candidates are SHA-256-hashed before the constant-time
/// compare, so it runs over fixed-length digests and reveals neither the configured token's length
/// nor a partial match.
///
/// No credential presented is `Pass`. A credential presented and not matching is a wrong credential,
/// whatever its shape: `Reject`, terminal in the admin chain. A JWS/JWT-shaped wrong token is not
/// passed on to the next `admin_auth:` module.
fn judge(
    configured: &Sha256,
    bearers: &[&str],
    headers: &[&str],
    matches: impl Fn(&str, &Sha256) -> bool,
) -> Verdict {
    if bearers.is_empty() && headers.is_empty() {
        return Verdict::Pass;
    }
    let bearer_match = carrier_matches(bearers, configured, &matches);
    let header_match = carrier_matches(headers, configured, &matches);
    if std::hint::black_box(bearer_match | header_match) != 0 {
        return Verdict::Identity;
    }
    Verdict::Reject
}

/// Whether `token` is the configured admin token: its SHA-256 digest (through the host's crypto),
/// compared with the configured digest in constant time. A host that cannot digest never matches.
fn token_matches(h: &Host, token: &str, configured: &Sha256) -> bool {
    match h.digest(Hash::Sha256, token.as_bytes()) {
        Ok(digest) => digest.ct_eq(configured),
        Err(_) => false,
    }
}

/// What an absent carrier is compared as, so a request presenting one carrier costs what one
/// presenting both does. Its result is discarded: an absent carrier never matches.
const ABSENT_PLACEHOLDER: &str = "";

/// One carrier's fold: `1` when at least one line of it was presented and EVERY presented line
/// matches (a carrier presented twice, once wrong, is a wrong credential), else `0`. Every copy is
/// compared, with no short circuit; an absent carrier is compared once as [`ABSENT_PLACEHOLDER`].
fn carrier_matches(
    copies: &[&str],
    configured: &Sha256,
    matches: &impl Fn(&str, &Sha256) -> bool,
) -> u8 {
    let presented = !copies.is_empty();
    let compared: &[&str] = if presented {
        copies
    } else {
        &[ABSENT_PLACEHOLDER]
    };
    let mut every = 1u8;
    for &token in compared {
        every &= std::hint::black_box(u8::from(matches(token, configured)));
    }
    u8::from(presented) & every
}

/// The refusal of a settings document that is not a shape this plugin takes. It never echoes what it
/// was given.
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
pub(crate) const EMPTY_TOKEN_SHA256: &str =
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

/// Whether `text` is a SHA-256 digest as this plugin takes it: 64 lower-case hex characters.
pub(crate) fn is_digest(text: &str) -> bool {
    text.len() == DIGEST_HEX_LEN
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}

/// The digest bytes of 64 lower-case hex characters already checked by [`is_digest`].
fn digest_bytes(text: &str) -> Sha256 {
    let mut out = [0u8; 32];
    for (byte, pair) in out.iter_mut().zip(text.as_bytes().as_chunks::<2>().0) {
        *byte = (nibble(pair[0]) << 4) | nibble(pair[1]);
    }
    out
}

/// One lower-case hex digit's value (0 for anything else; callers pass checked text).
const fn nibble(c: u8) -> u8 {
    match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        _ => 0,
    }
}

/// A digest as 64 lower-case hex characters.
pub(crate) fn digest_hex(digest: &Sha256) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut text = String::with_capacity(DIGEST_HEX_LEN);
    for &b in digest {
        text.push(char::from(HEX[usize::from(b >> 4)]));
        text.push(char::from(HEX[usize::from(b & 0xf)]));
    }
    text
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

/// The settings as `open` reads them: the digest to judge against, and the canonical object when the
/// settings arrived in an older shape (so `settled` can hand it back).
pub(crate) struct Settings {
    /// The configured admin token digest.
    pub(crate) digest: Sha256,
    /// The canonical `{"sha256": ..}` object, when the settings were converted.
    pub(crate) canonical: Option<String>,
}

/// Read `settings` in any supported shape (the canonical object first, then [`migrate`]'s earlier
/// shapes). `opening` is `open` (reports a conversion in the log, refuses an unresolved reference)
/// as against `check` (a DRY_RUN: no report, a reference is a shape that will resolve).
pub(crate) fn read(h: &Host, settings: &[u8], opening: bool) -> Result<Settings, Fail> {
    match canonical_digest(settings) {
        Ok(Some(digest)) => Ok(Settings {
            digest,
            canonical: None,
        }),
        Ok(None) => migrate::convert(h, settings, opening),
        Err(reason) => Err(config_refusal(reason)),
    }
}

/// The plugin: the configured admin token's SHA-256 digest (never the raw token).
///
/// Immutable: a reload carrying a rotated digest is a new `open`, the old instance serving until the
/// swap, so no lock guards the digest. `Debug` is implemented by hand and never prints it.
pub(crate) struct AdminTokens {
    /// The digest this instance judges against.
    digest: Sha256,
    /// The canonical settings, when `open` converted an older shape.
    canonical: Option<String>,
}

impl std::fmt::Debug for AdminTokens {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AdminTokens").finish_non_exhaustive()
    }
}

impl Open for AdminTokens {
    async fn open(h: &'static Host, config: ChainBytes) -> Result<Self, Fail> {
        let settings = config.with(|bytes| read(h, bytes, true))?;
        Ok(Self {
            digest: settings.digest,
            canonical: settings.canonical,
        })
    }

    fn settled(&self, w: &mut Out<'_>) -> Result<(), Full> {
        match &self.canonical {
            Some(bag) => settled::config(w, bag.as_bytes()),
            None => Ok(()),
        }
    }

    fn check(h: &Host, config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
        read(h, config, false).map(|_| ())
    }

    fn describe(d: &mut Describe<'_>) {
        d.methods(auth::M_VERIFY)
            .facts(auth::FB_OPERATOR)
            .schema(SETTINGS_SCHEMA)
            .ref_path("/token")
            .item_text(auth::tag::D_CRED_HEADER, AUTHORIZATION_HEADER)
            .item_text(auth::tag::D_CRED_HEADER, ADMIN_TOKEN_HEADER);
    }
}

impl Auth for AdminTokens {
    /// Every presented `authorization` line (for its Bearer) and `X-Admin-Token` line is put to the
    /// fold in one call, so the fold is the module's own: a carrier sent on more than one line
    /// matches only if every copy does. Both lines are declared `D_CRED_HEADER`, so core strips them
    /// upstream whatever the verdict.
    fn verify(&self, h: &Host, req: &AuthReq<'_>, out: &mut Out<'_>) -> Result<(), Fail> {
        let mut bearers = Copies::new();
        let mut headers = Copies::new();
        for pair in req.headers.get() {
            let name = pair.name.get();
            let value = pair.value.get();
            if name.eq_ignore_ascii_case(AUTHORIZATION_HEADER) {
                bearers.extend(note(h, AUTHORIZATION_HEADER, bearer_line(value)));
            } else if name.eq_ignore_ascii_case(ADMIN_TOKEN_HEADER) {
                headers.extend(note(h, ADMIN_TOKEN_HEADER, header_line(value)));
            }
        }
        let verdict = judge(
            &self.digest,
            bearers.as_slice(),
            headers.as_slice(),
            |token, configured| token_matches(h, token, configured),
        );
        match verdict {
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

/// The token a line carries, if any; a line that is present but yields none says so in the log
/// (the line's name, never its value).
fn note<'a>(h: &Host, line: &str, parsed: Line<'a>) -> Option<&'a str> {
    match parsed {
        Line::Token(token) => Some(token),
        Line::Other => None,
        Line::NotText => {
            h.log(
                level::INFO,
                &format!("admin token line {line} is not header text and is read as absent"),
            );
            None
        }
        Line::NoToken => {
            h.log(
                level::INFO,
                &format!("admin token line {line} carries no token and is read as absent"),
            );
            None
        }
    }
}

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

busbar_plugin_abi::plugin!(Auth, AdminTokens, former_names: "admin-tokens");
