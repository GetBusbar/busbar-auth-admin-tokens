// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Operator admin-token auth plugin verifying `Authorization: Bearer` tokens against 1 to 8
//! configured SHA-256 digests (`{"sha256": ...}`) with automatic migration of legacy config shapes.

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

mod cold;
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

pub(crate) const ADMIN_TOKENS_PRINCIPAL_ID: &str = "admin";
pub(crate) const AUTHORIZATION_HEADER: &str = "authorization";
pub(crate) const BEARER_SCHEME: &str = "Bearer";
pub(crate) const DIGEST_HEX_LEN: usize = 64;
pub(crate) type Sha256 = [u8; 32];

const SETTINGS_SCHEMA: &str = include_str!("../settings.schema.json");

pub(crate) const SETTINGS_SHAPE: &str = "settings: expected an object with a single sha256 field \
                                containing one SHA-256 digest string or an array of 1 to 8 distinct \
                                digests, each written as 64 lowercase hex characters";

pub(crate) const NOT_A_DIGEST: &str = "settings: sha256 must be the admin token's SHA-256 digest \
                                as 64 lowercase hex characters (the value is not echoed)";

pub(crate) const EMPTY_TOKEN: &str = "settings: sha256 is the digest of an empty token, which is \
                               refused (the value is not echoed)";

/// SHA-256 of the empty string; refused so blank admin tokens cannot be configured.
pub(crate) const EMPTY_TOKEN_SHA256: &str =
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

pub(crate) fn is_digest(text: &str) -> bool {
    text.len() == DIGEST_HEX_LEN
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}

fn digest_bytes(text: &str) -> Sha256 {
    codec::hex_decode(text.as_bytes())
        .and_then(|bytes| Sha256::try_from(bytes.as_slice()).ok())
        .unwrap_or_default()
}

fn canonical(digest: &Sha256) -> Vec<u8> {
    format!("{{\"sha256\":\"{}\"}}", codec::hex_lower(digest)).into_bytes()
}

/// Parse canonical `{"sha256": "<64 lowercase hex>"}`; returns `Ok(None)` for non-canonical shapes
/// (handled by [`migrate`]).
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

pub(crate) const MAX_DIGESTS: usize = 8;

pub(crate) const DIGEST_COUNT: &str =
    "settings: a sha256 list holds 1 to 8 digests (the values are \
                                not echoed)";

pub(crate) const DUPLICATE_DIGEST: &str =
    "settings: a sha256 list names a digest twice (the values \
                                   are not echoed)";

/// 1 to [`MAX_DIGESTS`] distinct configured digests; omits `Debug` so digests never leak to logs.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Digests {
    entries: [Sha256; MAX_DIGESTS],
    len: usize,
}

impl Digests {
    pub(crate) fn one(digest: Sha256) -> Self {
        let mut entries = [[0; 32]; MAX_DIGESTS];
        entries[0] = digest;
        Digests { entries, len: 1 }
    }

    pub(crate) fn as_slice(&self) -> &[Sha256] {
        &self.entries[..self.len]
    }
}

/// Parse canonical `{"sha256": "<digest>"}` or `{"sha256": [...]}`; returns `Ok(None)` for non-canonical shapes.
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

/// Reject overlong `sha256` arrays before decoding past [`MAX_DIGESTS`] entries.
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

const fn json_space(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\n' | '\r')
}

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

/// Decode a JSON string, keeping malformed escapes raw so the caller's digest check rejects them.
fn json_string(text: &str) -> Option<(Cow<'_, str>, &str)> {
    let body = text.strip_prefix('"')?.as_bytes();
    let mut at = 0;
    while *body.get(at)? != b'"' {
        at += if body[at] == b'\\' { 2 } else { 1 };
    }
    let (quoted, rest) = text.split_at(at + 2);
    let value = &quoted[1..=at];
    if !value.contains('\\') {
        return Some((Cow::Borrowed(value), rest));
    }
    let decoded = unescape(value).map_or(Cow::Borrowed(value), Cow::Owned);
    Some((decoded, rest))
}

/// Decode RFC 8259 string escapes including `\u` surrogate pairs; returns `None` on invalid escapes.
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

fn digest_text(settings: &[u8]) -> Option<Cow<'_, str>> {
    let (value, rest) = json_string(sha256_member(settings)?)?;
    rest.trim_start_matches(json_space)
        .strip_prefix('}')?
        .trim_start_matches(json_space)
        .is_empty()
        .then_some(value)
}

pub(crate) fn config_refusal(text: &'static str) -> Fail {
    Fail::refused_because(refused::R_CONFIG, text)
}

pub(crate) struct AdminTokens {
    digests: Digests,
    converted: bool,
}

impl std::fmt::Debug for AdminTokens {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AdminTokens").finish_non_exhaustive()
    }
}

impl Plugin for AdminTokens {
    const SCHEMA: &'static str = SETTINGS_SCHEMA;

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

    /// Dry-run shape check without host crypto calls; unresolved legacy `token` references are accepted here.
    fn check(_cx: Ctx<'static>, settings: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
        match canonical_digests(settings).map_err(config_refusal)? {
            Some(_) => Ok(()),
            None => migrate::classify(settings).map(|_| ()),
        }
    }

    fn describe(d: &mut Describe<'_>) {
        d.ref_path("/token")
            .carrier(AUTHORIZATION_HEADER, Some(BEARER_SCHEME), false);
    }
}

impl Auth for AdminTokens {
    const METHODS: Methods = Methods::VERIFY;
    const FACTS: Facts = Facts::OPERATOR;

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
