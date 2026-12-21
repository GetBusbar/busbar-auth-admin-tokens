// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Request-path Bearer extraction and constant-time SHA-256 verification.

use busbar_plugin_sdk::host::{CryptoErr, Digest, Hash, HostExt};
use busbar_plugin_sdk::typed::auth::{Answer, Deny, Now, Request, Verdict as Admit};
use busbar_plugin_sdk::typed::{Ctx, Fail};

use crate::cold::{self, NOT_TEXT, NO_TOKEN};

use crate::{Digests, Sha256, ADMIN_TOKENS_PRINCIPAL_ID, AUTHORIZATION_HEADER, BEARER_SCHEME};

/// Validate HTTP header text (visible ASCII, space, or tab).
pub(crate) fn header_text(value: &[u8]) -> Option<&[u8]> {
    value
        .iter()
        .all(|&b| b == b'\t' || (0x20..0x7f).contains(&b))
        .then_some(value)
}

/// Extract a Bearer token per RFC 6750 §2.1 (consuming the run of ASCII space separators).
/// Returns `Ok(None)` for other schemes, or `Err` with a static log reason for invalid/empty Bearer lines.
pub(crate) fn bearer_line(value: &[u8]) -> Result<Option<&[u8]>, &'static str> {
    let text = header_text(value).ok_or(NOT_TEXT)?;
    let (scheme, rest) = match text.iter().position(|&b| b == b' ') {
        Some(at) => (&text[..at], &text[at + 1..]),
        None => (text, &b""[..]),
    };
    if !scheme.eq_ignore_ascii_case(BEARER_SCHEME.as_bytes()) {
        return Ok(None);
    }
    let token = match rest.iter().position(|&b| b != b' ') {
        Some(at) => &rest[at..],
        None => &b""[..],
    };
    if token.iter().all(|&b| b == b' ' || b == b'\t') {
        return Err(NO_TOKEN);
    }
    Ok(Some(token))
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Verdict {
    Pass,
    Identity,
    Reject,
}

/// Evaluate every presented Bearer without short-circuiting so compare count does not leak matches;
/// all copies must match, and any host digest error takes precedence over the verdict.
pub(crate) fn judge<'a>(
    bearers: impl Iterator<Item = &'a [u8]>,
    mut matches: impl FnMut(&[u8]) -> Result<bool, CryptoErr>,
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
        return Err(cold::digest_failed(error));
    }
    Ok(if !presented {
        Verdict::Pass
    } else if std::hint::black_box(every) != 0 {
        Verdict::Identity
    } else {
        Verdict::Reject
    })
}

/// Hash `token` with SHA-256 and constant-time compare against every configured digest without short-circuiting.
pub(crate) fn token_matches(
    h: &impl HostExt,
    token: &[u8],
    configured: &Digests,
) -> Result<bool, CryptoErr> {
    let mut digest = Digest::empty();
    h.digest_into(Hash::Sha256, token, &mut digest)?;
    Ok(configured.matches_any(|entry| digest.ct_eq(entry)))
}

impl Digests {
    /// Calls the predicate once per digest in configured order, including after a match.
    pub(crate) fn matches_any(&self, mut matches: impl FnMut(&Sha256) -> bool) -> bool {
        let mut any = 0u8;
        for entry in self.as_slice() {
            any |= std::hint::black_box(u8::from(matches(entry)));
        }
        std::hint::black_box(any) != 0
    }
}

pub(crate) fn verify<'w>(
    digests: &Digests,
    cx: Ctx<'_>,
    req: &Request<'_>,
    v: Admit<'w, Now<'_>>,
) -> Result<Answer<'w>, Fail> {
    let h = cx.services();
    let bearers = req
        .headers()
        .filter(|line| line.name.eq_ignore_ascii_case(AUTHORIZATION_HEADER))
        .filter_map(|line| {
            bearer_line(line.value).unwrap_or_else(|absent| {
                cold::absent(h, absent);
                None
            })
        });
    match judge(bearers, |token| token_matches(h, token, digests))? {
        Verdict::Pass => Err(Deny::NotMine.into()),
        // Neither the token nor the digest is logged.
        Verdict::Reject => Err(cold::mismatch(h)),
        Verdict::Identity => {
            let mut id = v.allow(ADMIN_TOKENS_PRINCIPAL_ID)?;
            id.cache_s(0)?;
            Ok(id.done())
        }
    }
}
