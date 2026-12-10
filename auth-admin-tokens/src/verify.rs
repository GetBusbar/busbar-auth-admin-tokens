// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The per-call path of `verify`, under the request-path marker: the Bearer off each `authorization`
//! line, the fold over every presented copy, the digest compare. The settings reader stays in the crate
//! root, outside the marker.

use busbar_plugin_sdk::host::{CryptoErr, Digest, Hash, HostExt};
use busbar_plugin_sdk::typed::auth::{Answer, Deny, Now, Request, Verdict as Admit};
use busbar_plugin_sdk::typed::{Ctx, Fail};

use crate::cold::{self, NOT_TEXT, NO_TOKEN};

use crate::{Digests, Sha256, ADMIN_TOKENS_PRINCIPAL_ID, AUTHORIZATION_HEADER, BEARER_SCHEME};

/// A field value as header text (as `HeaderValue::to_str`): visible ASCII, space or tab; any other
/// byte makes the value no text at all.
pub(crate) fn header_text(value: &[u8]) -> Option<&[u8]> {
    value
        .iter()
        .all(|&b| b == b'\t' || (0x20..0x7f).contains(&b))
        .then_some(value)
}

/// The Bearer token off one `authorization` line: the scheme matched case-insensitively, then the
/// scheme's separator, one or more ASCII spaces (RFC 6750 §2.1), consumed as a run; every token byte
/// after it is preserved. A tab is not a separator, and a leading space leaves the scheme empty.
/// `Ok(None)` is another scheme, a silent absence. `Err` is a line read as absent that says why in
/// the log: a value that is not header text, or a Bearer with no token. A token of only spaces and
/// tabs (the only whitespace header text holds) is blank: no token, never compared.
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

/// What the fold decides.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Verdict {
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

/// Whether `token` is one of the configured admin tokens: its SHA-256 digest (through the host's
/// crypto), hashed once and compared in constant time with every configured digest, with no short
/// circuit, so the work depends only on how many digests are configured. Returns the host error if
/// the digest could not be computed.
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

/// Every presented `authorization` line (for its Bearer) put to the fold in one call: a Bearer sent on
/// more than one line matches only if every copy does. `Auth::verify` delegates here.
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
