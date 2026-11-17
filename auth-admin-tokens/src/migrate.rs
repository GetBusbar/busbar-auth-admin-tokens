// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The settings shapes this plugin took before the `{sha256}` object. The plugin migrates its own
//! settings (ARC-5): core never knows these shapes. There is no `migrate` method or entry (round 31):
//! [`convert`] is called from `open` and `check` ([`crate::read`]) on every load path, keyed on the
//! settings' own shape (a canonical object never reaches here), and `open` hands the canonical object
//! back through `Open::settled`. Runtime reading stays strict: [`crate::canonical_digest`] takes the
//! object and nothing else. The plugin holds no data, so it has no data marker to refuse as newer.
//!
//! The shapes handled:
//! - the bare digest string, the 64-hex JSON string this plugin took before the object (surrounding
//!   whitespace and either case were accepted, so both are normalized);
//! - a 1.5 `token`: a literal string, replaced by its SHA-256 digest (the literal is never logged).
//!   A 1.5 `token` given as a secret reference (`{env: ..}`, `{file: ..}`) arrives here resolved to
//!   its plain string (the plugin declares `/token` as a `D_REF_PATH`), so it is the same case; an
//!   unresolved reference object is refused by `open` and accepted by `check`.

use busbar_plugin_abi::fail::Fail;
use busbar_plugin_abi::host::{level, Hash, Host, HostExt};
use sonic_rs::{JsonContainerTrait, JsonValueTrait, Value};

use crate::{
    config_refusal, digest_bytes, digest_hex, is_digest, Settings, Sha256, EMPTY_TOKEN_SHA256,
    SETTINGS_SHAPE,
};

/// The refusal of a `token` that is an unresolved secret reference: `open` receives it resolved, so
/// seeing the object means no reference resolved.
pub(crate) const TOKEN_REFERENCE: &str = "settings.token: the admin token is a secret reference \
                               that did not resolve: set settings.sha256 to the SHA-256 digest of \
                               the token";

/// The refusal of an empty (or non-string) `token`.
pub(crate) const TOKEN_EMPTY: &str =
    "settings.token: a blank admin token is refused (the value is not echoed)";

/// The refusal of a bare string that is not a digest.
pub(crate) const BARE_NOT_A_DIGEST: &str = "settings: a bare string must be the admin token's \
                               SHA-256 digest as 64 hex characters; set the object {\"sha256\": \
                               \"<digest>\"} (the value is not echoed)";

/// An earlier settings shape, read and not yet hashed.
#[derive(PartialEq, Eq)]
pub(crate) enum Older {
    /// The bare digest string, already normalized to its lower-case digest.
    Digest(Sha256),
    /// A 1.5 `token`: the literal (or resolved) token, to be hashed.
    Literal(String),
    /// A 1.5 `token` that is still a reference object.
    Reference,
}

impl std::fmt::Debug for Older {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Digest(_) => "Digest([REDACTED])",
            Self::Literal(_) => "Literal([REDACTED])",
            Self::Reference => "Reference",
        })
    }
}

/// Classify `settings` as an earlier shape.
///
/// # Errors
/// `R_CONFIG` (never echoing the value) for settings in no shape this plugin knows.
pub(crate) fn classify(settings: &[u8]) -> Result<Older, Fail> {
    let value: Value =
        sonic_rs::from_slice(settings).map_err(|_| config_refusal(SETTINGS_SHAPE))?;
    if let Some(text) = value.as_str() {
        let digest = text.trim().to_ascii_lowercase();
        return if is_digest(&digest) && digest != EMPTY_TOKEN_SHA256 {
            Ok(Older::Digest(digest_bytes(&digest)))
        } else {
            Err(config_refusal(BARE_NOT_A_DIGEST))
        };
    }
    let Some(members) = value.as_object() else {
        return Err(config_refusal(SETTINGS_SHAPE));
    };
    let (1, Some(token)) = (members.len(), value.get("token")) else {
        return Err(config_refusal(SETTINGS_SHAPE));
    };
    if token.is_object() {
        return Ok(Older::Reference);
    }
    match token.as_str() {
        Some(literal) if !literal.is_empty() => Ok(Older::Literal(literal.to_owned())),
        _ => Err(config_refusal(TOKEN_EMPTY)),
    }
}

/// `settings` in an earlier shape as the settings `open` serves, plus the canonical object to hand
/// back. `opening` is false for `check`: nothing is logged and an unresolved reference passes.
///
/// # Errors
/// `R_CONFIG` for a shape no earlier release took, or an unresolved reference when opening.
pub(crate) fn convert(h: &Host, settings: &[u8], opening: bool) -> Result<Settings, Fail> {
    let (digest, report) = match classify(settings)? {
        Older::Digest(digest) => (
            digest,
            "settings: the bare digest string is now the object {\"sha256\": \"<digest>\"}",
        ),
        Older::Literal(token) => {
            let hashed = h
                .digest(Hash::Sha256, token.as_bytes())
                .map_err(Fail::from)?;
            let mut digest = [0u8; 32];
            digest.copy_from_slice(hashed.as_slice());
            (
                digest,
                "settings.token: the literal admin token was replaced by its SHA-256 digest at \
                 settings.sha256",
            )
        }
        Older::Reference if opening => return Err(config_refusal(TOKEN_REFERENCE)),
        Older::Reference => {
            return Ok(Settings {
                digest: [0; 32],
                canonical: None,
            })
        }
    };
    if opening {
        h.log(level::INFO, report);
    }
    Ok(Settings {
        canonical: Some(format!("{{\"sha256\":\"{}\"}}", digest_hex(&digest))),
        digest,
    })
}
