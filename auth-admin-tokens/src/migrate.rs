// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The settings shapes this plugin took before the `{sha256}` object. The plugin migrates its own
//! settings (ARC-5): core never knows these shapes. There is no `migrate` method or entry (round 31):
//! `open` calls [`convert`] and `check` calls [`classify`] (a DRY_RUN judges the shape and hashes
//! nothing), keyed on the settings' own shape (a canonical object never reaches here), and `open`
//! hands the canonical object back through `Open::settled`. [`crate::canonical_digests`] reads only
//! the canonical object. The plugin holds no data, so it has no data marker to refuse as newer.
//!
//! The shapes handled:
//! - the bare digest string, the 64-hex JSON string this plugin took before the object (surrounding
//!   whitespace and either case were accepted, so both are normalized);
//! - a 1.5 `token`: a literal string, replaced by its SHA-256 digest (the literal is never logged).
//!   A literal starting with a space or holding a byte outside header text cannot be presented.
//!   A 1.5 `token` given as a secret reference (`{env: ..}`, `{file: ..}`) arrives here resolved to
//!   its plain string (the plugin declares `/token` as a `D_REF_PATH`), so it is the same case; an
//!   unresolved reference object is refused by `open` and accepted by `check`.

use busbar_plugin_sdk::host::{level, Digest, Hash, HostExt};
use busbar_plugin_sdk::secure::SecureVec;
use busbar_plugin_sdk::typed::Fail;
use serde::de::{self, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer};
use sonic_rs::{BorrowedRaw, JsonType};

use crate::{
    config_refusal, digest_bytes, AdminTokens, Sha256, DIGEST_HEX_LEN, EMPTY_TOKEN_SHA256,
    SETTINGS_SHAPE,
};

/// The refusal of a `token` that is an unresolved secret reference: `open` receives it resolved, so
/// seeing the object means no reference resolved.
pub(crate) const TOKEN_REFERENCE: &str = "settings.token: the admin token is a secret reference \
                               that did not resolve: set settings.sha256 to the SHA-256 digest of \
                               the token";

/// The refusal of an empty, whitespace-only, or non-string `token`. 1.5.5 refused a token that
/// trimmed to empty on boot and reload.
pub(crate) const TOKEN_EMPTY: &str = "settings.token: the admin token must be a nonempty string \
                                     with at least one non-whitespace character";

/// A leading ASCII space would be consumed as part of the Bearer separator.
pub(crate) const TOKEN_LEADING_SPACE: &str =
    "settings.token: the admin token cannot start with an ASCII space: rotate it and set \
     settings.sha256 to the new token's digest";

/// The refusal of a `token` literal holding a byte an `Authorization` header cannot carry (only tab
/// and visible ASCII or space are header text), so no request could ever present it.
pub(crate) const TOKEN_NOT_HEADER_TEXT: &str = "settings.token: the admin token must be printable \
                                     ASCII (space and tab allowed) to be sent as a Bearer token: \
                                     rotate it and set settings.sha256 to the new token's digest";

/// The refusal of a malformed bare digest or the bare digest of the empty token.
pub(crate) const BARE_NOT_A_DIGEST: &str = "settings: a bare string must be the admin token's \
                               SHA-256 digest as 64 hex characters, excluding the digest of the \
                               empty token. Set {\"sha256\": \"<digest>\"} with a valid lowercase digest";

/// An earlier settings shape, read and not yet hashed.
pub(crate) enum Older {
    /// The bare digest string, already normalized to its lower-case digest.
    Digest(Sha256),
    /// A 1.5 `token`: the literal (or resolved) token, to be hashed.
    Literal(SecureVec),
    /// A 1.5 `token` that is still a reference object.
    Reference,
}

// Shape projection only: the shared native gate has already validated the whole document,
// including every unselected member's numeric/depth/Unicode semantics. Count actual members
// and retain the first decoded-key match, including a first null or wrong-shaped value.
enum EarlierShape<'a> {
    Bare(&'a str),
    Object {
        members: usize,
        token: Option<BorrowedRaw<'a>>,
    },
    Other,
}

impl<'de> Deserialize<'de> for EarlierShape<'de> {
    fn deserialize<D: Deserializer<'de>>(decoder: D) -> Result<Self, D::Error> {
        struct ShapeVisitor;
        impl<'de> Visitor<'de> for ShapeVisitor {
            type Value = EarlierShape<'de>;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("earlier admin token settings")
            }

            fn visit_borrowed_str<E: de::Error>(self, text: &'de str) -> Result<Self::Value, E> {
                Ok(EarlierShape::Bare(text))
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut members = 0;
                let mut token = None;
                while let Some(key) = map.next_key::<&str>()? {
                    members += 1;
                    if key == "token" && token.is_none() {
                        token = Some(map.next_value::<BorrowedRaw<'de>>()?);
                    } else {
                        map.next_value::<IgnoredAny>()?;
                    }
                }
                Ok(EarlierShape::Object { members, token })
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(EarlierShape::Other)
            }

            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(EarlierShape::Other)
            }

            fn visit_bool<E: de::Error>(self, _: bool) -> Result<Self::Value, E> {
                Ok(EarlierShape::Other)
            }

            fn visit_i64<E: de::Error>(self, _: i64) -> Result<Self::Value, E> {
                Ok(EarlierShape::Other)
            }

            fn visit_u64<E: de::Error>(self, _: u64) -> Result<Self::Value, E> {
                Ok(EarlierShape::Other)
            }

            fn visit_f64<E: de::Error>(self, _: f64) -> Result<Self::Value, E> {
                Ok(EarlierShape::Other)
            }
        }
        decoder.deserialize_any(ShapeVisitor)
    }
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

/// Classify `settings` as an earlier shape. Every exit wipes the stack the reads below it used.
///
/// # Errors
/// `R_CONFIG` (never echoing the value) for settings in no shape this plugin knows.
pub(crate) fn classify(settings: &[u8]) -> Result<Older, Fail> {
    let classified = read_shape(settings);
    wipe_stack(STACK_WIPE_FRAMES);
    classified
}

/// How many 4 KiB frames [`wipe_stack`] zeroes below [`classify`]: sonic-rs's SIMD reader spills 16- to
/// 64-byte pieces of the document (the token among them) into its own frames and nothing clears a frame when
/// it returns. The engine measured that residue within 36 KiB of the caller for a flat document in an
/// unoptimised build and wipes 64 KiB plus 6 KiB per nesting level for its own secret JSON reads (busbar
/// b36942cb2e, 6cb02d9a55); a settings document here is at most two levels deep, so 76 KiB.
const STACK_WIPE_FRAMES: usize = 19;

/// Zero `frames` frames of 4 KiB, one below the other, below the caller. Each frame is observed after the
/// inner call, so none is elided or reused before it is written.
#[inline(never)]
fn wipe_stack(frames: usize) {
    let frame = [0_u8; 4096];
    std::hint::black_box(&frame);
    if frames > 1 {
        wipe_stack(frames - 1);
    }
    std::hint::black_box(&frame);
}

/// [`classify`]'s reads, before the stack is wiped.
fn read_shape(settings: &[u8]) -> Result<Older, Fail> {
    // Preserve the native parser's size refusal before allocating its guarded scratch.
    if settings.len() > u32::MAX as usize {
        return Err(config_refusal(SETTINGS_SHAPE));
    }
    let mut decoded = SecureVec::zeroed(settings.len());
    let shape: EarlierShape<'_> = sonic_rs::from_slice_borrowed_native(settings, &mut decoded)
        .map_err(|_| config_refusal(SETTINGS_SHAPE))?;
    let token = match shape {
        EarlierShape::Bare(text) => {
            let text = text.trim();
            if text.len() != DIGEST_HEX_LEN
                || !text.bytes().all(|b| b.is_ascii_hexdigit())
                || text.eq_ignore_ascii_case(EMPTY_TOKEN_SHA256)
            {
                return Err(config_refusal(BARE_NOT_A_DIGEST));
            }
            return Ok(Older::Digest(digest_bytes(text)));
        }
        EarlierShape::Object {
            members: 1,
            token: Some(token),
        } => token,
        _ => return Err(config_refusal(SETTINGS_SHAPE)),
    };
    match token.kind() {
        JsonType::Object => {
            let empty_object = token
                .as_json()
                .trim()
                .strip_prefix('{')
                .and_then(|s| s.strip_suffix('}'))
                .is_some_and(|s| s.trim().is_empty());
            if empty_object {
                return Err(config_refusal(TOKEN_EMPTY));
            }
            return Ok(Older::Reference);
        }
        JsonType::String => {}
        _ => return Err(config_refusal(TOKEN_EMPTY)),
    }
    let raw = token.as_json().as_bytes();
    let mut selected = SecureVec::zeroed(raw.len());
    let literal: &str = sonic_rs::from_slice_borrowed(raw, &mut selected)
        .map_err(|_| config_refusal(SETTINGS_SHAPE))?;
    // Keep the blank-token diagnostic and hash every byte of a usable literal.
    if literal.trim().is_empty() {
        Err(config_refusal(TOKEN_EMPTY))
    } else if literal.starts_with(' ') {
        Err(config_refusal(TOKEN_LEADING_SPACE))
    } else if crate::verify::header_text(literal.as_bytes()).is_none() {
        Err(config_refusal(TOKEN_NOT_HEADER_TEXT))
    } else {
        Ok(Older::Literal(SecureVec::from(literal.as_bytes())))
    }
}

/// `settings` in an earlier shape as the instance `open` serves, marked converted so `settled` hands
/// the canonical object back. The conversion is reported in the log.
///
/// # Errors
/// `R_CONFIG` for a shape no earlier release took, or a reference that did not resolve.
pub(crate) fn convert(h: &impl HostExt, settings: &[u8]) -> Result<AdminTokens, Fail> {
    let (digest, report) = match classify(settings)? {
        Older::Digest(digest) => (
            digest,
            "settings: the bare digest string is now the object {\"sha256\": \"<digest>\"}",
        ),
        Older::Literal(token) => {
            let mut hashed = Digest::empty();
            h.digest_into(Hash::Sha256, token.as_slice(), &mut hashed)?;
            let mut digest = Sha256::default();
            digest.copy_from_slice(hashed.as_slice());
            (
                digest,
                "settings.token: the literal admin token was replaced by its SHA-256 digest at \
                 settings.sha256",
            )
        }
        Older::Reference => return Err(config_refusal(TOKEN_REFERENCE)),
    };
    h.log(level::INFO, report);
    Ok(AdminTokens {
        digests: crate::Digests::one(digest),
        converted: true,
    })
}
