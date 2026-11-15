// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Boot-time migration of legacy admin-token shapes (bare 64-hex digest string and `{"token": ...}`)
//! into canonical `{"sha256": ...}` returned via `Open::settled`.

use busbar_plugin_sdk::host::{level, Digest, Hash, HostExt};
use busbar_plugin_sdk::json::{BorrowedRaw, JsonType};
use busbar_plugin_sdk::secure::SecureVec;
use busbar_plugin_sdk::typed::Fail;
use serde::de::{self, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer};

use crate::{
    config_refusal, digest_bytes, AdminTokens, Sha256, DIGEST_HEX_LEN, EMPTY_TOKEN_SHA256,
    SETTINGS_SHAPE,
};

pub(crate) const TOKEN_REFERENCE: &str = "settings.token: the admin token is a secret reference \
                               that did not resolve: set settings.sha256 to the SHA-256 digest of \
                               the token";

pub(crate) const TOKEN_EMPTY: &str = "settings.token: the admin token must be a nonempty string \
                                     with at least one non-whitespace character";

/// A leading ASCII space would be consumed as part of the Bearer separator.
pub(crate) const TOKEN_LEADING_SPACE: &str =
    "settings.token: the admin token cannot start with an ASCII space: rotate it and set \
     settings.sha256 to the new token's digest";

/// Trailing ASCII space or tab is stripped by HTTP/1.1 header parsers (RFC 9110 OWS).
pub(crate) const TOKEN_TRAILING_SPACE: &str =
    "settings.token: the admin token cannot end with an ASCII space or tab: rotate it and set \
     settings.sha256 to the new token's digest";

pub(crate) const TOKEN_NOT_HEADER_TEXT: &str = "settings.token: the admin token must be printable \
                                     ASCII (space and tab allowed) to be sent as a Bearer token: \
                                     rotate it and set settings.sha256 to the new token's digest";

pub(crate) const BARE_NOT_A_DIGEST: &str = "settings: a bare string must be the admin token's \
                               SHA-256 digest as 64 hex characters, excluding the digest of the \
                               empty token. Set {\"sha256\": \"<digest>\"} with a valid lowercase digest";

pub(crate) enum Older {
    Digest(Sha256),
    Literal(SecureVec),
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

/// Classify a legacy settings shape and scrub parser stack residue on every exit.
pub(crate) fn classify(settings: &[u8]) -> Result<Older, Fail> {
    let classified = read_shape(settings);
    wipe_stack(STACK_WIPE_FRAMES);
    classified
}

/// 76 KiB (19 x 4 KiB) stack scrub clearing JSON parser spills for <=2-level settings JSON.
const STACK_WIPE_FRAMES: usize = 19;

/// Zero `frames` consecutive 4 KiB stack frames; `black_box` after recursion prevents frame reuse/elision.
#[inline(never)]
fn wipe_stack(frames: usize) {
    let frame = [0_u8; 4096];
    std::hint::black_box(&frame);
    if frames > 1 {
        wipe_stack(frames - 1);
    }
    std::hint::black_box(&frame);
}

#[inline(never)]
fn read_shape(settings: &[u8]) -> Result<Older, Fail> {
    // Preserve the native parser's size refusal before allocating its guarded scratch.
    if settings.len() > u32::MAX as usize {
        return Err(config_refusal(SETTINGS_SHAPE));
    }
    let mut decoded = SecureVec::zeroed(settings.len());
    let shape: EarlierShape<'_> =
        busbar_plugin_sdk::json::from_slice_borrowed_native(settings, &mut decoded)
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
    let literal: &str = busbar_plugin_sdk::json::from_slice_borrowed(raw, &mut selected)
        .map_err(|_| config_refusal(SETTINGS_SHAPE))?;
    // Keep the blank-token diagnostic and hash every byte of a usable literal.
    if literal.trim().is_empty() {
        Err(config_refusal(TOKEN_EMPTY))
    } else if literal.starts_with(' ') {
        Err(config_refusal(TOKEN_LEADING_SPACE))
    } else if literal.ends_with([' ', '\t']) {
        Err(config_refusal(TOKEN_TRAILING_SPACE))
    } else if crate::verify::header_text(literal.as_bytes()).is_none() {
        Err(config_refusal(TOKEN_NOT_HEADER_TEXT))
    } else {
        Ok(Older::Literal(SecureVec::from(literal.as_bytes())))
    }
}

pub(crate) fn convert(h: &impl HostExt, settings: &[u8]) -> Result<AdminTokens, Fail> {
    let (digest, report) = match classify(settings)? {
        Older::Digest(digest) => (
            digest,
            "settings: the bare digest string is now the object {\"sha256\": \"<digest>\"}",
        ),
        Older::Literal(token) => {
            let mut hashed = Digest::empty();
            h.digest_into(Hash::Sha256, token.as_slice(), &mut hashed)
                .map_err(crate::cold::migration_digest_failed)?;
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
