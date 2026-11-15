// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! One-off conversion of the settings shapes this plugin took before the `{sha256}` object. The
//! plugin migrates its own settings (ARC-5): core never knows these shapes. Runtime reading stays
//! strict: [`crate::digest_of`] takes the object and nothing else.
//!
//! The shapes handled:
//! - the bare digest string, the 64-hex JSON string this plugin took before the object;
//! - a 1.5 `token` given as a literal string, replaced by its SHA-256 digest (the literal is never
//!   reported);
//! - a 1.5 `token` given as a secret reference (`{env: ..}`, `{file: ..}`), which this plugin
//!   cannot resolve without an instance and so asks for review.

use busbar_contract::abi::sdk::migrate::{Migrate, MigrateNeed, Migrated};
use serde_json::{json, Value};

/// The admin-tokens-owned migration entry, called with no live instance.
pub(crate) struct AdminTokensMigration;

impl Migrate for AdminTokensMigration {
    type Kind = busbar_contract::plugin::markers::AuthKind;
    fn migrate(settings: Value, _from: &str) -> Migrated {
        match &settings {
            Value::Null => Migrated::unchanged(settings),
            Value::String(text) => from_digest_string(text, settings.clone()),
            Value::Object(members) if members.len() == 1 => {
                if let Some(Value::String(digest)) = members.get("sha256") {
                    if crate::is_digest(digest) {
                        return Migrated::unchanged(settings);
                    }
                }
                match members.get("token") {
                    Some(Value::String(token)) if !token.is_empty() => Migrated::new(
                        json!({ "sha256": busbar_contract::sha256_hex(token.as_bytes()) }),
                        vec![
                            "settings.token: the literal admin token was replaced by its SHA-256 \
                             digest at settings.sha256"
                                .into(),
                        ],
                        Vec::new(),
                    ),
                    Some(Value::Object(_)) => review(
                        settings,
                        &["token"],
                        "the admin token is a secret reference this plugin cannot resolve while \
                         migrating: set settings.sha256 to the SHA-256 digest of the token",
                    ),
                    _ => review(settings, &[], NOT_RECOGNIZED),
                }
            }
            _ => review(settings, &[], NOT_RECOGNIZED),
        }
    }
}

/// The review reason for settings in no shape this plugin knows.
const NOT_RECOGNIZED: &str = "settings are in no shape this plugin knows: set them to the object \
                              {\"sha256\": \"<64 lowercase hex characters>\"}";

/// `text` as the bare digest string this plugin took: surrounding whitespace and either case were
/// accepted, so both are normalized into the lower-case object value.
fn from_digest_string(text: &str, original: Value) -> Migrated {
    let digest = text.trim().to_ascii_lowercase();
    if crate::is_digest(&digest) && digest != crate::EMPTY_TOKEN_SHA256 {
        return Migrated::new(
            json!({ "sha256": digest }),
            vec![
                "settings: the bare digest string is now the object {\"sha256\": \"<digest>\"}"
                    .into(),
            ],
            Vec::new(),
        );
    }
    review(original, &[], NOT_RECOGNIZED)
}

/// `settings` unchanged, with a review need at `path` and a reason that holds no value.
fn review(settings: Value, path: &[&str], reason: &str) -> Migrated {
    Migrated::new(
        settings,
        Vec::new(),
        vec![MigrateNeed::Review {
            path: path.iter().map(|part| (*part).to_owned()).collect(),
            reason: reason.to_owned(),
        }],
    )
}
