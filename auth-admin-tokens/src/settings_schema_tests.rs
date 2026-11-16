// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The describe-time schema and the settings reader agree on representative settings: every canonical
//! object the schema accepts the reader takes, and every one it refuses the reader refuses; the
//! earlier shapes the schema admits are the ones `migrate` classifies.

use super::*;
use serde_json::{json, Value};

fn validator() -> jsonschema::Validator {
    let schema: Value = serde_json::from_str(SETTINGS_SCHEMA).expect("schema JSON");
    jsonschema::validator_for(&schema).expect("valid settings schema")
}

#[test]
fn the_schema_and_the_reader_agree_on_the_canonical_object() {
    let validator = validator();
    let digest = "a".repeat(64);
    for (settings, accepted) in [
        (json!({"sha256": digest}), true),
        (json!({"sha256": "0123456789abcdef".repeat(4)}), true),
        (json!({"sha256": "A".repeat(64)}), false),
        (json!({"sha256": format!(" {digest}")}), false),
        (json!({"sha256": format!("{digest}\n")}), false),
        (json!({"sha256": ""}), false),
        (json!({"sha256": "a".repeat(63)}), false),
        (json!({"sha256": "a".repeat(65)}), false),
        (json!({"sha256": "g".repeat(64)}), false),
        (json!({"sha256": EMPTY_TOKEN_SHA256}), false),
        (json!({"sha256": digest, "extra": 1}), false),
        (json!({"sha256": 1}), false),
        (json!({"sha256": null}), false),
    ] {
        assert_eq!(
            validator.is_valid(&settings),
            accepted,
            "schema: {settings}"
        );
        let bytes = serde_json::to_vec(&settings).expect("settings JSON");
        let read = matches!(canonical_digest(&bytes), Ok(Some(_)));
        assert_eq!(read, accepted, "reader: {settings}");
    }
}

#[test]
fn the_schema_admits_the_earlier_shapes_migrate_reads() {
    let validator = validator();
    let digest = "a".repeat(64);
    for (settings, accepted) in [
        (json!(digest), true),
        (json!(format!(" {}\n", digest.to_ascii_uppercase())), true),
        (json!({"token": "operator-token"}), true),
        (json!({"token": ""}), false),
        (json!({"token": {"env": "X"}}), false),
        (json!({"token": "a", "sha256": digest}), false),
        (json!(""), false),
        (json!("not-a-digest"), false),
        (json!({}), false),
        (json!([digest]), false),
        (Value::Null, false),
    ] {
        assert_eq!(
            validator.is_valid(&settings),
            accepted,
            "schema: {settings}"
        );
        let bytes = serde_json::to_vec(&settings).expect("settings JSON");
        if accepted {
            assert!(migrate::classify(&bytes).is_ok(), "classify: {settings}");
        }
    }
}
