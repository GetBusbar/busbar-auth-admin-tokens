// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The describe-time schema and the settings reader agree on representative settings: every canonical
//! object the schema accepts the reader takes, and every one it refuses the reader refuses; the
//! earlier shapes the schema admits are the ones `migrate` classifies.

use super::*;
use sonic_rs::json;

/// Read `bytes` with sonic-rs into the validator's own document type (DEP-3: this crate names no
/// other JSON crate; the type is inferred at the call). The plain sonic-rs deserializer is used,
/// not `sonic_rs::from_str`: with sonic-rs's `arbitrary_precision` feature on, `from_str` hands a
/// foreign visitor each number as a private one-entry map, which the validator's document type
/// takes for an object, so `maxItems: 8` would no longer be an integer.
fn read_document<'de, T: serde::Deserialize<'de>>(bytes: &'de [u8]) -> T {
    let mut reader = sonic_rs::Deserializer::from_slice(bytes);
    T::deserialize(&mut reader).expect("JSON document")
}

/// The embedded schema's validator.
fn validator() -> jsonschema::Validator {
    let schema = read_document(SETTINGS_SCHEMA.as_bytes());
    jsonschema::validator_for(&schema).expect("valid settings schema")
}

/// Whether the schema accepts `bytes`, read with sonic-rs into the validator's document type.
fn schema_accepts(validator: &jsonschema::Validator, bytes: &[u8]) -> bool {
    let instance = read_document(bytes);
    validator.is_valid(&instance)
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
        let bytes = sonic_rs::to_vec(&settings).expect("settings JSON");
        assert_eq!(
            schema_accepts(&validator, &bytes),
            accepted,
            "schema: {settings}"
        );
        let read = matches!(canonical_digests(&bytes), Ok(Some(_)));
        assert_eq!(read, accepted, "reader: {settings}");
    }
}

/// The canonical object spelled with JSON escapes in its key or digest is one the schema and the
/// reader both take, or both refuse, exactly as its unescaped spelling.
#[test]
fn the_schema_and_the_reader_agree_on_escaped_spellings() {
    let validator = validator();
    let tail = "a".repeat(63);
    for (settings, accepted) in [
        (format!(r#"{{"sha\u0032\u0035\u0036":"a{tail}"}}"#), true),
        (format!(r#"{{"sha256":"\u0061{tail}"}}"#), true),
        (format!(r#"{{"sha256":["\u0061{tail}","b{tail}"]}}"#), true),
        (format!(r#"{{"sha256":"\u0041{tail}"}}"#), false),
        (format!(r#"{{"sha256":["a{tail}","\u0061{tail}"]}}"#), false),
        (format!(r#"{{"sha256x":"a{tail}"}}"#), false),
    ] {
        assert_eq!(
            schema_accepts(&validator, settings.as_bytes()),
            accepted,
            "schema: {settings}"
        );
        let read = matches!(canonical_digests(settings.as_bytes()), Ok(Some(_)));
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
        (json!(null), false),
    ] {
        let bytes = sonic_rs::to_vec(&settings).expect("settings JSON");
        assert_eq!(
            schema_accepts(&validator, &bytes),
            accepted,
            "schema: {settings}"
        );
        if accepted {
            assert!(migrate::classify(&bytes).is_ok(), "classify: {settings}");
        }
    }
}

/// A 1.5 `token` that trims to empty (Rust's Unicode whitespace) or holds a byte that is not header
/// text is refused by both the schema and `classify`; a header-text token with a visible character is
/// admitted by both, its spaces and tabs kept.
#[test]
fn the_schema_and_classify_agree_on_blank_legacy_tokens() {
    let validator = validator();
    for (token, accepted) in [
        (" ", false),
        ("   ", false),
        ("\t\n\r", false),
        ("\u{b}\u{c}", false),
        ("\u{85}\u{a0}\u{1680}", false),
        ("\u{2000}\u{200a}\u{2028}\u{2029}", false),
        ("\u{202f}\u{205f}\u{3000}", false),
        (" x ", true),
        ("\tx", true),
        ("~!\"\\", true),
        ("\u{feff}", false),
        ("\u{200b}", false),
        ("x\n", false),
        ("x\r", false),
        ("x\u{0}", false),
        ("x\u{7f}", false),
        ("x\u{e9}", false),
        ("operator-token", true),
    ] {
        let bytes = sonic_rs::to_vec(&json!({ "token": token })).expect("settings JSON");
        assert_eq!(
            schema_accepts(&validator, &bytes),
            accepted,
            "schema: {token:?}"
        );
        assert_eq!(
            migrate::classify(&bytes).is_ok(),
            accepted,
            "classify: {token:?}"
        );
    }
}

/// A bare digest is padded only with what `str::trim` strips (Rust's Unicode whitespace): the schema's
/// explicit class agrees with `classify` where ECMAScript `\s` would not (U+0085, U+FEFF).
#[test]
fn the_schema_and_classify_agree_on_bare_digest_padding() {
    let validator = validator();
    let digest = "a".repeat(DIGEST_HEX_LEN);
    for (pad, accepted) in [
        (" \t\n\r\u{b}\u{c}", true),
        ("\u{85}", true),
        ("\u{a0}\u{1680}\u{2000}\u{200a}", true),
        ("\u{2028}\u{2029}\u{202f}\u{205f}\u{3000}", true),
        ("\u{feff}", false),
        ("\u{200b}", false),
        ("\u{180e}", false),
    ] {
        let bytes = sonic_rs::to_vec(&format!("{pad}{digest}{pad}")).expect("settings JSON");
        assert_eq!(
            schema_accepts(&validator, &bytes),
            accepted,
            "schema: {pad:?}"
        );
        assert_eq!(
            migrate::classify(&bytes).is_ok(),
            accepted,
            "classify: {pad:?}"
        );
    }
}

#[test]
fn admin_schema_refuses_empty_legacy_digest() {
    let validator = validator();
    let (first_half, second_half) = EMPTY_TOKEN_SHA256.split_at(DIGEST_HEX_LEN / 2);
    let neighbor = format!("{}4", &EMPTY_TOKEN_SHA256[..DIGEST_HEX_LEN - 1]);
    for (label, digest, accepted) in [
        ("ordinary digest", "a".repeat(DIGEST_HEX_LEN), true),
        (
            "padded one-nibble neighbor",
            format!(" {}\n", neighbor.to_ascii_uppercase()),
            true,
        ),
        (
            "lowercase empty digest",
            EMPTY_TOKEN_SHA256.to_owned(),
            false,
        ),
        (
            "padded mixed-case empty digest",
            format!(" \t{}{second_half}\r\n", first_half.to_ascii_uppercase()),
            false,
        ),
        (
            "padded uppercase empty digest",
            format!(" {}\n", EMPTY_TOKEN_SHA256.to_ascii_uppercase()),
            false,
        ),
    ] {
        let bytes = sonic_rs::to_vec(&digest).expect("settings JSON");
        assert_eq!(
            migrate::classify(&bytes).is_ok(),
            accepted,
            "classify: {label}"
        );
        assert_eq!(
            schema_accepts(&validator, &bytes),
            accepted,
            "schema: {label}"
        );
    }
}

/// r3.1 §6 (DES-admin-token-migrate-remaining r3 §3 MR-P item 1): `sha256` is one digest or a list
/// of 1 to 8 distinct digests, none the empty-token digest, and the reader agrees.
#[test]
fn the_schema_and_the_reader_agree_on_digest_lists() {
    let validator = validator();
    let one = "a".repeat(64);
    let two = "b".repeat(64);
    let eight: Vec<String> = (0..8).map(|i| format!("{i:x}").repeat(64)).collect();
    let nine: Vec<String> = (0..9).map(|i| format!("{i:x}").repeat(64)).collect();
    for (settings, accepted) in [
        (json!({"sha256": [one]}), true),
        (json!({"sha256": [one, two]}), true),
        (json!({"sha256": eight}), true),
        (json!({"sha256": nine}), false),
        (json!({"sha256": []}), false),
        (json!({"sha256": [one, one]}), false),
        (json!({"sha256": [one, EMPTY_TOKEN_SHA256]}), false),
        (json!({"sha256": [one, "A".repeat(64)]}), false),
        (json!({"sha256": [one, 1]}), false),
        (json!({"sha256": [[one]]}), false),
    ] {
        let bytes = sonic_rs::to_vec(&settings).expect("settings JSON");
        assert_eq!(
            schema_accepts(&validator, &bytes),
            accepted,
            "schema: {settings}"
        );
        let read = matches!(canonical_digests(&bytes), Ok(Some(_)));
        assert_eq!(read, accepted, "reader: {settings}");
    }
}
