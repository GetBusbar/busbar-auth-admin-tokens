// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Unit tests for legacy settings shape classification and secret-free refusals.

use crate::cold::migration_digest_failed;
use crate::migrate::{
    classify, Older, BARE_NOT_A_DIGEST, TOKEN_EMPTY, TOKEN_LEADING_SPACE, TOKEN_NOT_HEADER_TEXT,
    TOKEN_TRAILING_SPACE,
};
use crate::{digest_bytes, EMPTY_TOKEN_SHA256, SETTINGS_SHAPE};
use busbar_plugin_sdk::fail::{failed, refused};
use busbar_plugin_sdk::host::CryptoErr;
use busbar_plugin_sdk::types::Status;

const DIGEST: &str = "2bb80d537b1da3e38bd30361aa855686bde0eacd7162fef6a25fe97bf527a25b";
const SECRET: &str = "migration-literal-token-canary";

#[test]
fn the_bare_digest_string_is_an_older_shape_and_is_normalized() {
    let want = digest_bytes(DIGEST);
    for text in [
        format!("\"{DIGEST}\""),
        format!("\"{}\"", DIGEST.to_ascii_uppercase()),
        format!("\" \\t{}\\n\"", DIGEST.to_ascii_uppercase()),
    ] {
        let Older::Digest(actual) = classify(text.as_bytes()).unwrap() else {
            panic!("expected a digest");
        };
        assert_eq!(actual, want, "{text}");
    }
}

#[test]
fn a_literal_1_5_token_is_classified_and_never_shown() {
    let doc = format!("{{\"token\":\"{SECRET}\"}}");
    let Older::Literal(literal) = classify(doc.as_bytes()).unwrap() else {
        panic!("expected a literal");
    };
    assert_eq!(literal.as_slice(), SECRET.as_bytes());
    // A refusal never echoes the token: each refused document carries it.
    for refused in [
        format!("{{\"token\":\"{SECRET}\",\"extra\":1}}"),
        format!("{{\"extra\":1,\"token\":\"{SECRET}\"}}"),
        format!("[\"{SECRET}\"]"),
        format!("\"{SECRET}\""),
    ] {
        let refusal = classify(refused.as_bytes()).unwrap_err();
        assert!(!refusal.text().contains(SECRET), "{refused}");
    }
}

#[test]
fn migration_debug_does_not_disclose_the_token_or_its_digest() {
    let literal = classify(format!("{{\"token\":\"{SECRET}\"}}").as_bytes()).unwrap();
    assert_eq!(format!("{literal:?}"), "Literal([REDACTED])");

    let digest = classify(format!("\"{DIGEST}\"").as_bytes()).unwrap();
    assert_eq!(format!("{digest:?}"), "Digest([REDACTED])");
    assert_eq!(format!("{:?}", Older::Reference), "Reference");
}

#[test]
fn a_1_5_token_reference_that_did_not_resolve_is_a_reference() {
    for doc in [
        r#"{"token":{"env":"BUSBAR_ADMIN_TOKEN"}}"#,
        r#"{"token":{"file":"/run/secrets/admin"}}"#,
    ] {
        assert!(
            matches!(classify(doc.as_bytes()).unwrap(), Older::Reference),
            "{doc}"
        );
    }
}

#[test]
fn settings_that_are_no_known_shape_are_refused_with_a_named_text() {
    for (doc, text) in [
        ("\"not-a-digest\"", BARE_NOT_A_DIGEST),
        (
            "\"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\"",
            BARE_NOT_A_DIGEST,
        ),
        (r#"{"token":""}"#, TOKEN_EMPTY),
        (r#"{"token":7}"#, TOKEN_EMPTY),
        (r#"{"token":null}"#, TOKEN_EMPTY),
        (r#"{"token":{}}"#, TOKEN_EMPTY),
        (r#"{"token":{ }}"#, TOKEN_EMPTY),
        ("{\"token\":{\n\t}}", TOKEN_EMPTY),
        (r#"{"token":"a","extra":1}"#, SETTINGS_SHAPE),
        (r#"{"sha256":"not-a-digest"}"#, SETTINGS_SHAPE),
        ("[1]", SETTINGS_SHAPE),
        ("7", SETTINGS_SHAPE),
        ("null", SETTINGS_SHAPE),
        ("", SETTINGS_SHAPE),
    ] {
        let refusal = classify(doc.as_bytes()).unwrap_err();
        assert_eq!(refusal.code(), refused::R_CONFIG, "{doc}");
        assert_eq!(refusal.text(), text, "{doc}");
    }
}

#[test]
fn config_diagnostics_describe_supported_values() {
    let empty_digest = format!("\"{EMPTY_TOKEN_SHA256}\"");
    let refusal = classify(empty_digest.as_bytes()).unwrap_err();
    assert!(
        refusal.text().contains("empty token"),
        "the bare digest refusal should explain that the empty token is excluded"
    );

    let refusal = classify(br#"{"token":null}"#).unwrap_err();
    assert!(
        refusal
            .text()
            .contains("nonempty string with at least one non-whitespace character"),
        "the legacy token refusal should explain which string values are accepted"
    );

    let refusal = classify(b"null").unwrap_err();
    assert!(
        refusal.text().contains("1 to 8 distinct digests"),
        "the settings refusal should describe the accepted digest array"
    );
}

#[test]
fn a_whitespace_only_literal_token_is_refused_as_blank() {
    for doc in [
        r#"{"token":""}"#,
        r#"{"token":"   "}"#,
        r#"{"token":"\t"}"#,
        r#"{"token":"\n \t"}"#,
        r#"{"token":"\r\n"}"#,
        r#"{"token":"\u00a0\u2003\u3000"}"#,
        r#"{"token":[""]}"#,
        r#"{"token":["   "]}"#,
        r#"{"token":["\n \t"]}"#,
        r#"{"token":["a-usable-literal"]}"#,
    ] {
        let refusal = classify(doc.as_bytes()).unwrap_err();
        assert_eq!(refusal.code(), refused::R_CONFIG, "{doc}");
        assert_eq!(refusal.text(), TOKEN_EMPTY, "{doc}");
    }
}

#[test]
fn a_leading_separator_space_requires_rotation_without_echoing_the_literal() {
    for prefix in [" ", "  ", " \\t", "\\u0020"] {
        let doc = format!(r#"{{"token":"{prefix}{SECRET}"}}"#);
        let refusal = classify(doc.as_bytes()).unwrap_err();
        assert_eq!(refusal.code(), refused::R_CONFIG);
        assert_eq!(refusal.text(), TOKEN_LEADING_SPACE);
        assert!(refusal.text().contains("rotate"));
        assert!(!refusal.text().contains(SECRET));
    }
}

/// A usable literal keeps leading tabs and internal spaces.
#[test]
fn a_literal_token_with_content_is_still_accepted_unchanged() {
    for (doc, want) in [
        (format!("{{\"token\":\"{SECRET}\"}}"), SECRET.to_owned()),
        (
            format!("{{\"token\":\"\\t {SECRET}\"}}"),
            format!("\t {SECRET}"),
        ),
        (r#"{"token":"x y"}"#.to_owned(), "x y".to_owned()),
        (
            r#"{"token":"~!a\"b\\c"}"#.to_owned(),
            "~!a\"b\\c".to_owned(),
        ),
    ] {
        let Older::Literal(literal) = classify(doc.as_bytes()).unwrap() else {
            panic!("expected a literal: {doc}");
        };
        assert_eq!(literal.as_slice(), want.as_bytes(), "{doc}");
    }
}

#[test]
fn a_trailing_space_or_tab_requires_rotation_without_echoing_the_literal() {
    for suffix in [" ", "  ", "\\t", " \\t", "\\u0020", "\\u0009"] {
        let doc = format!(r#"{{"token":"{SECRET}{suffix}"}}"#);
        let refusal = classify(doc.as_bytes()).unwrap_err();
        assert_eq!(refusal.code(), refused::R_CONFIG);
        assert_eq!(refusal.text(), TOKEN_TRAILING_SPACE);
        assert!(refusal.text().contains("rotate"));
        assert!(!refusal.text().contains(SECRET));
    }
}

#[test]
fn migration_digest_failure_carries_an_operational_explanation() {
    for (err, code) in [
        (CryptoErr::Limit, failed::F_LIMIT),
        (CryptoErr::Unavailable, failed::F_UNAVAILABLE),
        (CryptoErr::Rng, failed::F_UNAVAILABLE),
        (CryptoErr::Bad, failed::F_UNAVAILABLE),
        (CryptoErr::Invalid, failed::F_UNAVAILABLE),
    ] {
        let fail = migration_digest_failed(err);
        assert_eq!(fail.status(), Status::FAILED, "{err:?}");
        assert_eq!(fail.code(), code, "{err:?}");
        assert_eq!(
            fail.text(),
            "admin token migration could not compute SHA-256"
        );
    }
}

/// A literal holding a byte header text cannot carry is refused, never migrated to a digest no
/// Bearer could match; the refusal never echoes the token.
#[test]
fn a_literal_token_no_bearer_can_carry_is_refused() {
    for doc in [
        format!("{{\"token\":\"{SECRET}\\n\"}}"),
        format!("{{\"token\":\"{SECRET}\\r\\n\"}}"),
        format!("{{\"token\":\"{SECRET}\\u0000\"}}"),
        format!("{{\"token\":\"{SECRET}\\u007f\"}}"),
        format!("{{\"token\":\"{SECRET}\\u00e9\"}}"),
        format!("{{\"token\":\"\\ufeff{SECRET}\"}}"),
        format!("{{\"token\":\"{SECRET}\\ud83d\\ude04\"}}"),
    ] {
        let refusal = classify(doc.as_bytes()).unwrap_err();
        assert_eq!(refusal.code(), refused::R_CONFIG, "{doc}");
        assert_eq!(refusal.text(), TOKEN_NOT_HEADER_TEXT, "{doc}");
        assert!(!refusal.text().contains(SECRET), "{doc}");
    }
}
