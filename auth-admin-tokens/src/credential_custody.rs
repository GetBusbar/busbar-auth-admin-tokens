// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors
//! Actual native settings classifier compatibility and custody regressions.

use sonic_rs::{JsonContainerTrait, JsonValueTrait, Value};

use crate::migrate::{classify, Older, BARE_NOT_A_DIGEST, TOKEN_EMPTY, TOKEN_NOT_HEADER_TEXT};
use crate::{digest_bytes, is_digest, Sha256, EMPTY_TOKEN_SHA256, SETTINGS_SHAPE};

#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    Digest(Sha256),
    Literal(Vec<u8>),
    Reference,
    Refused(String),
}

// Functional fixtures are synthetic. Never call this owned native oracle with a Q24 canary.
fn previous(settings: &[u8]) -> Outcome {
    let Ok(value) = sonic_rs::from_slice::<Value>(settings) else {
        return Outcome::Refused(SETTINGS_SHAPE.to_owned());
    };
    if let Some(text) = value.as_str() {
        let digest = text.trim().to_ascii_lowercase();
        return if is_digest(&digest) && digest != EMPTY_TOKEN_SHA256 {
            Outcome::Digest(digest_bytes(&digest))
        } else {
            Outcome::Refused(BARE_NOT_A_DIGEST.to_owned())
        };
    }
    let Some(members) = value.as_object() else {
        return Outcome::Refused(SETTINGS_SHAPE.to_owned());
    };
    let (1, Some(token)) = (members.len(), value.get("token")) else {
        return Outcome::Refused(SETTINGS_SHAPE.to_owned());
    };
    if let Some(reference) = token.as_object() {
        return if reference.is_empty() {
            Outcome::Refused(TOKEN_EMPTY.to_owned())
        } else {
            Outcome::Reference
        };
    }
    match token.as_str() {
        Some(text) if text.trim().is_empty() => Outcome::Refused(TOKEN_EMPTY.to_owned()),
        Some(text)
            if text
                .bytes()
                .all(|b| b == b'\t' || (0x20..0x7f).contains(&b)) =>
        {
            Outcome::Literal(text.as_bytes().to_vec())
        }
        Some(_) => Outcome::Refused(TOKEN_NOT_HEADER_TEXT.to_owned()),
        None => Outcome::Refused(TOKEN_EMPTY.to_owned()),
    }
}

fn actual(settings: &[u8]) -> Outcome {
    match classify(settings) {
        Ok(Older::Digest(digest)) => Outcome::Digest(digest),
        Ok(Older::Literal(token)) => Outcome::Literal(token.as_slice().to_vec()),
        Ok(Older::Reference) => Outcome::Reference,
        Err(error) => Outcome::Refused(error.text().to_owned()),
    }
}

#[test]
fn actual_classifier_preserves_native_members_first_keys_shapes_and_full_document_order() {
    for input in [
        br#"{"token":"a\u0062\n\ud83d\ude04"}"#.as_slice(),
        br#"{"to\u006ben":"literal"}"#,
        br#"{"token":"first","token":"second"}"#,
        br#"{"token":null,"to\u006ben":"second"}"#,
        br#"{"token":{"env":"X"},"token":"second"}"#,
        br#"{"token":"first","token":{"file":"path"}}"#,
        br#"{"token":{"env":"X"}}"#,
        br#"{"token":{"any":[null,1,"x"]}}"#,
        br#"{"token":{}}"#,
        b"{\"token\":{ \n\t}}",
        br#"{"token":"a\u0062\t~"}"#,
        br#"{"token":"literal","unknown":"bad\q"}"#,
        br#"{"token":null,"unknown":"bad\q"}"#,
        br#"{"token":null} trailing"#,
        b"{\"token\":\"literal\",\"unknown\":\"\xff\"}",
        br#"{"token":""}"#,
        br#"{"token":"   "}"#,
        br#"{"token":"\t"}"#,
        br#"{"token":"\n \t"}"#,
        br#"{"token":"\u00a0\u2003"}"#,
        br#"{"token":"\t x "}"#,
        br#"{"token":["   "]}"#,
        br#"{"token":null}"#,
        br#"{"token":false}"#,
        br#"{"token":[]} "#,
        br#"{"unknown":"literal"}"#,
        br#""not-a-digest""#,
        br#""\u006eot-a-digest""#,
        br#""E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855""#,
        br#"" 2BB80D537B1DA3E38BD30361AA855686BDE0EACD7162FEF6A25FE97BF527A25B\t""#,
        br#"[]"#,
        br#"{}"#,
        b"null",
        b"true",
        b"1e400",
        b"",
    ] {
        assert_eq!(actual(input), previous(input), "{input:?}");
    }
}

#[test]
fn actual_classifier_preserves_native_depth_and_unknown_numeric_validation() {
    // No increased thread stack. The composed native stack producer is required by CI.
    for depth in [0, 1, 16, 252, 253, 254, 255, 256] {
        let input = format!(
            "{{\"token\":{{\"ref\":{}null{}}}}}",
            "[".repeat(depth),
            "]".repeat(depth)
        );
        assert_eq!(
            actual(input.as_bytes()),
            previous(input.as_bytes()),
            "depth {depth}"
        );
    }
    for number in [
        "0",
        "-0",
        "1e400",
        "1e-400",
        "18446744073709551616",
        "0.12345678901234567890123456789",
    ] {
        let input = format!("{{\"token\":{{\"ref\":{number}}}}}");
        assert_eq!(
            actual(input.as_bytes()),
            previous(input.as_bytes()),
            "{number}"
        );
    }
}
