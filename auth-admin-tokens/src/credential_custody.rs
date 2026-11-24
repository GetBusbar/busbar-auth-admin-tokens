// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors
//! Actual native settings classifier compatibility and custody regressions.

use busbar_plugin_abi::secure::SecureVec;
use sonic_rs::{JsonContainerTrait, JsonValueTrait, Value};

use crate::migrate::{classify, Older, BARE_NOT_A_DIGEST, TOKEN_EMPTY};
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
    if token.is_object() {
        return Outcome::Reference;
    }
    match token.as_str() {
        Some(text) if !text.trim().is_empty() => Outcome::Literal(text.as_bytes().to_vec()),
        _ => Outcome::Refused(TOKEN_EMPTY.to_owned()),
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
        br#"{"token":"literal","unknown":"bad\q"}"#,
        br#"{"token":null,"unknown":"bad\q"}"#,
        br#"{"token":null} trailing"#,
        b"{\"token\":\"literal\",\"unknown\":\"\xff\"}",
        br#"{"token":""}"#,
        br#"{"token":"   "}"#,
        br#"{"token":"\t"}"#,
        br#"{"token":"\n \t"}"#,
        br#"{"token":"\u00a0\u2003"}"#,
        br#"{"token":" x "}"#,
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

#[cfg(target_os = "linux")]
#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[cfg(target_os = "linux")]
fn canary(proof: &busbar_plugin_test::canary_scan::WipeProof) -> SecureVec {
    let config = std::env::var("_RJEM_MALLOC_CONF").expect("Q24 allocator configuration");
    for required in ["dirty_decay_ms:-1", "muzzy_decay_ms:-1"] {
        let key = required.split(':').next().unwrap();
        assert_eq!(
            config
                .split(',')
                .rev()
                .find(|part| part.split(':').next() == Some(key)),
            Some(required)
        );
    }
    let mut token = SecureVec::zeroed(busbar_plugin_test::canary_scan::CANARY_LEN);
    proof.write_canary(&mut token);
    token
}

#[cfg(target_os = "linux")]
fn document(token: &[u8], prefix: &[u8], suffix: &[u8], escaped: bool) -> SecureVec {
    use std::io::Write;
    let mut input = SecureVec::new();
    input.extend_from_slice(prefix);
    if escaped {
        for byte in token {
            write!(&mut input, "\\u{byte:04x}").expect("guarded fixture encoding");
        }
    } else {
        input.extend_from_slice(token);
    }
    input.extend_from_slice(suffix);
    input
}

#[cfg(target_os = "linux")]
#[test]
fn actual_classifier_retires_plain_and_escaped_native_scratch_and_literal_owners() {
    use busbar_plugin_test::canary_scan::WipeProof;
    for escaped in [false, true] {
        for (prefix, suffix, accepted) in [
            (br#"{"to\u006ben":""#.as_slice(), br#""}"#.as_slice(), true),
            (br#"{"token":""#, br#"","token":null}"#, false),
            (br#"{"token":""#, br#"","unknown":"bad\q"}"#, false),
            (br#"{"token":""#, br#""} trailing"#, false),
            (br#"""#, br#"""#, false),
        ] {
            let mut proof = WipeProof::new_text();
            let token = canary(&proof);
            let input = document(&token, prefix, suffix, escaped);
            let result = classify(&input);
            assert_eq!(result.is_ok(), accepted);
            if let Ok(Older::Literal(literal)) = &result {
                assert!(literal.as_slice() == token.as_slice(), "literal differs");
            }
            drop(input);
            drop(token);
            let kept_error = match result {
                Ok(literal) => {
                    proof.assert_held("actual admin literal owner");
                    drop(literal);
                    None
                }
                Err(error) => Some(error),
            };
            proof.assert_absent("actual admin classifier native scratch and final literal");
            std::hint::black_box(&kept_error);
        }
    }
}

#[cfg(target_os = "linux")]
#[test]
fn actual_classifier_literal_is_wiped_on_unwind() {
    use busbar_plugin_test::canary_scan::WipeProof;

    struct LiteralUnwind;

    let proof = WipeProof::new_text();
    let token = canary(&proof);
    let input = document(&token, br#"{"token":""#, br#""}"#, true);
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let Ok(Older::Literal(literal)) = classify(&input) else {
            panic!("the fixture must classify as a literal");
        };
        assert!(literal.as_slice() == token.as_slice(), "literal differs");
        std::hint::black_box(&literal);
        std::panic::panic_any(LiteralUnwind);
    }));
    let payload = result.expect_err("the classifier unwind probe must panic");
    assert!(payload.is::<LiteralUnwind>(), "unexpected classifier panic");
    drop(input);
    drop(token);
    proof.assert_absent("actual admin classifier unwind");
}
