// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors
//! Actual native settings classifier compatibility and custody regressions.

use busbar_plugin_sdk::json::{exceeds_max_depth, Deserializer as JsonDeserializer, Value};
use serde::de::{self, Deserialize, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};

use crate::migrate::{
    classify, Older, BARE_NOT_A_DIGEST, TOKEN_EMPTY, TOKEN_LEADING_SPACE, TOKEN_NOT_HEADER_TEXT,
    TOKEN_TRAILING_SPACE,
};
use crate::{digest_bytes, is_digest, Sha256, EMPTY_TOKEN_SHA256, SETTINGS_SHAPE};

#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    Digest(Sha256),
    Literal(Vec<u8>),
    Reference,
    Refused(String),
}

enum OracleDoc {
    Str(String),
    Obj(Vec<(String, Value)>),
    Other,
}

impl<'de> Deserialize<'de> for OracleDoc {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct OracleVisitor;
        impl<'de> Visitor<'de> for OracleVisitor {
            type Value = OracleDoc;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a JSON document")
            }

            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                Ok(OracleDoc::Str(v.to_owned()))
            }

            fn visit_string<E: de::Error>(self, v: String) -> Result<Self::Value, E> {
                Ok(OracleDoc::Str(v))
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut entries = Vec::new();
                while let Some(key) = map.next_key::<String>()? {
                    let value = map.next_value::<Value>()?;
                    entries.push((key, value));
                }
                Ok(OracleDoc::Obj(entries))
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(OracleDoc::Other)
            }

            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(OracleDoc::Other)
            }

            fn visit_bool<E: de::Error>(self, _: bool) -> Result<Self::Value, E> {
                Ok(OracleDoc::Other)
            }

            fn visit_i64<E: de::Error>(self, _: i64) -> Result<Self::Value, E> {
                Ok(OracleDoc::Other)
            }

            fn visit_u64<E: de::Error>(self, _: u64) -> Result<Self::Value, E> {
                Ok(OracleDoc::Other)
            }

            fn visit_f64<E: de::Error>(self, _: f64) -> Result<Self::Value, E> {
                Ok(OracleDoc::Other)
            }
        }
        deserializer.deserialize_any(OracleVisitor)
    }
}

// Synthetic fixtures only; never pass real secret canaries to this owned oracle.
fn previous(settings: &[u8]) -> Outcome {
    if exceeds_max_depth(settings, busbar_plugin_sdk::json::MAX_JSON_DEPTH) {
        return Outcome::Refused(SETTINGS_SHAPE.to_owned());
    }
    let Ok(text) = std::str::from_utf8(settings) else {
        return Outcome::Refused(SETTINGS_SHAPE.to_owned());
    };
    let mut de = JsonDeserializer::from_str(text);
    de.disable_recursion_limit();
    let Ok(doc) = OracleDoc::deserialize(&mut de) else {
        return Outcome::Refused(SETTINGS_SHAPE.to_owned());
    };
    if de.end().is_err() {
        return Outcome::Refused(SETTINGS_SHAPE.to_owned());
    }
    match doc {
        OracleDoc::Str(text) => {
            let digest = text.trim().to_ascii_lowercase();
            if is_digest(&digest) && digest != EMPTY_TOKEN_SHA256 {
                Outcome::Digest(digest_bytes(&digest))
            } else {
                Outcome::Refused(BARE_NOT_A_DIGEST.to_owned())
            }
        }
        OracleDoc::Obj(members) => {
            let [entry] = members.as_slice() else {
                return Outcome::Refused(SETTINGS_SHAPE.to_owned());
            };
            if entry.0 != "token" {
                return Outcome::Refused(SETTINGS_SHAPE.to_owned());
            }
            let token = &entry.1;
            if let Some(reference) = token.as_object() {
                return if reference.is_empty() {
                    Outcome::Refused(TOKEN_EMPTY.to_owned())
                } else {
                    Outcome::Reference
                };
            }
            match token.as_str() {
                Some(text) if text.trim().is_empty() => Outcome::Refused(TOKEN_EMPTY.to_owned()),
                Some(text) if text.starts_with(' ') => {
                    Outcome::Refused(TOKEN_LEADING_SPACE.to_owned())
                }
                Some(text) if text.ends_with([' ', '\t']) => {
                    Outcome::Refused(TOKEN_TRAILING_SPACE.to_owned())
                }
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
        OracleDoc::Other => Outcome::Refused(SETTINGS_SHAPE.to_owned()),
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
        br#"{"token":"\t x"}"#,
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
    for depth in [0, 1, 16, 125, 126, 127, 128, 252, 256] {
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
