// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Tests for `auth-admin-tokens/src/lib.rs`: the pure parts (carrier parsing, the fold, the settings
//! reader). The plugin's behaviour through its door (describe, open, verify, the digest on a real
//! host) is the conformance runner's, in `testing/conformance/cases.toml`.

use super::*;
use crate::cold::{NOT_TEXT, NO_TOKEN};
use crate::verify::*;
use busbar_plugin_sdk::fail::failed::{F_LIMIT, F_UNAVAILABLE};
use busbar_plugin_sdk::host::CryptoErr;
use busbar_plugin_sdk::types::Status;
use sonic_rs::{JsonContainerTrait, JsonValueTrait, Value};

/// The digest of `secret` as the plugin holds it (SHA-256 of the bytes `secret`).
const SECRET_DIGEST: &str = "2bb80d537b1da3e38bd30361aa855686bde0eacd7162fef6a25fe97bf527a25b";

/// The settings document for the digest `d`: the object the plugin takes.
fn settings_of(d: &str) -> String {
    format!("{{\"sha256\":\"{d}\"}}")
}

/// A stand-in compare for the fold's structure: only the token `secret` matches. The real compare
/// ([`token_matches`]) needs a host's digest and runs in the conformance cases.
fn is_secret(token: &[u8]) -> Result<bool, CryptoErr> {
    Ok(token == b"secret")
}
/// The fold over at most one Bearer line, as `verify` runs it.
fn fold(bearer: Option<&str>) -> Verdict {
    judge(bearer.map(str::as_bytes).into_iter(), is_secret).expect("the comparison succeeds")
}

#[test]
fn no_credential_passes() {
    assert_eq!(fold(None), Verdict::Pass);
}

#[test]
fn the_bearer_identifies() {
    assert_eq!(fold(Some("secret")), Verdict::Identity);
}

/// A credential presented and not matching is a wrong credential whatever its shape: terminal, so a
/// JWS-shaped wrong token is never passed to the next `admin_auth:` module.
#[test]
fn non_matching_credentials_of_any_shape_never_identify() {
    for cred in [
        "",
        "\0\x01\x02\x7f-random-bytes-ish",
        "a.b",
        "aaa.bbb.ccc",
        "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJvcGVyYXRvciJ9.c2ln",
        "not base64!!! ####",
        "eyJhbGciOiJub25lIn0..",
        "secret-but-longer",
        "secre",
    ] {
        assert_eq!(fold(Some(cred)), Verdict::Reject, "{cred:?}");
    }
}

#[test]
fn the_bearer_is_read_off_the_authorization_line() {
    assert_eq!(bearer_line(b"Bearer abc123"), Ok(Some(&b"abc123"[..])));
    assert_eq!(bearer_line(b"bEaReR abc123"), Ok(Some(&b"abc123"[..])));
    assert_eq!(bearer_line(b"Basic abc123"), Ok(None));
    assert_eq!(bearer_line(b"Bearer "), Err(NO_TOKEN));
    assert_eq!(bearer_line(b"Bearer"), Err(NO_TOKEN));
    assert_eq!(bearer_line(b""), Ok(None));
    assert_eq!(bearer_line(b"Bearer \xff"), Err(NOT_TEXT));
    // Non-Bearer lines with invalid header bytes still fail header-text validation first.
    assert_eq!(bearer_line(b"Basic \xff"), Err(NOT_TEXT));
    assert_eq!(bearer_line(b"Basic tok\x00en"), Err(NOT_TEXT));
    // The scheme is the whole word before the separator: a word that only starts with, or
    // contains, `Bearer` is another scheme.
    for value in [
        "Bearerx tok",
        "Bearer-tok",
        "BearerBearer tok",
        "Bear tok",
        "xBearer tok",
    ] {
        assert_eq!(bearer_line(value.as_bytes()), Ok(None), "{value:?}");
    }
}

/// Bearer consumes the RFC 6750 ASCII-space separator run, not arbitrary token whitespace.
#[test]
fn the_bearer_consumes_the_scheme_separator_and_preserves_token_bytes() {
    for value in ["Bearer secret", "Bearer  secret", "bEaReR    secret"] {
        assert_eq!(bearer_line(value.as_bytes()), Ok(Some(&b"secret"[..])));
    }
    for value in ["Bearer ", "Bearer    "] {
        assert_eq!(bearer_line(value.as_bytes()), Err(NO_TOKEN), "{value:?}");
    }
    for value in ["Bearer\tsecret", " Bearer secret"] {
        assert_eq!(bearer_line(value.as_bytes()), Ok(None), "{value:?}");
    }
    for token in ["a b", "secret ", "\tsecret", "secret\t"] {
        let value = format!("Bearer  {token}");
        assert_eq!(bearer_line(value.as_bytes()), Ok(Some(token.as_bytes())));
    }
}

/// A Bearer whose token is only spaces and tabs carries no token: it is read as absent, never
/// handed to the compare. A token with any other byte keeps its whitespace.
#[test]
fn a_bearer_of_only_spaces_and_tabs_carries_no_token() {
    for value in [
        "Bearer \t",
        "Bearer \t\t",
        "Bearer   \t ",
        "bEaReR \t \t",
        "Bearer \t    \t",
    ] {
        assert_eq!(bearer_line(value.as_bytes()), Err(NO_TOKEN), "{value:?}");
    }
    assert_eq!(bearer_line(b"Bearer \tx\t"), Ok(Some(&b"\tx\t"[..])));
    assert_eq!(bearer_line(b"Bearer   \tx\t "), Ok(Some(&b"\tx\t "[..])));
}

/// A Bearer whose value is not header text presents nothing, as 1.5.5 read it.
#[test]
fn a_bearer_that_is_not_header_text_is_absent_as_in_1_5_5() {
    for value in [
        "Bearer t\u{f6}k\u{e9}n".as_bytes(),
        b"Bearer tok\x01en",
        b"Bearer tok\x7fen",
    ] {
        assert_eq!(bearer_line(value), Err(NOT_TEXT), "{value:?}");
    }
    assert_eq!(bearer_line(b"Bearer tok\ten"), Ok(Some(&b"tok\ten"[..])));
    assert_eq!(
        bearer_line(b"bearer the-token"),
        Ok(Some(&b"the-token"[..]))
    );
}

#[test]
fn header_text_range_edges() {
    assert_eq!(header_text(&[0x1f]), None);
    assert_eq!(header_text(&[0x20]), Some(&b" "[..]));
    assert_eq!(header_text(&[0x7e]), Some(&b"~"[..]));
    assert_eq!(header_text(&[0x7f]), None);
    assert_eq!(header_text(b"\t"), Some(&b"\t"[..]));
    assert_eq!(header_text(&[b'a', 0x7f, b'b']), None);
    for b in 0u8..=u8::MAX {
        let byte = [b];
        let valid = b == b'\t' || (0x20..0x7f).contains(&b);
        assert_eq!(
            header_text(&byte),
            valid.then_some(byte.as_slice()),
            "byte 0x{b:02x}"
        );
    }
}

/// Every presented copy of the Bearer is compared, with no short circuit: the count of compares
/// depends only on how many lines were presented, never on which one matched.
#[test]
fn every_copy_is_compared_with_no_short_circuit() {
    for (bearers, compares) in [
        (&[b"secret".as_slice()][..], 1),
        (&[b"wrong".as_slice()][..], 1),
        (&[b"secret".as_slice(), b"wrong".as_slice()][..], 2),
        (&[b"wrong".as_slice(), b"secret".as_slice()][..], 2),
        (
            &[
                b"wrong".as_slice(),
                b"secret".as_slice(),
                b"secret".as_slice(),
            ][..],
            3,
        ),
        (&[][..], 0),
    ] {
        let count = std::cell::Cell::new(0);
        let _ = judge(bearers.iter().copied(), |token| {
            count.set(count.get() + 1);
            is_secret(token)
        });
        assert_eq!(count.get(), compares, "compares for {bearers:?}");
    }
}

#[test]
fn digest_failure_remains_operational_after_all_copies() {
    use CryptoErr::{Bad, Invalid, Limit, Rng, Unavailable};

    let copies: [&[u8]; 3] = [b"first", b"second", b"third"];
    for (comparisons, code) in [
        ([Err(Unavailable), Ok(true), Ok(true)], F_UNAVAILABLE),
        ([Ok(true), Ok(true), Err(Rng)], F_UNAVAILABLE),
        ([Ok(false), Err(Invalid), Ok(true)], F_UNAVAILABLE),
        ([Ok(true), Err(Limit), Ok(true)], F_LIMIT),
        ([Err(Bad), Ok(false), Err(Limit)], F_UNAVAILABLE),
        ([Err(Limit), Ok(false), Err(Unavailable)], F_LIMIT),
    ] {
        let mut visited = 0;
        let result = judge(copies.into_iter(), |copy| {
            assert_eq!(copy, copies[visited], "comparison order");
            let comparison = comparisons[visited];
            visited += 1;
            comparison
        });
        assert_eq!(visited, copies.len(), "{comparisons:?}");
        let error = result.expect_err("a failed digest must produce an operational error");
        assert_eq!(error.status(), Status::FAILED, "{comparisons:?}");
        assert_eq!(error.code(), code, "{comparisons:?}");
        assert_eq!(
            error.text(),
            "admin token verification could not compute SHA-256"
        );
    }
}

/// The Bearer presented on more than one line matches only if every copy does: a wrong copy is a
/// presented wrong credential, whichever copy comes first.
#[test]
fn a_bearer_on_several_lines_matches_only_if_every_copy_does() {
    for (bearers, identifies) in [
        (&[b"secret".as_slice(), b"secret".as_slice()][..], true),
        (&[b"secret".as_slice(), b"wrong".as_slice()][..], false),
        (&[b"wrong".as_slice(), b"secret".as_slice()][..], false),
    ] {
        let verdict = judge(bearers.iter().copied(), is_secret).expect("the comparisons succeed");
        let expected = if identifies {
            Verdict::Identity
        } else {
            Verdict::Reject
        };
        assert_eq!(verdict, expected, "{bearers:?}");
    }
}

/// `Debug` never prints the admin token's digest.
#[test]
fn debug_never_prints_the_configured_digest() {
    let plugin = AdminTokens {
        digests: Digests::one(digest_bytes(SECRET_DIGEST)),
        converted: true,
    };
    assert_eq!(format!("{plugin:?}"), "AdminTokens { .. }");
}

/// A digest reads to the bytes it spells, and the canonical object written for those bytes is the
/// object holding the same lower-case text, which reads back to the same digest. An upper-case
/// spelling (the bare string `migrate` normalizes) reads to the same bytes.
#[test]
fn a_digest_round_trips_through_the_canonical_object() {
    for text in [
        SECRET_DIGEST,
        &"0".repeat(64),
        &"f".repeat(64),
        &"0123456789abcdef".repeat(4),
    ] {
        assert!(is_digest(text));
        let digest = digest_bytes(text);
        let object = canonical(&digest);
        assert_eq!(object.as_slice(), settings_of(text).as_bytes());
        assert_eq!(canonical_digest(&object), Ok(Some(digest)));
        assert_eq!(digest_bytes(&text.to_ascii_uppercase()), digest);
    }
}

/// The canonical object opens with JSON whitespace around it and its members.
#[test]
fn the_object_reads_the_same_wherever_json_allows_whitespace() {
    let want = Ok(Some(digest_bytes(SECRET_DIGEST)));
    for settings in [
        settings_of(SECRET_DIGEST),
        format!(" \r\n\t{{\"sha256\":\"{SECRET_DIGEST}\"}}\n "),
        format!("{{ \"sha256\" : \"{SECRET_DIGEST}\" }}"),
        format!("{{\n\t\"sha256\"\r\n:\r\n\"{SECRET_DIGEST}\"\n}}"),
    ] {
        assert_eq!(canonical_digest(settings.as_bytes()), want, "{settings:?}");
    }
}

/// A digest list reads the same wherever JSON allows whitespace (a pretty-printed rotation overlap),
/// and a list that is not well-formed JSON is not the canonical object.
#[test]
fn the_digest_list_reads_the_same_wherever_json_allows_whitespace() {
    let (a, b) = (SECRET_DIGEST, "1".repeat(64));
    let read = |settings: &str| {
        canonical_digests(settings.as_bytes()).map(|d| d.map(|d| d.as_slice().to_vec()))
    };
    let want = Ok(Some(vec![digest_bytes(a), digest_bytes(&b)]));
    for settings in [
        format!("{{\"sha256\":[\"{a}\",\"{b}\"]}}"),
        format!("{{\"sha256\": [ \"{a}\" , \"{b}\" ] }}"),
        format!("{{\n\t\"sha256\": [\n\t\t\"{a}\",\n\t\t\"{b}\"\n\t]\n}}\n"),
        format!(" \r\n{{\"sha256\"\r\n:\r\n[\r\n\"{a}\"\r\n,\r\n\"{b}\"\r\n]\r\n}}\r\n"),
    ] {
        assert_eq!(read(&settings), want, "{settings:?}");
    }
    for settings in [
        format!("{{\"sha256\":[\"{a}\",\"{b}\",]}}"),
        format!("{{\"sha256\":[\"{a}\" \"{b}\"]}}"),
        format!("{{\"sha256\":[\"{a}\",\"{b}\""),
        format!("{{\"sha256\":[\"{a}\",\"{b}\"}}"),
        format!("{{\"sha256\":[\"{a}\",\"{b}\"]}} x"),
        format!("{{\"sha256\":[\"{a}\",\"{b}\"],}}"),
        format!("{{\"sha256\":[,\"{a}\"]}}"),
        format!("{{\"sha256\":[\"{a}\",{b}]}}"),
    ] {
        assert_eq!(read(&settings), Ok(None), "{settings:?}");
    }
    let mut not_utf8 = format!("{{\"sha256\":[\"{a}\",\"{b}\"]}}").into_bytes();
    not_utf8[13] = 0xff;
    assert!(matches!(canonical_digests(&not_utf8), Ok(None)));
}

#[test]
fn the_ninth_digest_is_refused_before_decoding_it() {
    let eight = (0..MAX_DIGESTS)
        .map(|i| format!(r#""{i:064x}""#))
        .collect::<Vec<_>>()
        .join(",");
    // Reading the unterminated string or the non-string would yield a shape error.
    for tail in [r#""\u0061"#, "null]}"] {
        let settings = format!(r#"{{"sha256":[{eight}, {tail}"#);
        assert_eq!(
            canonical_digests(settings.as_bytes()).err(),
            Some(DIGEST_COUNT)
        );
    }
    let trailing_comma = format!(r#"{{"sha256":[{eight}, ]}}"#);
    assert!(matches!(
        canonical_digests(trailing_comma.as_bytes()),
        Ok(None)
    ));
}

/// The canonical object holding a value that is no digest is refused as such (never echoed), and the
/// digest of an empty token is refused.
#[test]
fn a_sha256_that_is_not_a_lowercase_hex_digest_is_refused() {
    let (head, tail) = SECRET_DIGEST.split_at(32);
    for d in [
        String::new(),
        "   ".to_string(),
        "secret".to_string(),
        SECRET_DIGEST[..63].to_string(),
        format!("{SECRET_DIGEST}0"),
        "zz".repeat(32),
        SECRET_DIGEST.to_ascii_uppercase(),
        format!(" {SECRET_DIGEST}"),
        format!("{SECRET_DIGEST}\\n"),
        format!("{head}\\u0030{tail}"),
        format!("{head}\\\\{tail}"),
        format!("{head}\u{e9}{tail}"),
        format!("{head}\u{3000}{tail}"),
        format!("{head}\t{tail}"),
    ] {
        assert_eq!(
            canonical_digest(settings_of(&d).as_bytes()),
            Err(NOT_A_DIGEST),
            "{d:?}"
        );
    }
    assert_eq!(
        canonical_digest(settings_of(EMPTY_TOKEN_SHA256).as_bytes()),
        Err(EMPTY_TOKEN)
    );
}

/// A document that is not exactly the one-member object is not canonical: `Ok(None)`, for `migrate`
/// to classify or refuse.
#[test]
fn a_document_that_is_not_exactly_the_sha256_object_is_not_canonical() {
    let h = SECRET_DIGEST;
    for settings in [
        String::new(),
        "{".to_string(),
        "{}".to_string(),
        "null".to_string(),
        "1".to_string(),
        format!("\"{h}\""),
        format!("{{\"sha256\":\"{h}\""),
        format!("{{\"sha256\":\"{h}}}"),
        format!("{{\"sha256\" \"{h}\"}}"),
        format!("{{sha256:\"{h}\"}}"),
        format!("{{'sha256':'{h}'}}"),
        format!("{{\"sha256\":\"{h}\",}}"),
        format!("{{\"sha256\":\"{h}\"}} x"),
        format!("{{\"sha256\":\"{h}\"}}{{}}"),
        format!("\u{feff}{{\"sha256\":\"{h}\"}}"),
        format!("\u{a0}{{\"sha256\":\"{h}\"}}"),
        format!("{{\"sha256\":\"{h}\",\"x\":\"{h}\"}}"),
        format!("{{\"x\":\"{h}\",\"sha256\":\"{h}\"}}"),
        format!("{{\"sha\\u0032\\u0035\\u0036x\":\"{h}\"}}"),
        format!("{{\"sha256\\\"\":\"{h}\"}}"),
        format!("{{\"sha256\":\"{h}\\\"}}"),
        format!("{{\"sha256\":{h}}}"),
        "{\"sha256\":123}".to_string(),
        format!("{{\"sha256\":{{\"v\":\"{h}\"}}}}"),
        format!("{{\"token\":\"{h}\"}}"),
    ] {
        assert_eq!(
            canonical_digest(settings.as_bytes()),
            Ok(None),
            "{settings:?}"
        );
    }
    let mut not_utf8 = settings_of(h).into_bytes();
    not_utf8[12] = 0xff;
    assert_eq!(canonical_digest(&not_utf8), Ok(None));
}

/// A key or digest spelled with JSON escapes reads as the characters they decode to, as the schema
/// (and any JSON parser) reads it: the same document serialized differently opens the same way.
#[test]
fn an_escaped_key_or_digest_reads_as_its_decoded_text() {
    let h = SECRET_DIGEST;
    let want = digest_bytes(h);
    let escaped = format!("\\u{:04x}{}", h.as_bytes()[0], &h[1..]);
    for settings in [
        format!("{{\"sha\\u0032\\u0035\\u0036\":\"{h}\"}}"),
        format!("{{\"\\u0073ha256\":\"{h}\"}}"),
        format!("{{\"sha256\":\"{escaped}\"}}"),
        format!("{{\"sha256\":\"{}\\u0062{}\"}}", &h[..1], &h[2..]),
        format!("{{\"sh\\u0061256\":\"{escaped}\"}}"),
    ] {
        assert_eq!(
            canonical_digest(settings.as_bytes()),
            Ok(Some(want)),
            "{settings:?}"
        );
    }
    let b = "1".repeat(64);
    let list = format!(
        "{{\"sha\\u0032\\u0035\\u0036\":[\"{escaped}\",\"\\u0031{}\"]}}",
        &b[1..]
    );
    let read = canonical_digests(list.as_bytes()).map(|d| d.map(|d| d.as_slice().to_vec()));
    assert_eq!(read, Ok(Some(vec![want, digest_bytes(&b)])));
    let duplicate = format!("{{\"sha256\":[\"{h}\",\"{escaped}\"]}}");
    assert_eq!(
        canonical_digests(duplicate.as_bytes()).err(),
        Some(DUPLICATE_DIGEST)
    );
}

/// The hand reader agrees with a real JSON parser on these documents: every document it admits
/// parses to an object with exactly one member `sha256` holding a 64 lower-case hex string that is
/// not the empty token's, and every escape decodes as the parser decodes it.
#[test]
fn the_settings_reader_agrees_with_a_json_parser() {
    let h = SECRET_DIGEST;
    let (head, tail) = h.split_at(32);
    let parsed = |settings: &[u8]| -> Option<Sha256> {
        let value: Value = sonic_rs::from_slice(settings).ok()?;
        let object = value.as_object()?;
        if object.len() != 1 {
            return None;
        }
        let digest = value.get("sha256")?.as_str()?;
        (is_digest(digest) && digest != EMPTY_TOKEN_SHA256).then(|| digest_bytes(digest))
    };
    let mut documents = Vec::new();
    for inner in [
        "",
        " ",
        "\\t",
        "\\n",
        "\\b",
        "\\/",
        "\\\\",
        "\\\"",
        "\\u0020",
        "\\u0041",
        "\\u0067",
        "\\u00A0",
        "\\u3000",
        "\\uD800",
        "\\uD83D\\uDE00",
        "\u{3000}",
        "\u{1}",
        "\u{7f}",
        "\\x",
    ] {
        documents.push(format!("{{\"sha256\":\"{head}{inner}{tail}\"}}"));
        documents.push(format!("{{\"sha256\":\"{inner}{h}{inner}\"}}"));
        documents.push(format!(" {{\"sha256\" : \"{inner}{h}\" }} "));
        documents.push(format!("{{\"{inner}sha256\":\"{h}\"}}"));
    }
    documents.push(settings_of(EMPTY_TOKEN_SHA256));
    documents.push(settings_of(h));
    documents.push(format!("{{\"sha\\u0032\\u0035\\u0036\":\"{h}\"}}"));
    documents.push(format!("{{\"sha256\":\"\\u0032{}\"}}", &h[1..]));
    documents.push(format!("{{\"sha256\":\"{}\\u0062{}\"}}", &h[..1], &h[2..]));
    for settings in documents {
        let ours = canonical_digest(settings.as_bytes()).ok().flatten();
        assert_eq!(ours, parsed(settings.as_bytes()), "{settings:?}");
    }
}

#[test]
fn matching_any_digest_visits_every_entry_in_configured_order() {
    let first = [0x11; 32];
    let second = [0x22; 32];
    let settings = format!(
        "{{\"sha256\": [\"{}\", \"{}\"]}}",
        "1".repeat(64),
        "2".repeat(64)
    );
    let digests = canonical_digests(settings.as_bytes())
        .expect("a list of two digests reads")
        .expect("the canonical object");
    for (candidate, expected) in [(first, true), (second, true), ([0x33; 32], false)] {
        let mut visited = Vec::new();
        let matched = digests.matches_any(|entry| {
            visited.push(*entry);
            *entry == candidate
        });
        assert_eq!(matched, expected, "candidate {candidate:?}");
        assert_eq!(visited, [first, second], "candidate {candidate:?}");
    }
}
