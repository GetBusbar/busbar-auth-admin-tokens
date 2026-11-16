// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Tests for `auth-admin-tokens/src/lib.rs`: the pure parts (carrier parsing, the fold, the settings
//! reader). The plugin's behaviour through its door (describe, open, verify, the digest on a real
//! host) is the SDK suite's, in `auth-admin-tokens-plugin/tests/suite.rs`.

use super::*;
use sonic_rs::{JsonContainerTrait, JsonValueTrait, Value};

/// The digest of `secret` as the plugin holds it (SHA-256 of the bytes `secret`).
const SECRET_DIGEST: &str = "2bb80d537b1da3e38bd30361aa855686bde0eacd7162fef6a25fe97bf527a25b";

/// The settings document for the digest `d`: the object the plugin takes.
fn settings_of(d: &str) -> String {
    format!("{{\"sha256\":\"{d}\"}}")
}

/// A stand-in compare for the fold's structure: only the token `secret` matches. The real compare
/// ([`token_matches`]) needs a host's digest and runs in the suite.
fn is_secret(token: &str, _configured: &Sha256) -> bool {
    token == "secret"
}

/// The fold over at most one line per carrier, as `verify` runs it.
fn fold(bearer: Option<&str>, header: Option<&str>) -> Verdict {
    judge(&[0; 32], bearer.as_slice(), header.as_slice(), is_secret)
}

#[test]
fn no_credential_passes() {
    assert_eq!(fold(None, None), Verdict::Pass);
}

/// Both carriers matching (where `|` and `^` differ) still identifies.
#[test]
fn either_carrier_identifies() {
    for (b, hd) in [
        (Some("secret"), None),
        (None, Some("secret")),
        (Some("secret"), Some("secret")),
        (Some("secret"), Some("wrong")),
        (Some("wrong"), Some("secret")),
    ] {
        assert_eq!(fold(b, hd), Verdict::Identity, "({b:?},{hd:?})");
    }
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
        for (bearer, header) in [
            (Some(cred), None),
            (None, Some(cred)),
            (Some(cred), Some(cred)),
        ] {
            assert_eq!(fold(bearer, header), Verdict::Reject, "{cred:?}");
        }
    }
    assert_eq!(fold(Some("wrong"), Some("a.b.c")), Verdict::Reject);
    assert_eq!(fold(Some("a.b.c"), Some("wrong")), Verdict::Reject);
}

#[test]
fn the_bearer_is_read_off_the_authorization_line() {
    assert_eq!(bearer_line(b"Bearer abc123"), Line::Token("abc123"));
    assert_eq!(bearer_line(b"bEaReR abc123"), Line::Token("abc123"));
    assert_eq!(bearer_line(b"Basic abc123"), Line::Other);
    assert_eq!(bearer_line(b"Bearer "), Line::NoToken);
    assert_eq!(bearer_line(b"Bearer"), Line::NoToken);
    assert_eq!(bearer_line(b""), Line::Other);
    assert_eq!(bearer_line(b"Bearer \xff"), Line::NotText);
}

/// Bearer consumes the RFC 6750 ASCII-space separator run, not arbitrary token whitespace.
#[test]
fn the_bearer_consumes_the_scheme_separator_and_preserves_token_bytes() {
    for value in ["Bearer secret", "Bearer  secret", "bEaReR    secret"] {
        assert_eq!(bearer_line(value.as_bytes()), Line::Token("secret"));
    }
    for value in ["Bearer ", "Bearer    "] {
        assert_eq!(bearer_line(value.as_bytes()), Line::NoToken, "{value:?}");
    }
    for value in ["Bearer\tsecret", " Bearer secret"] {
        assert_eq!(bearer_line(value.as_bytes()), Line::Other, "{value:?}");
    }
    for token in ["a b", "secret ", "\tsecret", "secret\t"] {
        let value = format!("Bearer  {token}");
        assert_eq!(bearer_line(value.as_bytes()), Line::Token(token));
    }
}

/// A Bearer whose value is not header text presents nothing, as 1.5.5 read it.
#[test]
fn a_bearer_that_is_not_header_text_is_absent_as_in_1_5_5() {
    for value in [
        "Bearer t\u{f6}k\u{e9}n".as_bytes(),
        b"Bearer tok\x01en",
        b"Bearer tok\x7fen",
    ] {
        assert_eq!(bearer_line(value), Line::NotText, "{value:?}");
    }
    assert_eq!(bearer_line(b"Bearer tok\ten"), Line::Token("tok\ten"));
    assert_eq!(bearer_line(b"bearer the-token"), Line::Token("the-token"));
}

#[test]
fn a_blank_or_non_text_admin_header_is_absent() {
    assert_eq!(header_line(b""), Line::NoToken);
    for value in ["t\u{f6}k\u{e9}n".as_bytes(), b"tok\x01en", b"\xff"] {
        assert_eq!(header_line(value), Line::NotText, "{value:?}");
    }
    assert_eq!(header_line(b"the-token"), Line::Token("the-token"));
    assert_eq!(header_line(b"a b\tc"), Line::Token("a b\tc"));
}

/// A padded admin header is a different credential: compared verbatim, so rejected.
#[test]
fn a_padded_admin_header_is_compared_verbatim_and_rejected() {
    for value in [" secret", "secret ", "\tsecret\t"] {
        let Line::Token(token) = header_line(value.as_bytes()) else {
            panic!("{value:?} is a token line");
        };
        assert_eq!(token, value);
        assert_eq!(fold(None, Some(token)), Verdict::Reject, "{value:?}");
    }
}

#[test]
fn header_text_range_edges() {
    assert_eq!(header_text(&[0x1f]), None);
    assert_eq!(header_text(&[0x20]), Some(" "));
    assert_eq!(header_text(&[0x7e]), Some("~"));
    assert_eq!(header_text(&[0x7f]), None);
    assert_eq!(header_text(b"\t"), Some("\t"));
    assert_eq!(header_text(&[b'a', 0x7f, b'b']), None);
}

/// Once a credential is presented, both carriers are hashed and compared with no short circuit (an
/// absent one against the placeholder), and every presented copy of a carrier is compared: the
/// count of compares depends only on how many lines were presented, never on which one matched.
#[test]
fn every_carrier_and_every_copy_is_compared_with_no_short_circuit() {
    let none: &[&str] = &[];
    for (bearers, headers, compares) in [
        (&["secret"][..], none, 2),
        (none, &["secret"][..], 2),
        (&["wrong"][..], none, 2),
        (&["secret"][..], &["secret"][..], 2),
        (&["secret"][..], &["wrong"][..], 2),
        (&["wrong"][..], &["secret"][..], 2),
        (&["secret", "wrong"][..], none, 3),
        (&["wrong", "secret"][..], &["secret"][..], 3),
        (&["secret", "secret"][..], &["wrong", "wrong"][..], 4),
        (none, none, 0),
    ] {
        let count = std::cell::Cell::new(0);
        let _ = judge(&[0; 32], bearers, headers, |token, configured| {
            count.set(count.get() + 1);
            is_secret(token, configured)
        });
        assert_eq!(
            count.get(),
            compares,
            "compares for ({bearers:?}, {headers:?})"
        );
    }
}

/// A carrier presented on more than one line matches only if every copy does: a wrong copy is a
/// presented wrong credential, whichever copy comes first. The other carrier still identifies on its
/// own, as a single wrong line beside a right one does.
#[test]
fn a_carrier_on_several_lines_matches_only_if_every_copy_does() {
    let none: &[&str] = &[];
    for (bearers, headers, identifies) in [
        (&["secret", "secret"][..], none, true),
        (&["secret", "wrong"][..], none, false),
        (&["wrong", "secret"][..], none, false),
        (none, &["secret", "wrong"][..], false),
        (none, &["wrong", "secret"][..], false),
        (&["secret"][..], &["secret", "wrong"][..], true),
        (&["wrong", "secret"][..], &["secret"][..], true),
    ] {
        let verdict = judge(&[0; 32], bearers, headers, is_secret);
        let expected = if identifies {
            Verdict::Identity
        } else {
            Verdict::Reject
        };
        assert_eq!(verdict, expected, "({bearers:?}, {headers:?})");
    }
}

/// A carrier's copies are held in the order presented, inline for the first two and spilled past
/// them, with an absent line never held.
#[test]
fn copies_keep_every_presented_line_in_order_inline_then_spilled() {
    let all = ["a", "b", "c", "d", "e", "f"];
    for n in 0..=all.len() {
        let mut copies = Copies::new();
        copies.extend(None);
        for &line in &all[..n] {
            copies.extend(Some(line));
            copies.extend(None);
        }
        assert_eq!(copies.as_slice(), &all[..n]);
        assert_eq!(copies.spilled.is_empty(), n <= Copies::INLINE, "{n}");
    }
}

/// `Debug` never prints the admin token's digest.
#[test]
fn debug_never_prints_the_configured_digest() {
    let plugin = AdminTokens {
        digest: digest_bytes(SECRET_DIGEST),
        canonical: None,
    };
    let shown = format!("{plugin:?}");
    assert!(!shown.contains(SECRET_DIGEST), "{shown}");
    assert!(!shown.contains("2bb8"), "{shown}");
}

/// A digest reads to the bytes it spells and writes back to the same lower-case text.
#[test]
fn a_digest_round_trips_through_its_hex() {
    for text in [
        SECRET_DIGEST,
        &"0".repeat(64),
        &"f".repeat(64),
        &"0123456789abcdef".repeat(4),
    ] {
        assert!(is_digest(text));
        assert_eq!(digest_hex(&digest_bytes(text)), *text);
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
        format!("{{\"sha\\u0032\\u0035\\u0036\":\"{h}\"}}"),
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

/// The hand reader agrees with a real JSON parser: every document it admits parses to an object
/// with exactly one member `sha256` holding a 64 lower-case hex string that is not the empty
/// token's, and every such document is admitted.
#[test]
fn the_settings_reader_agrees_with_a_json_parser() {
    let h = SECRET_DIGEST;
    let (head, tail) = h.split_at(32);
    let parsed = |settings: &[u8]| -> Option<String> {
        let value: Value = sonic_rs::from_slice(settings).ok()?;
        let object = value.as_object()?;
        if object.len() != 1 {
            return None;
        }
        let digest = value.get("sha256")?.as_str()?;
        (is_digest(digest) && digest != EMPTY_TOKEN_SHA256).then(|| digest.to_owned())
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
    for settings in documents {
        let ours = canonical_digest(settings.as_bytes())
            .ok()
            .flatten()
            .map(|digest| digest_hex(&digest));
        assert_eq!(ours, parsed(settings.as_bytes()), "{settings:?}");
    }
}
