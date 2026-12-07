// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Wire contract tests verifying admin principal admission, carrier declaration, and secret-free refusals.

mod golden;

use golden::AuthCall;

/// The digest of `tok` under the recorder's host crypto.
const TOK: &str =
    r#"{"sha256":"746f6b0000000000000000000000000000000000000000000000000000000000"}"#;

const ID_SUBJECT: u16 = 0x0050;
const FACT: u16 = 0x0006;
const FAIL: u16 = 0x0002;
const BAD_CREDENTIAL: u32 = 0x101;
const STRIP: u16 = 0x0103;
const D_CARRIER: u16 = 0x0187;
const F_CACHE_S: u32 = 0x100;

fn call<'a>(headers: &'a [(&'a str, &'a [u8])]) -> AuthCall<'a> {
    AuthCall::Verify {
        method: "GET",
        path: "/admin/v1/x",
        authority: "admin.example",
        headers,
        body: b"",
        issued: b"",
        flags: 0,
        now_s: 1_700_000_000,
    }
}

fn line(wire: &str, label: &str) -> (u32, Vec<u8>) {
    let row = wire
        .lines()
        .find(|l| l.split(' ').next() == Some(label))
        .unwrap_or_else(|| panic!("no transcript line {label}"));
    let mut parts = row.split(' ');
    parts.next();
    let status = parts
        .next()
        .expect("status")
        .parse()
        .expect("status number");
    let hex = parts.next().unwrap_or("");
    let bytes = (0..hex.len() / 2)
        .map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).expect("hex"))
        .collect();
    (status, bytes)
}

fn frames(bytes: &[u8]) -> Vec<(u16, Vec<u8>)> {
    let mut out = Vec::new();
    let mut at = 0;
    while at + 8 <= bytes.len() {
        let tag = u16::from_ne_bytes([bytes[at], bytes[at + 1]]);
        let len = u32::from_ne_bytes(bytes[at + 4..at + 8].try_into().expect("4 bytes")) as usize;
        out.push((tag, bytes[at + 8..at + 8 + len].to_vec()));
        at += 8 + len.next_multiple_of(8);
    }
    out
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

fn wire() -> String {
    let calls = [
        call(&[("authorization", b"Bearer tok")]),
        call(&[("authorization", b"Bearer wrong-secret-value")]),
        call(&[("Authorization", b"Bearer tok")]),
        call(&[("AUTHORIZATION", b"Bearer wrong-secret-value")]),
    ];
    golden::auth(
        &mut golden::answer_block(),
        &busbar_auth_admin_tokens::PLUGIN,
        TOK.as_bytes(),
        &calls,
        |_| Vec::new(),
    )
}

#[test]
fn admitted_token_is_admin_principal_never_cached_with_no_scope_narrowing() {
    let (status, bytes) = line(&wire(), "verify.0");
    assert_eq!(status, 0, "the operator token is admitted");
    let recs = frames(&bytes);
    // Exactly the subject and the cache fact: no ID_GROUP or ID_CLAIM narrowing the full admin scope.
    assert_eq!(recs.len(), 2, "subject and cache fact only");
    assert_eq!(recs[0].0, ID_SUBJECT);
    assert_eq!(recs[0].1, b"admin".to_vec());
    assert_eq!(recs[1].0, FACT);
    let key = u32::from_ne_bytes(recs[1].1[0..4].try_into().expect("key"));
    let value = u64::from_ne_bytes(recs[1].1[8..16].try_into().expect("value"));
    assert_eq!(key, F_CACHE_S);
    assert_eq!(value, 0, "F_CACHE_S 0: a rotatable compare is never cached");
}

#[test]
fn authorization_line_is_a_declared_carrier_and_the_plugin_writes_no_strip() {
    let wire = wire();
    let (status, describe) = line(&wire, "describe");
    assert_eq!(status, 0);
    let carrier = frames(&describe)
        .into_iter()
        .find(|(tag, _)| *tag == D_CARRIER)
        .expect("the describe answer declares a carrier");
    assert!(contains(&carrier.1, b"authorization"));
    assert!(contains(&carrier.1, b"Bearer"));
    // Core strips the declared carrier upstream: the admitted answer holds no STRIP record.
    let (_, admitted) = line(&wire, "verify.0");
    assert!(frames(&admitted).iter().all(|(tag, _)| *tag != STRIP));
}

#[test]
fn a_wrong_token_fails_closed_with_no_identity_and_never_echoes_the_token() {
    let wire = wire();
    let (status, bytes) = line(&wire, "verify.1");
    assert_eq!(status, 1, "a wrong token is refused");
    let recs = frames(&bytes);
    // One FAIL record whose code is BAD_CREDENTIAL (terminal), not NOT_MINE (another scheme).
    assert_eq!(recs.len(), 1, "the refusal record only");
    assert_eq!(recs[0].0, FAIL);
    let code = u32::from_ne_bytes(recs[0].1[4..8].try_into().expect("code"));
    assert_eq!(code, BAD_CREDENTIAL, "a wrong token is a bad credential");
    assert!(recs.iter().all(|(tag, _)| *tag != ID_SUBJECT));
    assert!(!contains(&bytes, b"wrong-secret-value"));
    assert!(!wire.contains(
        &"wrong-secret-value"
            .bytes()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    ));
}

/// HTTP field names are case-insensitive: any casing is the same carrier, admitted or refused alike.
#[test]
fn the_authorization_header_name_matches_in_any_case() {
    let wire = wire();
    assert_eq!(line(&wire, "verify.2").0, 0, "a mixed-case name is read");
    assert_eq!(line(&wire, "verify.2"), line(&wire, "verify.0"));
    assert_eq!(line(&wire, "verify.3"), line(&wire, "verify.1"));
}
