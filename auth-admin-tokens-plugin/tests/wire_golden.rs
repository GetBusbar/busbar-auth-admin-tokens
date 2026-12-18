// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The plugin's wire, byte for byte: the golden transcript (`wire_golden.txt`) of every crossing core makes into this
//! image (describe, check, open, every verify: an admitted token, each refusal) was recorded from the image before
//! its port to the typed interface, and the image must answer exactly it. A changed byte fails here with the
//! transcript. Host crypto is the recorder's stand-in: the SHA-256 of `tok` is `746f6b` then 29 zero bytes.

mod golden;

use golden::AuthCall;

/// The digest of `tok` under the recorder's host crypto.
const TOK: &str =
    r#"{"sha256":"746f6b0000000000000000000000000000000000000000000000000000000000"}"#;
/// Two digests: `tok` and `other` (`6f74686572` then zeros).
const TWO: &[u8] = br#"{"sha256":["746f6b0000000000000000000000000000000000000000000000000000000000","6f74686572000000000000000000000000000000000000000000000000000000"]}"#;
/// The 1.5 shapes: a bare digest string and a literal token.
const BARE: &[u8] = br#""746F6B0000000000000000000000000000000000000000000000000000000000""#;
const LITERAL: &[u8] = br#"{"token":"tok"}"#;

fn head<'a>(headers: &'a [(&'a str, &'a [u8])]) -> AuthCall<'a> {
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

#[test]
fn the_wire_is_the_recorded_golden() {
    let calls = [
        head(&[("authorization", b"Bearer tok")]),
        head(&[("authorization", b"bearer   tok")]),
        head(&[("authorization", b"Bearer wrong")]),
        head(&[("authorization", b"Bearer other")]),
        head(&[("authorization", b"Basic dG9rOg==")]),
        head(&[]),
        head(&[("x-admin-token", b"tok")]),
        head(&[("authorization", b"Bearer")]),
        head(&[("authorization", b"Bearer    ")]),
        head(&[("authorization", b"Bearer \xff\xfe")]),
        head(&[
            ("authorization", b"Bearer tok"),
            ("authorization", b"Bearer tok"),
        ]),
        head(&[
            ("authorization", b"Bearer tok"),
            ("authorization", b"Bearer wrong"),
        ]),
    ];
    let plugin = &busbar_auth_admin_tokens::PLUGIN;
    let mut block = golden::answer_block();
    let mut record = |settings: &[u8], calls: &[AuthCall<'_>]| {
        golden::auth(&mut block, plugin, settings, calls, |_| Vec::new())
    };
    let mut wire = record(TOK.as_bytes(), &calls);
    wire += &record(TWO, &calls[..5]);
    wire += &record(BARE, &calls[..3]);
    wire += &record(LITERAL, &calls[..3]);
    for refused in [
        br#"{"sha256":"zz"}"#.as_slice(),
        br#"{"sha256":"E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855"}"#,
        br#"{"sha256":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"}"#,
        br#"{"sha256":[]}"#,
        br#"{"sha256":["746f6b0000000000000000000000000000000000000000000000000000000000","746f6b0000000000000000000000000000000000000000000000000000000000"]}"#,
        br#"{}"#,
        br#"{"token":""}"#,
        br#"{"token":{"env":"X"}}"#,
        br#""short""#,
        br#"7"#,
    ] {
        wire += &record(refused, &[]);
    }
    assert!(
        wire == std::hint::black_box(include_str!("wire_golden.txt")),
        "the wire moved; this image answers:\n<<<GOLDEN\n{wire}GOLDEN>>>"
    );
}
