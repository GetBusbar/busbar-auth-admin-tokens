// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The `admin-tokens` plugin through the SDK's auth suite and `migrate` suite (IF §14), on the safe
//! test host: the generic cases (describe, open, close, the entry guard, zeroize) plus these verify
//! cases, on the plugin's own `PLUGIN` and, in CI, its release cdylib through admit
//! (`BUSBAR_PLUGIN_CDYLIB`). No `unsafe`, no raw door.
//!
//! These replace the old door tests (`bearer_line`, `conformance`, `settings_validation`,
//! `refresh_rotation`). Their behaviours are kept as table rows below; a reload that rotated the
//! digest is now a new `open`, so rotation is two suite runs, each refusing the other's token.

use busbar_auth_admin_tokens::PLUGIN;
use busbar_plugin_abi::auth::BAD_CREDENTIAL;
use busbar_plugin_abi::types::{Bytes, Pair, Str};
use busbar_plugin_test::suites::{self, AuthCase, AuthIn, Expect, MigrateExpect};
use busbar_plugin_test::FakeNeeds;

/// The operator's token, and the settings holding its SHA-256 digest (never the token).
const TOKEN: &str = "the-operator-token";
const SETTINGS: &[u8] =
    br#"{"sha256":"da516aa0bded618a0a9b3b692c50bd1644e0aeec56dde3d086148c8f2a19d335"}"#;

/// A second token, as the rotated digest.
const ROTATED_TOKEN: &str = "the-rotated-token";
const ROTATED_SETTINGS: &[u8] =
    br#"{"sha256":"c44c628c2a69773f33ed14fc8cd3d371c9976215921f21ff34ffcc311675beb4"}"#;

/// A request carrying `lines` (name, value) and nothing else.
fn case<'a>(lines: &'a [Pair<'a>], expect: Expect<'a>) -> AuthCase<'a> {
    AuthCase {
        req: AuthIn {
            method: "GET",
            path: "/admin/v1/pools",
            query: "",
            authority: "admin.example",
            headers: lines,
            peer: "203.0.113.9:4000",
            tls_peer_cert: &[],
            body: &[],
            now_s: 1_800_000_000,
        },
        expect,
    }
}

fn line<'a>(name: &'a str, value: &'a str) -> Pair<'a> {
    Pair {
        name: Str::new(name),
        value: Bytes::new(value.as_bytes()),
    }
}

#[test]
fn the_carriers_and_the_fold() {
    let bearer = [line("authorization", "Bearer the-operator-token")];
    let spaced = [line("authorization", "bEaReR   the-operator-token")];
    let header = [line("x-admin-token", TOKEN)];
    let both = [
        line("authorization", "Bearer the-operator-token"),
        line("x-admin-token", TOKEN),
    ];
    let wrong_bearer_right_header = [
        line("authorization", "Bearer not-the-token"),
        line("x-admin-token", TOKEN),
    ];
    let right_bearer_wrong_header = [
        line("authorization", "Bearer the-operator-token"),
        line("x-admin-token", "not-the-token"),
    ];
    let padded_left = [line("x-admin-token", " the-operator-token")];
    let padded_right = [line("x-admin-token", "the-operator-token ")];
    let padded_tabs = [line("x-admin-token", "\tthe-operator-token\t")];
    let wrong_bearer = [line("authorization", "Bearer not-the-token")];
    let wrong_header = [line("x-admin-token", "not-the-token")];
    let jws_bearer = [line("authorization", "Bearer aaa.bbb.ccc")];
    let jws_and_wrong = [
        line("authorization", "Bearer aaa.bbb.ccc"),
        line("x-admin-token", "not-the-token"),
    ];
    // A carrier presented twice matches only if every copy does.
    let twice_right = [
        line("authorization", "Bearer the-operator-token"),
        line("authorization", "Bearer the-operator-token"),
    ];
    let twice_one_wrong = [
        line("authorization", "Bearer the-operator-token"),
        line("authorization", "Bearer not-the-token"),
    ];
    // Present but not a credential: another scheme, a Bearer with no token, a blank header, and a
    // header that is not text all read as absent, never as a presented wrong credential.
    let basic = [line("authorization", "Basic dXNlcjpwYXNz")];
    let bare_scheme = [line("authorization", "Bearer ")];
    let blank_header = [line("x-admin-token", "")];
    let control_char = [line("x-admin-token", "the-operator\u{1}token")];
    let unrelated = [line("x-request-id", "abc")];

    let cases = [
        case(&bearer, Expect::Subject("admin")),
        case(&spaced, Expect::Subject("admin")),
        case(&header, Expect::Subject("admin")),
        case(&both, Expect::Subject("admin")),
        case(&wrong_bearer_right_header, Expect::Subject("admin")),
        case(&right_bearer_wrong_header, Expect::Subject("admin")),
        case(&twice_right, Expect::Subject("admin")),
        case(&twice_one_wrong, Expect::Rejected(BAD_CREDENTIAL)),
        case(&padded_left, Expect::Rejected(BAD_CREDENTIAL)),
        case(&padded_right, Expect::Rejected(BAD_CREDENTIAL)),
        case(&padded_tabs, Expect::Rejected(BAD_CREDENTIAL)),
        case(&wrong_bearer, Expect::Rejected(BAD_CREDENTIAL)),
        case(&wrong_header, Expect::Rejected(BAD_CREDENTIAL)),
        case(&jws_bearer, Expect::Rejected(BAD_CREDENTIAL)),
        case(&jws_and_wrong, Expect::Rejected(BAD_CREDENTIAL)),
        case(&basic, Expect::NotMine),
        case(&bare_scheme, Expect::NotMine),
        case(&blank_header, Expect::NotMine),
        case(&control_char, Expect::NotMine),
        case(&unrelated, Expect::NotMine),
        case(&[], Expect::NotMine),
    ];
    suites::auth(&PLUGIN, SETTINGS, FakeNeeds::new(), &cases);
}

/// `Authorization: Bearer` is the only carrier (busbar#314; ADMIN-API 1.6 §8.1): an `X-Admin-Token`
/// line is not a credential line, so it presents nothing, right or wrong, and never rescues a wrong
/// Bearer.
#[test]
fn an_x_admin_token_line_is_not_a_credential() {
    let right = [line("x-admin-token", TOKEN)];
    let wrong = [line("x-admin-token", "not-the-token")];
    let wrong_bearer_right_header = [
        line("authorization", "Bearer not-the-token"),
        line("x-admin-token", TOKEN),
    ];
    let right_bearer_wrong_header = [
        line("authorization", "Bearer the-operator-token"),
        line("x-admin-token", "not-the-token"),
    ];
    suites::auth(
        &PLUGIN,
        SETTINGS,
        FakeNeeds::new(),
        &[
            case(&right, Expect::NotMine),
            case(&wrong, Expect::NotMine),
            case(&wrong_bearer_right_header, Expect::Rejected(BAD_CREDENTIAL)),
            case(&right_bearer_wrong_header, Expect::Subject("admin")),
        ],
    );
}

/// A rotated digest is a new `open`: the new token is accepted and the old one refused.
#[test]
fn a_rotated_digest_accepts_the_new_token_and_refuses_the_old() {
    let old = [line("authorization", "Bearer the-operator-token")];
    let new = [line("authorization", "Bearer the-rotated-token")];
    suites::auth(
        &PLUGIN,
        ROTATED_SETTINGS,
        FakeNeeds::new(),
        &[
            case(&new, Expect::Subject("admin")),
            case(&old, Expect::Rejected(BAD_CREDENTIAL)),
        ],
    );
    assert_ne!(TOKEN, ROTATED_TOKEN);
}

/// An older settings shape is converted on `open` and handed back as the canonical object; the
/// canonical object is a fixed point (nothing is handed back).
#[test]
fn the_bare_digest_string_becomes_the_object() {
    suites::migrate(
        &PLUGIN,
        br#""da516aa0bded618a0a9b3b692c50bd1644e0aeec56dde3d086148c8f2a19d335""#,
        FakeNeeds::new(),
        MigrateExpect::Settled {
            config: Some(SETTINGS),
            core_cfg: &[],
        },
    );
}

#[test]
fn the_bare_digest_string_is_read_in_either_case_and_trimmed() {
    suites::migrate(
        &PLUGIN,
        br#"" \tDA516AA0BDED618A0A9B3B692C50BD1644E0AEEC56DDE3D086148C8F2A19D335\n""#,
        FakeNeeds::new(),
        MigrateExpect::Settled {
            config: Some(SETTINGS),
            core_cfg: &[],
        },
    );
}

#[test]
fn a_literal_1_5_token_becomes_its_digest() {
    suites::migrate(
        &PLUGIN,
        br#"{"token":"the-operator-token"}"#,
        FakeNeeds::new(),
        MigrateExpect::Settled {
            config: Some(SETTINGS),
            core_cfg: &[],
        },
    );
}

/// A 1.5 `token` written as a secret reference arrives resolved (D_REF_PATH `/token`), so it
/// converts like a literal.
#[test]
fn a_1_5_token_secret_reference_is_resolved_then_converted() {
    let mut needs = FakeNeeds::new();
    needs.secret("/token", TOKEN.as_bytes());
    suites::migrate(
        &PLUGIN,
        br#"{"token":{"env":"BUSBAR_ADMIN_TOKEN"}}"#,
        needs,
        MigrateExpect::Settled {
            config: Some(SETTINGS),
            core_cfg: &[],
        },
    );
}

#[test]
fn the_canonical_object_is_current_and_nothing_is_handed_back() {
    suites::migrate(
        &PLUGIN,
        SETTINGS,
        FakeNeeds::new(),
        MigrateExpect::Settled {
            config: None,
            core_cfg: &[],
        },
    );
}

/// Settings in no shape this plugin knows are refused `R_CONFIG` (`open` writes nothing).
#[test]
fn settings_in_no_known_shape_are_refused() {
    for bag in [
        &br#"{"token":""}"#[..],
        br#""not-a-digest""#,
        br#"{"sha256":"not-a-digest"}"#,
        br#"{"sha256":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"}"#,
        br#"[1]"#,
        b"null",
    ] {
        suites::migrate(
            &PLUGIN,
            bag,
            FakeNeeds::new(),
            MigrateExpect::Refused(busbar_plugin_abi::fail::refused::R_CONFIG),
        );
    }
}
