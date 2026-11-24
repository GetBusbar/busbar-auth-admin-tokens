// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The `admin-tokens` plugin through the SDK's auth suite and `migrate` suite (IF §14), on the safe
//! test host: the generic cases (describe, open, close, the entry guard, zeroize) plus these verify
//! cases, on the plugin's own `PLUGIN` and, in CI, its release cdylib through admit
//! (`BUSBAR_PLUGIN_CDYLIB`). No `unsafe`, no raw door.
//!
//! These replace the old door tests (`bearer_line`, `conformance`, `settings_validation`,
//! `refresh_rotation`). Their behaviours are kept as table rows below. Separate opens cover the
//! original digest, its replacement and their overlap during rotation.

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
const OVERLAPPING_SETTINGS: &[u8] = br#"{"sha256":["da516aa0bded618a0a9b3b692c50bd1644e0aeec56dde3d086148c8f2a19d335","c44c628c2a69773f33ed14fc8cd3d371c9976215921f21ff34ffcc311675beb4"]}"#;

/// A request carrying `lines` (name, value) and nothing else.
fn case<'a>(lines: &'a [Pair<'a>], expect: Expect<'a>) -> AuthCase<'a> {
    AuthCase {
        req: AuthIn {
            method: "GET",
            path: "/x",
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
    let wrong_bearer = [line("authorization", "Bearer not-the-token")];
    let wrong_header = [line("x-admin-token", "not-the-token")];
    let jws_bearer = [line("authorization", "Bearer aaa.bbb.ccc")];
    let jws_and_wrong = [
        line("authorization", "Bearer aaa.bbb.ccc"),
        line("x-admin-token", "not-the-token"),
    ];
    // A carrier presented more than once matches only if every copy does, however many there are.
    let twice_right = [
        line("authorization", "Bearer the-operator-token"),
        line("authorization", "Bearer the-operator-token"),
    ];
    let twice_last_wrong = [
        line("authorization", "Bearer the-operator-token"),
        line("authorization", "Bearer not-the-token"),
    ];
    let twice_first_wrong = [
        line("authorization", "Bearer not-the-token"),
        line("authorization", "Bearer the-operator-token"),
    ];
    let four_right = [line("authorization", "Bearer the-operator-token"); 4];
    let four_last_wrong = [
        line("authorization", "Bearer the-operator-token"),
        line("authorization", "Bearer the-operator-token"),
        line("authorization", "Bearer the-operator-token"),
        line("authorization", "Bearer not-the-token"),
    ];
    // A copy that is read as absent (no token) is not a presented credential beside one that is.
    let right_and_bare = [
        line("authorization", "Bearer the-operator-token"),
        line("authorization", "Bearer "),
    ];
    // Present but not a credential: another scheme, a Bearer with no token, and any X-Admin-Token
    // line (not a carrier, busbar#314; ADMIN-API 1.6 §8.1) all read as absent, never as a presented
    // wrong credential, and an X-Admin-Token line never rescues a wrong Bearer.
    let basic = [line("authorization", "Basic dXNlcjpwYXNz")];
    let bare_scheme = [line("authorization", "Bearer ")];
    let unrelated = [line("x-request-id", "abc")];

    let cases = [
        case(&bearer, Expect::Subject("admin")),
        case(&spaced, Expect::Subject("admin")),
        case(&header, Expect::NotMine),
        case(&both, Expect::Subject("admin")),
        case(&wrong_bearer_right_header, Expect::Rejected(BAD_CREDENTIAL)),
        case(&right_bearer_wrong_header, Expect::Subject("admin")),
        case(&twice_right, Expect::Subject("admin")),
        case(&twice_last_wrong, Expect::Rejected(BAD_CREDENTIAL)),
        case(&twice_first_wrong, Expect::Rejected(BAD_CREDENTIAL)),
        case(&four_right, Expect::Subject("admin")),
        case(&four_last_wrong, Expect::Rejected(BAD_CREDENTIAL)),
        case(&right_and_bare, Expect::Subject("admin")),
        case(&wrong_bearer, Expect::Rejected(BAD_CREDENTIAL)),
        case(&wrong_header, Expect::NotMine),
        case(&jws_bearer, Expect::Rejected(BAD_CREDENTIAL)),
        case(&jws_and_wrong, Expect::Rejected(BAD_CREDENTIAL)),
        case(&basic, Expect::NotMine),
        case(&bare_scheme, Expect::NotMine),
        case(&unrelated, Expect::NotMine),
        case(&[], Expect::NotMine),
    ];
    suites::auth(&PLUGIN, SETTINGS, FakeNeeds::new(), &cases);
}

/// A Bearer whose token is only spaces and tabs is blank: it is absent (`NotMine`, so the chain
/// answers 401), never compared, even against settings holding the digests of exactly those blank
/// tokens (SHA-256 of "\t" and of "\t \t", computed independently).
#[test]
fn a_blank_bearer_is_absent_even_against_the_digest_of_that_blank() {
    const BLANK_DIGESTS: &[u8] = br#"{"sha256":["2b4c342f5433ebe591a1da77e013d1b72475562d48578dca8b84bac6651c3cb9","81b46a71914e560ee6dc65843f0734cbe7d67a5a9872a89db4bb3129727283f7"]}"#;
    let tab = [line("authorization", "Bearer \t")];
    let spaced_tab = [line("authorization", "Bearer   \t")];
    let mixed = [line("authorization", "bearer \t \t")];
    let spaces = [line("authorization", "Bearer      ")];
    let bare = [line("authorization", "Bearer ")];
    let blank_copy_beside_wrong = [
        line("authorization", "Bearer \t"),
        line("authorization", "Bearer not-the-token"),
    ];
    suites::auth(
        &PLUGIN,
        BLANK_DIGESTS,
        FakeNeeds::new(),
        &[
            case(&tab, Expect::NotMine),
            case(&spaced_tab, Expect::NotMine),
            case(&mixed, Expect::NotMine),
            case(&spaces, Expect::NotMine),
            case(&bare, Expect::NotMine),
            case(&blank_copy_beside_wrong, Expect::Rejected(BAD_CREDENTIAL)),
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

#[test]
fn overlapping_digests_accept_either_token_and_both_on_separate_lines() {
    let old = [line("authorization", "Bearer the-operator-token")];
    let new = [line("authorization", "Bearer the-rotated-token")];
    let both = [old[0], new[0]];
    let wrong = [line("authorization", "Bearer not-the-token")];
    suites::auth(
        &PLUGIN,
        OVERLAPPING_SETTINGS,
        FakeNeeds::new(),
        &[
            case(&old, Expect::Subject("admin")),
            case(&new, Expect::Subject("admin")),
            case(&both, Expect::Subject("admin")),
            case(&wrong, Expect::Rejected(BAD_CREDENTIAL)),
        ],
    );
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

#[test]
fn an_escaped_1_5_token_is_hashed_with_its_trailing_space() {
    // The expected SHA-256 was computed independently from the bytes of b"fixture\"token ".
    let expected =
        br#"{"sha256":"ed2488dd75d2aadb31627f03761d98918951ceaa7ec6af7cf3a345912f607b66"}"#;
    suites::migrate(
        &PLUGIN,
        br#"{"token":"fixture\"token "}"#,
        FakeNeeds::new(),
        MigrateExpect::Settled {
            config: Some(expected),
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
    for settings in [SETTINGS, OVERLAPPING_SETTINGS] {
        suites::migrate(
            &PLUGIN,
            settings,
            FakeNeeds::new(),
            MigrateExpect::Settled {
                config: None,
                core_cfg: &[],
            },
        );
    }
}

/// Settings in no shape this plugin knows are refused `R_CONFIG` (`open` writes nothing).
#[test]
fn settings_in_no_known_shape_are_refused() {
    for bag in [
        &br#"{"token":""}"#[..],
        br#"{"token":"   "}"#,
        br#"{"token":"\t"}"#,
        br#"{"token":"\n \t"}"#,
        br#"{"token":["   "]}"#,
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

/// The number of the auth describe item `D_CRED_HEADER`, retired in E01 phase 2 for `D_CARRIER`
/// (docs/plugin-interface-1.6-growth.md, "Retired in phase 2 (auth)"); the number stays reserved, the name leaves.
const RETIRED_D_CRED_HEADER: u16 = 0x0180;

/// E01 (1.6 names): the image states its credential carriers as `D_CARRIER` only, never the retired
/// `D_CRED_HEADER`. The loader reads the carriers' header fields as the instance's cred headers, so core's strip
/// set and verdict cache key are unchanged.
#[test]
fn the_image_states_its_carriers_as_d_carrier_only() {
    let harness = busbar_plugin_test::suites::harness::Harness::admit(&PLUGIN, FakeNeeds::new())
        .expect("the image is admitted");
    let port = harness
        .open_auth("admin-tokens", SETTINGS)
        .unwrap_or_else(|e| panic!("open refused the settings: {e:?}"));
    let stated: Vec<(String, String, Option<String>, bool)> = port
        .carriers()
        .iter()
        .map(|c| {
            (
                format!("{:?}", c.place),
                c.field.to_string(),
                c.scheme.as_deref().map(str::to_owned),
                c.proof,
            )
        })
        .collect();
    let expected: &[(&str, Option<&str>)] = &[("authorization", Some("Bearer"))];
    assert_eq!(
        stated,
        expected
            .iter()
            .map(|(field, scheme)| (
                "Header".to_owned(),
                (*field).to_owned(),
                scheme.map(str::to_owned),
                false
            ))
            .collect::<Vec<_>>(),
        "D_CARRIER: one header carrier per credential line, no proof flag"
    );
    // The cred headers come from the D_CARRIER fields alone.
    let cred: Vec<&str> = port.cred_headers().iter().map(|h| &**h).collect();
    assert_eq!(
        cred,
        expected.iter().map(|(field, _)| *field).collect::<Vec<_>>(),
        "the cred headers are exactly the carrier fields, once each"
    );
    let described = harness
        .registry()
        .described(harness.identity())
        .expect("the admitted image's describe");
    assert!(
        described
            .items
            .iter()
            .all(|(tag, _)| *tag != RETIRED_D_CRED_HEADER),
        "the describe states no retired D_CRED_HEADER item"
    );
}
