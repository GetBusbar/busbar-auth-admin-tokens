// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The carrier readback of the `admin-tokens` plugin on the safe test host: what the loader reads out of the
//! describe (the port's carriers and cred headers) is not expressible in `testing/conformance/cases.toml`, so it
//! stays a host-driven test on busbar-plugin-test, pending the owner ruling.

use busbar_auth_admin_tokens::PLUGIN;
use busbar_plugin_test::FakeNeeds;

/// The settings holding the operator token's SHA-256 digest (never the token).
const SETTINGS: &[u8] =
    br#"{"sha256":"da516aa0bded618a0a9b3b692c50bd1644e0aeec56dde3d086148c8f2a19d335"}"#;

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
