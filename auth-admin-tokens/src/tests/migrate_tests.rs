// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The plugin's own settings migration: earlier settings shapes become the `{sha256}` object
//! on the way in, through the real door, with no live instance (ARC-5: the owner migrates; core
//! never knows the shape).

use busbar_contract::abi::sdk::migrate::{MigrateNeed, Migrated, MigrationAnswer};
use serde_json::{json, Value};

const SECRET: &str = "migration-literal-token-canary";

fn digest(token: &str) -> String {
    busbar_contract::sha256_hex(token.as_bytes())
}

fn migrate(settings: &Value, from: &str) -> MigrationAnswer {
    busbar_plugin_loader::dispatch::migrate::migrate_door(
        busbar_plugin_loader::dispatch::load::raw(crate::door::door),
        settings,
        from,
    )
    .expect("the linked door migrates with no live instance")
    .expect("admin-tokens declares a migrator")
}

/// Compare the guarded answer with the expected settings without opening it.
fn assert_settings(answer: &MigrationAnswer, settings: Value) {
    assert_eq!(
        answer,
        &MigrationAnswer::from(Migrated::new(
            settings,
            answer.report.clone(),
            answer.needs.clone()
        ))
    );
}

#[test]
fn the_bare_digest_string_becomes_the_object() {
    let d = digest("operator-token");
    for from in ["1.5.5", "1.6.0"] {
        let answer = migrate(&json!(d), from);
        assert_settings(&answer, json!({"sha256": d}));
        assert_eq!(answer.report.len(), 1, "{:?}", answer.report);
        assert!(answer.needs.is_empty());
        assert!(!answer.report.join("\n").contains(&d));
    }
    // A digest as the earlier plugin read it: surrounding whitespace, either case.
    let answer = migrate(&json!(format!(" \t{}\n", d.to_ascii_uppercase())), "1.6.0");
    assert_settings(&answer, json!({"sha256": d}));
}

#[test]
fn the_object_is_left_alone_so_a_rerun_changes_nothing() {
    let d = digest("operator-token");
    let answer = migrate(&json!({"sha256": d}), "1.6.0");
    assert_settings(&answer, json!({"sha256": d}));
    assert!(answer.report.is_empty(), "{:?}", answer.report);
    assert!(answer.needs.is_empty());
}

#[test]
fn a_literal_1_5_token_is_replaced_by_its_digest_and_never_reported() {
    let answer = migrate(&json!({"token": SECRET}), "1.5.5");
    assert_settings(&answer, json!({"sha256": digest(SECRET)}));
    assert_eq!(answer.report.len(), 1, "{:?}", answer.report);
    assert!(answer.report[0].starts_with("settings.token:"));
    assert!(answer.needs.is_empty());
    let shown = format!("{answer:?}{:?}", answer.report);
    assert!(!shown.contains(SECRET), "{shown}");
}

#[test]
fn a_1_5_token_reference_cannot_be_hashed_here_and_asks_for_review() {
    for reference in [
        json!({"env": "BUSBAR_ADMIN_TOKEN"}),
        json!({"file": "/run/secrets/admin"}),
    ] {
        let settings = json!({"token": reference});
        let answer = migrate(&settings, "1.5.5");
        assert_settings(&answer, settings);
        assert!(
            matches!(
                answer.needs.as_slice(),
                [MigrateNeed::Review { path, .. }] if path == &["token".to_owned()]
            ),
            "{:?}",
            answer.needs
        );
    }
}

#[test]
fn settings_that_are_no_known_shape_are_left_with_a_review() {
    for settings in [
        json!("not-a-digest"),
        json!({"token": ""}),
        json!({"sha256": "not-a-digest"}),
        json!([1]),
        json!(7),
    ] {
        let answer = migrate(&settings, "1.5.5");
        assert_settings(&answer, settings.clone());
        assert!(
            matches!(answer.needs.as_slice(), [MigrateNeed::Review { .. }]),
            "{settings}: {:?}",
            answer.needs
        );
    }
}

#[test]
fn absent_settings_stay_absent() {
    let answer = migrate(&Value::Null, "1.5.5");
    assert_settings(&answer, Value::Null);
    assert!(answer.report.is_empty() && answer.needs.is_empty());
}
