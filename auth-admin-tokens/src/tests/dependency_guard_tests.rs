// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! DEP-3 (JSON is sonic-rs): this crate declares no direct dependency on the serde JSON crate,
//! normal or dev, and no source of it names that crate. The dev-only schema validator still pulls
//! it in transitively; deny.toml records that as a wrapper row (DES-admin-token-migrate-remaining
//! r3 §3 MR-P item 4).

/// The crate name, assembled so this file does not name it.
const BANNED: &str = concat!("serde", "_json");

/// Any mention outside a comment, in either spelling: a dependency key, or a renamed one's `package = ".."`.
fn declarations(manifest: &str) -> Vec<&str> {
    manifest
        .lines()
        .filter(|line| {
            line.split_once('#')
                .map_or(*line, |(code, _)| code)
                .replace('-', "_")
                .contains(BANNED)
        })
        .collect()
}

#[test]
fn the_crate_declares_and_names_no_second_json_crate() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let manifest = std::fs::read_to_string(root.join("Cargo.toml")).expect("the crate manifest");
    let declared = declarations(&manifest);
    assert!(
        declared.is_empty(),
        "auth-admin-tokens declares {BANNED} (normal or dev): {declared:?}"
    );

    let mut pending = vec![root.join("src")];
    let mut named = Vec::new();
    while let Some(directory) = pending.pop() {
        for entry in std::fs::read_dir(&directory).expect("read a source directory") {
            let path = entry.expect("a source entry").path();
            if path.is_dir() {
                pending.push(path);
            } else if path.extension().is_some_and(|extension| extension == "rs")
                && std::fs::read_to_string(&path)
                    .expect("read a source file")
                    .contains(BANNED)
            {
                named.push(path);
            }
        }
    }
    assert!(named.is_empty(), "sources name {BANNED}: {named:?}");
}

/// Cargo reads `-` and `_` in a crate name as the same crate.
#[test]
fn the_hyphenated_spelling_is_a_declaration_too() {
    let hyphenated = BANNED.replace('_', "-");
    for line in [
        format!("{hyphenated} = \"1\""),
        format!("json = {{ package = \"{hyphenated}\", version = \"1\" }}"),
        format!("[dev-dependencies.{hyphenated}]"),
    ] {
        assert_eq!(declarations(&line), [line.as_str()]);
    }
    assert!(declarations(&format!("serde = \"1\" # not {hyphenated}")).is_empty());
}
