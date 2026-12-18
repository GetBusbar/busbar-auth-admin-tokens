//! Unsafe-code lock policy (LR-168, LR-187): no first-party crate may use `unsafe`.
//! Checks the workspace lint, member inheritance, crate-root `forbid`, doctest `forbid`, and that
//! no source file relaxes the lint.

use std::fs;
use std::path::{Path, PathBuf};

fn read(p: &Path) -> String {
    fs::read_to_string(p).unwrap_or_else(|e| panic!("read {}: {e}", p.display()))
}

fn squash(s: &str) -> String {
    s.chars().filter(|c| !c.is_whitespace()).collect()
}

/// The lines of `[section]` in a manifest, up to the next table header.
fn section(manifest: &str, header: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut inside = false;
    for line in manifest.lines() {
        let t = line.trim();
        if t.starts_with('[') {
            inside = t == header;
            continue;
        }
        if inside && !t.is_empty() && !t.starts_with('#') {
            out.push(squash(t));
        }
    }
    out
}

fn members(manifest: &str) -> Vec<String> {
    let start = manifest.find("members").expect("workspace members");
    let rest = &manifest[start..];
    let open = rest.find('[').expect("members [");
    let close = rest.find(']').expect("members ]");
    rest[open + 1..close]
        .split('"')
        .enumerate()
        .filter(|(i, _)| i % 2 == 1)
        .map(|(_, s)| s.to_string())
        .collect()
}

fn rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(rd) = fs::read_dir(dir) else { return };
    for e in rd.flatten() {
        let p = e.path();
        let name = e.file_name();
        if name == "target" || name == ".git" {
            continue;
        }
        if p.is_dir() {
            rs_files(&p, out);
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push(p);
        }
    }
}

/// Workspace roots under test, relative to the repository root ("" is the root workspace).
const WORKSPACES: &[&str] = &[""];

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..")
}

#[test]
fn every_workspace_forbids_unsafe_code() {
    for ws in WORKSPACES {
        let root = repo_root().join(ws);
        let manifest = read(&root.join("Cargo.toml"));
        assert!(
            section(&manifest, "[workspace.lints.rust]")
                .iter()
                .any(|l| l == "unsafe_code=\"forbid\""),
            "{ws}/Cargo.toml: [workspace.lints.rust] must set unsafe_code = \"forbid\""
        );
    }
    // The inheritance and no-relaxation rules ride on this RED test: on dev they already hold, so as standalone tests they would not show the bug.
    every_member_inherits_workspace_lints();
    no_source_file_relaxes_the_lint();
}

fn every_member_inherits_workspace_lints() {
    for ws in WORKSPACES {
        let root = repo_root().join(ws);
        let manifest = read(&root.join("Cargo.toml"));
        let mut dirs = members(&manifest);
        if manifest.contains("[package]") {
            dirs.push(".".to_string());
        }
        assert!(!dirs.is_empty(), "{ws}: no members found");
        for m in dirs {
            let mf = read(&root.join(&m).join("Cargo.toml"));
            assert!(
                section(&mf, "[lints]")
                    .iter()
                    .any(|l| l == "workspace=true"),
                "{ws}/{m}/Cargo.toml: [lints] workspace = true is required"
            );
        }
    }
}

fn unsafe_policy(source: &str) -> syn::Result<(bool, bool)> {
    let attrs = syn::parse_file(source)?.attrs;
    Ok((
        attrs.contains(&syn::parse_quote!(#![forbid(unsafe_code)])),
        attrs.contains(&syn::parse_quote!(#![doc(test(attr(forbid(unsafe_code))))])),
    ))
}

#[test]
fn only_crate_attributes_establish_the_unsafe_policy() {
    let source = r##"
        //! Compiles under #![forbid(unsafe_code)]
        const EXAMPLE: &str = "#![doc(test(attr(forbid(unsafe_code))))]";
        mod nested { #![forbid(unsafe_code)] }
    "##;
    assert_eq!(unsafe_policy(source).unwrap(), (false, false));
}

#[test]
fn every_crate_root_forbids_unsafe_code_and_lib_roots_in_doctests() {
    for ws in WORKSPACES {
        let root = repo_root().join(ws);
        let manifest = read(&root.join("Cargo.toml"));
        let mut dirs = members(&manifest);
        if manifest.contains("[package]") {
            dirs.push(".".to_string());
        }
        for m in dirs {
            let dir = root.join(&m);
            let mut roots: Vec<(PathBuf, bool)> = Vec::new();
            roots.push((dir.join("src/lib.rs"), true));
            roots.push((dir.join("src/main.rs"), false));
            let mut bins = Vec::new();
            rs_files(&dir.join("src/bin"), &mut bins);
            rs_files(&dir.join("fuzz_targets"), &mut bins);
            roots.extend(bins.into_iter().map(|p| (p, false)));
            let mut found = 0;
            for (p, is_lib) in roots {
                if !p.exists() {
                    continue;
                }
                found += 1;
                let (forbid, doctests) = unsafe_policy(&read(&p))
                    .unwrap_or_else(|e| panic!("parse {}: {e}", p.display()));
                assert!(
                    forbid,
                    "{}: crate root must carry #![forbid(unsafe_code)]",
                    p.display()
                );
                if is_lib {
                    assert!(
                        doctests,
                        "{}: lib root must forbid unsafe_code in doctests",
                        p.display()
                    );
                }
            }
            assert!(found > 0, "{ws}/{m}: no crate root found");
        }
    }
}

fn no_source_file_relaxes_the_lint() {
    for ws in WORKSPACES {
        let mut files = Vec::new();
        rs_files(&repo_root().join(ws), &mut files);
        assert!(!files.is_empty(), "{ws}: no sources found");
        for p in files {
            // This policy file names the lint in its own needles and messages; it is the checker, not a relaxation.
            if p.ends_with("tests/unsafe_lock_policy.rs") {
                continue;
            }
            let s = squash(&read(&p));
            let mut from = 0;
            while let Some(i) = s[from..].find("unsafe_code") {
                let at = from + i;
                assert!(
                    s[..at].ends_with("forbid("),
                    "{}: unsafe_code may only appear inside forbid(...)",
                    p.display()
                );
                from = at + "unsafe_code".len();
            }
        }
    }
}
