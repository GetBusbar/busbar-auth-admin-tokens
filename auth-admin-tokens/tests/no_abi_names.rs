// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Enforces that plugin source files do not reference raw `busbar_plugin_sdk` wire modules or types directly.

const ROOT: &str = "busbar_plugin_sdk";

const MODULES: &[&str] = &[
    "__wire", "records", "ffi", "types", "call", "wire", "bridge", "kinds",
];

const PAIRS: &[(&str, &str)] = &[
    ("need", "need"),
    ("need", "ChainBytes"),
    ("host", "Host"),
    ("host", "HostFns"),
    ("secret", "tag"),
    ("auth", "tag"),
    ("hook", "tag"),
    ("export", "tag"),
    ("store", "tag"),
    ("plane", "tag"),
    ("transport", "tag"),
];

const ITEMS: &[&str] = &["Call", "RawOut", "Status", "HostFns"];

#[derive(PartialEq)]
enum Tok {
    Word(String),
    Path,
    Open,
    Close,
    Comma,
    Star,
    Bang,
}

fn scan(src: &str) -> Vec<(usize, String)> {
    let toks = tokens(src);
    let mut found = Vec::new();
    for i in 0..toks.len() {
        if toks[i].1 != Tok::Word(ROOT.into()) {
            continue;
        }
        match toks.get(i + 1) {
            Some((_, Tok::Path)) => {
                walk_tree(&toks, i + 2, &mut vec![ROOT.to_owned()], &mut found);
            }
            // A renamed root would hide every later path, so the rename itself is refused.
            Some((line, Tok::Word(next))) if next == "as" => {
                found.push((*line, format!("{ROOT} as")));
            }
            _ => {}
        }
    }
    found
}

fn walk_tree(
    toks: &[(usize, Tok)],
    at: usize,
    prefix: &mut Vec<String>,
    found: &mut Vec<(usize, String)>,
) -> usize {
    match toks.get(at) {
        Some((line, Tok::Word(seg))) => {
            prefix.push(seg.clone());
            let next = toks.get(at + 1).map(|(_, tok)| tok);
            let renamed = matches!(next, Some(Tok::Word(word)) if word == "as");
            // A path that stops at a parent module binds it, and later `host::Host` paths have no
            // root to scan. `export!` is the macro of that name, not the module.
            let stops = !matches!(next, Some(Tok::Path | Tok::Bang));
            if renamed && prefix.len() == 2 && seg == "self" {
                found.push((*line, format!("{ROOT}::self as")));
            } else if banned(&prefix[1..]) || (stops && binds_parent(&prefix[1..])) {
                found.push((*line, prefix.join("::")));
            }
            let end = if next == Some(&Tok::Path) {
                walk_tree(toks, at + 2, prefix, found)
            } else if renamed {
                // The alias is a local name, not a path segment.
                at + 3
            } else {
                at + 1
            };
            prefix.pop();
            end
        }
        Some((line, Tok::Star)) => {
            let reaches_wire = match &prefix[1..] {
                [] => true,
                [module] => is_parent(module),
                _ => false,
            };
            if reaches_wire {
                found.push((*line, format!("{}::*", prefix.join("::"))));
            }
            at + 1
        }
        Some((_, Tok::Open)) => {
            let mut i = at + 1;
            while let Some((_, t)) = toks.get(i) {
                match t {
                    Tok::Close => return i + 1,
                    Tok::Comma => i += 1,
                    _ => {
                        let next = walk_tree(toks, i, prefix, found);
                        i = next.max(i + 1);
                    }
                }
            }
            i
        }
        _ => at,
    }
}

fn banned(path: &[String]) -> bool {
    match path {
        [first] => MODULES.contains(&first.as_str()) || ITEMS.contains(&first.as_str()),
        [first, second] => PAIRS.contains(&(first.as_str(), second.as_str())),
        _ => false,
    }
}

fn is_parent(module: &str) -> bool {
    PAIRS.iter().any(|(parent, _)| *parent == module)
}

/// Whether a path that ends here names a module holding a wire name: `host`, or `self` in `host::{self}`.
fn binds_parent(path: &[String]) -> bool {
    match path {
        [module] => is_parent(module),
        [module, last] => last == "self" && is_parent(module),
        _ => false,
    }
}

fn tokens(src: &str) -> Vec<(usize, Tok)> {
    let mut out = Vec::new();
    let (mut line, mut chars) = (1, src.chars().peekable());
    while let Some(c) = chars.next() {
        let mut look = chars.clone();
        match (c, look.next(), look.next()) {
            ('\n', _, _) => line += 1,
            ('/', Some('/'), _) => skip_to(&mut chars, &mut line, "\n"),
            ('/', Some('*'), _) => skip_to(&mut chars, &mut line, "*/"),
            ('"', _, _) => skip_string(&mut chars, &mut line, 0),
            ('\'', Some('\\'), _) => skip_to(&mut chars, &mut line, "'"),
            ('\'', Some(_), Some('\'')) => {
                chars.nth(1);
            }
            (':', Some(':'), _) => {
                chars.next();
                out.push((line, Tok::Path));
            }
            ('{', _, _) => out.push((line, Tok::Open)),
            ('}', _, _) => out.push((line, Tok::Close)),
            (',', _, _) => out.push((line, Tok::Comma)),
            ('*', _, _) => out.push((line, Tok::Star)),
            ('!', _, _) => out.push((line, Tok::Bang)),
            (c, _, _) if c.is_alphabetic() || c == '_' => {
                let mut word = String::from(c);
                while let Some(c) = chars.next_if(|c| c.is_alphanumeric() || *c == '_') {
                    word.push(c);
                }
                if matches!(word.as_str(), "r" | "br") {
                    let mut ahead = chars.clone();
                    let mut hashes = 0;
                    while ahead.next_if_eq(&'#').is_some() {
                        hashes += 1;
                    }
                    match ahead.next() {
                        Some('"') => {
                            chars = ahead;
                            skip_string(&mut chars, &mut line, hashes);
                            continue;
                        }
                        // A raw identifier: drop the `r#` so the bare name is lexed next.
                        Some(c)
                            if word == "r" && hashes == 1 && (c.is_alphabetic() || c == '_') =>
                        {
                            chars.next();
                            continue;
                        }
                        _ => {}
                    }
                }
                out.push((line, Tok::Word(word)));
            }
            _ => {}
        }
    }
    out
}

type Chars<'a> = std::iter::Peekable<std::str::Chars<'a>>;

fn skip_to(chars: &mut Chars<'_>, line: &mut usize, end: &str) {
    let mut tail = String::new();
    for c in chars.by_ref() {
        if c == '\n' {
            *line += 1;
        }
        tail.push(c);
        if tail.ends_with(end) {
            return;
        }
    }
}

fn skip_string(chars: &mut Chars<'_>, line: &mut usize, hashes: usize) {
    while let Some(c) = chars.next() {
        match c {
            '\\' if hashes == 0 => {
                if chars.next() == Some('\n') {
                    *line += 1;
                }
            }
            '\n' => *line += 1,
            '"' if (0..hashes).all(|_| chars.next_if_eq(&'#').is_some()) => return,
            _ => {}
        }
    }
}

#[test]
fn escaped_physical_newlines_count_toward_the_reported_line() {
    let src = r#"const TEXT: &str = "one\
        two\n\
        three";
use busbar_plugin_sdk::records;"#;
    assert_eq!(scan(src), vec![(4, "busbar_plugin_sdk::records".into())]);
}

#[test]
fn renaming_the_sdk_root_is_reported() {
    for src in [
        "use busbar_plugin_sdk as sdk;\nuse sdk::records::X;",
        "use busbar_plugin_sdk::{self as sdk};\nuse sdk::ffi::Y;",
        "use busbar_plugin_sdk::{typed::auth::Verdict, self as sdk};",
        "extern crate busbar_plugin_sdk as sdk;",
    ] {
        assert!(!scan(src).is_empty(), "the rename passed: {src}");
    }
    for src in [
        "use busbar_plugin_sdk::typed::auth::{Verdict as Admit};",
        "use busbar_plugin_sdk::typed::auth::{self as door};",
    ] {
        assert!(scan(src).is_empty(), "not a root rename: {src}");
    }
}

#[test]
fn raw_identifiers_do_not_hide_the_code_after_them() {
    for src in [
        "fn f(r#type: u8) {}\nuse busbar_plugin_sdk::records;",
        "\nuse busbar_plugin_sdk::r#records;",
        "const T: &str = r#\"busbar_plugin_sdk::records\"#;\nuse busbar_plugin_sdk::records;",
        "const T: &[u8] = br\"busbar_plugin_sdk::records\";\nuse busbar_plugin_sdk::records;",
    ] {
        assert_eq!(
            scan(src),
            vec![(2, "busbar_plugin_sdk::records".into())],
            "{src}"
        );
    }
}

#[test]
fn a_wildcard_that_reaches_a_wire_name_is_reported() {
    for (src, named) in [
        ("use busbar_plugin_sdk::*;", "busbar_plugin_sdk::*"),
        (
            "use busbar_plugin_sdk::{typed::Ctx, *};",
            "busbar_plugin_sdk::*",
        ),
        (
            "use busbar_plugin_sdk::host::*;",
            "busbar_plugin_sdk::host::*",
        ),
        (
            "use busbar_plugin_sdk::{codec, need::{*}};",
            "busbar_plugin_sdk::need::*",
        ),
    ] {
        assert_eq!(scan(src), vec![(1, named.into())], "{src}");
    }
    for src in [
        "use busbar_plugin_sdk::typed::auth::*;",
        "const N: u32 = 2 * busbar_plugin_sdk::host::level::INFO * 3;",
    ] {
        assert!(scan(src).is_empty(), "reaches no wire name: {src}");
    }
}

#[test]
fn binding_the_parent_module_of_a_wire_name_is_reported() {
    for (src, named) in [
        (
            "use busbar_plugin_sdk::host;\nfn f(h: host::Host) {}",
            "busbar_plugin_sdk::host",
        ),
        (
            "use busbar_plugin_sdk::host as h;",
            "busbar_plugin_sdk::host",
        ),
        (
            "use busbar_plugin_sdk::{codec, need as n};",
            "busbar_plugin_sdk::need",
        ),
        (
            "use busbar_plugin_sdk::auth::{self, Marker};",
            "busbar_plugin_sdk::auth::self",
        ),
        (
            "use busbar_plugin_sdk::host::{self as h, HostExt};",
            "busbar_plugin_sdk::host::self",
        ),
    ] {
        assert_eq!(scan(src), vec![(1, named.into())], "{src}");
    }
    for src in [
        "use busbar_plugin_sdk::host::{level, HostExt};",
        "use busbar_plugin_sdk::{typed::auth as host, codec};",
        "busbar_plugin_sdk::export!(PLUGIN);",
    ] {
        assert!(scan(src).is_empty(), "binds no wire parent: {src}");
    }
}

fn scan_dir(dir: &std::path::Path, found: &mut Vec<String>) {
    for entry in std::fs::read_dir(dir).expect("src is readable") {
        let path = entry.expect("an entry").path();
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_owned();
        if path.is_dir() {
            if name != "tests" {
                scan_dir(&path, found);
            }
        } else if name.ends_with(".rs") && !name.ends_with("tests.rs") {
            for (line, sdk_path) in scan(&std::fs::read_to_string(&path).expect("a source file")) {
                found.push(format!("{}:{line}: names `{sdk_path}`", path.display()));
            }
        }
    }
}

#[test]
fn the_source_names_no_sdk_wire_path() {
    let mut found = Vec::new();
    for krate in [
        env!("CARGO_MANIFEST_DIR"),
        concat!(env!("CARGO_MANIFEST_DIR"), "-plugin"),
    ] {
        scan_dir(&std::path::Path::new(krate).join("src"), &mut found);
    }
    assert!(
        found.is_empty(),
        "the typed interface hides the wire:\n{}",
        found.join("\n")
    );
}
