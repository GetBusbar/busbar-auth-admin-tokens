//! Dependency policy (Aikido 66266449): no lockfile of this repository may resolve
//! `pin-project-lite` below 0.2.19.

/// `(major, minor, patch, stable)`: SemVer orders a prerelease before its release, so a version
/// with a `-pre` part sorts below the same triple without one. Build metadata is ignored.
fn parse(version: &str) -> (u64, u64, u64, bool) {
    let core = version.split('+').next().unwrap_or("");
    let (core, stable) = match core.split_once('-') {
        Some((core, _)) => (core, false),
        None => (core, true),
    };
    let mut it = core.split('.').map(|p| p.parse::<u64>().unwrap_or(0));
    (
        it.next().unwrap_or(0),
        it.next().unwrap_or(0),
        it.next().unwrap_or(0),
        stable,
    )
}

#[test]
fn a_prerelease_sorts_below_its_release() {
    assert!(parse("0.2.19-rc.1") < (0, 2, 19, true));
    assert!(parse("0.2.19+build.5") >= (0, 2, 19, true));
    assert!(parse("0.2.20-rc.1") >= (0, 2, 19, true));
    assert!(parse("0.2.18") < (0, 2, 19, true));
}

#[test]
fn lockfiles_resolve_pin_project_lite_at_0_2_19_or_newer() {
    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/..");
    let mut checked = 0;
    for rel in ["Cargo.lock", "fuzz/Cargo.lock"] {
        let path = format!("{root}/{rel}");
        let Ok(text) = std::fs::read_to_string(&path) else {
            continue;
        };
        let mut lines = text.lines();
        while let Some(line) = lines.next() {
            if line.trim() != "name = \"pin-project-lite\"" {
                continue;
            }
            let version = lines
                .next()
                .unwrap_or("")
                .trim()
                .trim_start_matches("version = ")
                .trim_matches('"');
            assert!(
                parse(version) >= (0, 2, 19, true),
                "{rel} resolves pin-project-lite {version}; 0.2.19 or newer is required"
            );
            checked += 1;
        }
    }
    assert!(
        checked > 0,
        "no pin-project-lite entry found in any lockfile"
    );
}
