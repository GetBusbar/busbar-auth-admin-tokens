// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Release-candidate promise tests (rc1 suite): during a rotation the old and the new operator
//! credentials can overlap, that is, the plugin admits both. The settings are read by the plugin's
//! own reader (`canonical_digests`) and every presented Bearer goes through the plugin's own fold
//! (`judge`) and digest match (`Digests::matches_any`); only SHA-256 itself is a host service, so a
//! lookup table of the two tokens' real digests stands in for it.

use crate::verify::{judge, Verdict};
use crate::{canonical_digests, digest_bytes, Digests, Sha256};
use busbar_plugin_sdk::host::CryptoErr;

const OLD_TOKEN: &str = "the-operator-token";
const NEW_TOKEN: &str = "the-rotated-token";
/// SHA-256 of `OLD_TOKEN` and of `NEW_TOKEN`.
const OLD_DIGEST: &str = "da516aa0bded618a0a9b3b692c50bd1644e0aeec56dde3d086148c8f2a19d335";
const NEW_DIGEST: &str = "c44c628c2a69773f33ed14fc8cd3d371c9976215921f21ff34ffcc311675beb4";

/// The digest the host would compute for `token`: the real digest of the two known tokens, and a
/// digest no setting here holds for any other token.
fn host_digest(token: &[u8]) -> Sha256 {
    if token == OLD_TOKEN.as_bytes() {
        digest_bytes(OLD_DIGEST)
    } else if token == NEW_TOKEN.as_bytes() {
        digest_bytes(NEW_DIGEST)
    } else {
        [0xff; 32]
    }
}

fn configured(settings: &str) -> Digests {
    canonical_digests(settings.as_bytes())
        .expect("the settings are accepted")
        .expect("the canonical object")
}

/// What the plugin decides for the Bearer tokens presented on one request.
fn decide(digests: &Digests, bearers: &[&str]) -> Verdict {
    judge(bearers.iter().map(|token| token.as_bytes()), |token| {
        Ok::<bool, CryptoErr>(digests.matches_any(|entry| *entry == host_digest(token)))
    })
    .expect("the comparisons succeed")
}

fn overlap() -> Digests {
    configured(&format!(r#"{{"sha256":["{OLD_DIGEST}","{NEW_DIGEST}"]}}"#))
}

#[test]
fn promise_rotation_overlap_old_credential_is_admitted() {
    assert_eq!(decide(&overlap(), &[OLD_TOKEN]), Verdict::Identity);
}

#[test]
fn promise_rotation_overlap_new_credential_is_admitted() {
    assert_eq!(decide(&overlap(), &[NEW_TOKEN]), Verdict::Identity);
}

#[test]
fn promise_rotation_overlap_both_are_admitted_in_either_configured_order() {
    let reversed = configured(&format!(r#"{{"sha256":["{NEW_DIGEST}","{OLD_DIGEST}"]}}"#));
    for digests in [overlap(), reversed] {
        assert_eq!(decide(&digests, &[OLD_TOKEN]), Verdict::Identity);
        assert_eq!(decide(&digests, &[NEW_TOKEN]), Verdict::Identity);
    }
}

#[test]
fn promise_rotation_overlap_still_refuses_a_credential_that_is_neither() {
    assert_eq!(decide(&overlap(), &["some-other-token"]), Verdict::Reject);
    assert_eq!(decide(&overlap(), &[""]), Verdict::Reject);
}

#[test]
fn promise_rotation_overlap_is_only_while_both_digests_are_configured() {
    // Before the new credential is added: only the old one is admitted.
    let before = configured(&format!(r#"{{"sha256":"{OLD_DIGEST}"}}"#));
    assert_eq!(decide(&before, &[OLD_TOKEN]), Verdict::Identity);
    assert_eq!(decide(&before, &[NEW_TOKEN]), Verdict::Reject);
    // After the old one is dropped: only the new one is admitted.
    let after = configured(&format!(r#"{{"sha256":"{NEW_DIGEST}"}}"#));
    assert_eq!(decide(&after, &[NEW_TOKEN]), Verdict::Identity);
    assert_eq!(decide(&after, &[OLD_TOKEN]), Verdict::Reject);
}
