// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Verifies documented INFO log lines on rejection, malformed Bearer lines, and migration, plus
//! operational error detail when SHA-256 fails during legacy token migration.

mod golden;

use std::sync::Mutex;

use busbar_plugin_sdk::auth as aw;
use busbar_plugin_sdk::fail::failed;
use busbar_plugin_sdk::ffi::host::OpenAnswer;
use busbar_plugin_sdk::ffi::image::Admitted;
use busbar_plugin_sdk::host::{crypto_status, level, Host};
use busbar_plugin_sdk::host_side::entry;
use busbar_plugin_sdk::host_side::host_vt::{
    host, set_log_level, set_log_sink, CryptoOut, HostCrypto, Req, StreamDigest,
};
use busbar_plugin_sdk::host_side::watch::ENTRY_OPEN;
use busbar_plugin_sdk::types::Status;

use golden::AuthCall;

const TOK: &str =
    r#"{"sha256":"746f6b0000000000000000000000000000000000000000000000000000000000"}"#;

const FAIL_TAG: u16 = 0x0002;

static CAPTURED: Mutex<Vec<(u32, String)>> = Mutex::new(Vec::new());

fn record_log(_slot: Option<u32>, lvl: u32, _error: u32, msg: &str) {
    CAPTURED
        .lock()
        .expect("log capture lock")
        .push((lvl, msg.to_owned()));
}

fn take_logs() -> Vec<(u32, String)> {
    let mut guard = CAPTURED.lock().expect("log capture lock");
    std::mem::take(&mut *guard)
}

fn call<'a>(headers: &'a [(&'a str, &'a [u8])]) -> AuthCall<'a> {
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

struct UnavailableCrypto;

impl HostCrypto for UnavailableCrypto {
    fn crypto(_r: &Req<'_>) -> CryptoOut {
        CryptoOut::status(crypto_status::UNAVAILABLE)
    }
    fn random(_out: &mut [u8]) -> Result<(), u32> {
        Err(crypto_status::UNAVAILABLE)
    }
    fn hmac_sha256_parts(_key: &[u8], _parts: &[&[u8]]) -> Result<[u8; 32], u32> {
        Err(crypto_status::UNAVAILABLE)
    }
    fn digest_stream(_: u32) -> Result<Box<dyn StreamDigest>, u32> {
        Err(crypto_status::UNAVAILABLE)
    }
}

static UNAVAILABLE_HOST: Host = host::<UnavailableCrypto>();

fn fail_detail(bytes: &[u8]) -> (u32, u32, String) {
    assert!(bytes.len() >= 16, "FAIL record must hold header and body");
    let tag = u16::from_ne_bytes([bytes[0], bytes[1]]);
    let len = u32::from_ne_bytes(bytes[4..8].try_into().expect("4 bytes")) as usize;
    assert_eq!(tag, FAIL_TAG, "expected FAIL record");
    let body = &bytes[8..8 + len];
    let status = u32::from_ne_bytes(body[0..4].try_into().expect("status"));
    let code = u32::from_ne_bytes(body[4..8].try_into().expect("code"));
    let text = std::str::from_utf8(&body[8..])
        .expect("utf8 fail detail")
        .to_owned();
    (status, code, text)
}

#[test]
fn documented_log_lines_and_migration_hash_failure_are_emitted() {
    set_log_sink(record_log);
    set_log_level(level::INFO);

    let plugin = &busbar_auth_admin_tokens::PLUGIN;
    let mut block = golden::answer_block();

    // Valid token and another scheme emit no logs.
    let _ = golden::auth(
        &mut block,
        plugin,
        TOK.as_bytes(),
        &[
            call(&[("authorization", b"Bearer tok")]),
            call(&[("authorization", b"Basic dG9rOg==")]),
        ],
        |_| Vec::new(),
    );
    assert!(
        take_logs().is_empty(),
        "valid Bearer and non-Bearer schemes must not log"
    );

    // Wrong token logs token mismatch without echoing the presented token.
    let _ = golden::auth(
        &mut block,
        plugin,
        TOK.as_bytes(),
        &[call(&[("authorization", b"Bearer wrong-secret-value")])],
        |_| Vec::new(),
    );
    assert_eq!(
        take_logs(),
        vec![(
            level::INFO,
            "admin token refused: token mismatch".to_owned()
        )]
    );

    // Blank Bearer logs NO_TOKEN.
    let _ = golden::auth(
        &mut block,
        plugin,
        TOK.as_bytes(),
        &[call(&[("authorization", b"Bearer ")])],
        |_| Vec::new(),
    );
    assert_eq!(
        take_logs(),
        vec![(
            level::INFO,
            "admin token line authorization carries no token and is read as absent".to_owned()
        )]
    );

    // Non-header-text Authorization line logs NOT_TEXT.
    let _ = golden::auth(
        &mut block,
        plugin,
        TOK.as_bytes(),
        &[call(&[("authorization", b"Bearer \xff")])],
        |_| Vec::new(),
    );
    assert_eq!(
        take_logs(),
        vec![(
            level::INFO,
            "admin token line authorization is not header text and is read as absent".to_owned()
        )]
    );

    // Legacy literal token migration logs conversion at INFO without echoing the token.
    let _ = golden::auth(&mut block, plugin, br#"{"token":"tok"}"#, &[], |_| {
        Vec::new()
    });
    assert_eq!(
        take_logs(),
        vec![(
            level::INFO,
            "settings.token: the literal admin token was replaced by its SHA-256 digest at settings.sha256"
                .to_owned()
        )]
    );

    // A host SHA-256 failure during legacy literal migration returns FAILED with an explanation.
    let image = Admitted::linked(plugin).expect("linked image");
    let (status, bytes) = entry::guard_fixed(2, ENTRY_OPEN, &mut block, |lease| {
        let status = match image.open::<aw::Marker>(
            &UNAVAILABLE_HOST,
            br#"{"token":"tok"}"#.to_vec(),
            0,
            lease,
        ) {
            OpenAnswer::Done(status, _) => status,
            OpenAnswer::Chain(_) => panic!("literal token migration should not chain"),
        };
        (status, lease.with_answer(<[u8]>::to_vec))
    })
    .expect("entry guard ran");
    assert_eq!(status, Status::FAILED);
    let (fail_status, fail_code, detail) = fail_detail(&bytes);
    assert_eq!(fail_status, Status::FAILED.0);
    assert_eq!(fail_code, failed::F_UNAVAILABLE);
    assert_eq!(detail, "admin token migration could not compute SHA-256");
}
