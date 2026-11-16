// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Cold failure and rejection logging called off the `verify` success path.

use busbar_plugin_sdk::host::{level, CryptoErr, HostExt};
use busbar_plugin_sdk::typed::auth::Deny;
use busbar_plugin_sdk::typed::{failed, Fail};

pub(crate) const NOT_TEXT: &str =
    "admin token line authorization is not header text and is read as absent";

pub(crate) const NO_TOKEN: &str =
    "admin token line authorization carries no token and is read as absent";

#[cold]
#[inline(never)]
pub(crate) fn absent(h: &impl HostExt, why: &'static str) {
    h.log(level::INFO, why);
}

#[cold]
#[inline(never)]
pub(crate) fn mismatch(h: &impl HostExt) -> Fail {
    h.log(level::INFO, "admin token refused: token mismatch");
    Deny::BadCredential.into()
}

#[cold]
#[inline(never)]
pub(crate) fn digest_failed(error: CryptoErr) -> Fail {
    let code = match error {
        CryptoErr::Limit => failed::F_LIMIT,
        _ => failed::F_UNAVAILABLE,
    };
    Fail::failed_because(code, "admin token verification could not compute SHA-256")
}

#[cold]
#[inline(never)]
pub(crate) fn migration_digest_failed(error: CryptoErr) -> Fail {
    let code = match error {
        CryptoErr::Limit => failed::F_LIMIT,
        _ => failed::F_UNAVAILABLE,
    };
    Fail::failed_because(code, "admin token migration could not compute SHA-256")
}
