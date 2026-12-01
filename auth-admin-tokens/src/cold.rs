// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE COLD SIBLING of the request-path module (`verify`): the log lines and failures a request
//! raises off its success path (a line read as absent, a wrong credential, a digest the host could
//! not compute), kept out of line and outside the request-path marker.

use busbar_plugin_sdk::host::{level, CryptoErr, HostExt};
use busbar_plugin_sdk::typed::auth::Deny;
use busbar_plugin_sdk::typed::{failed, Fail};

/// The log line for an `authorization` value that is not header text (never the value).
pub(crate) const NOT_TEXT: &str =
    "admin token line authorization is not header text and is read as absent";

/// The log line for a Bearer that carries no token.
pub(crate) const NO_TOKEN: &str =
    "admin token line authorization carries no token and is read as absent";

/// Logs why an `authorization` line is read as absent ([`NOT_TEXT`] or [`NO_TOKEN`]).
#[cold]
#[inline(never)]
pub(crate) fn absent(h: &impl HostExt, why: &'static str) {
    h.log(level::INFO, why);
}

/// The refusal of a presented credential that does not match, logged without the token or the
/// digest.
#[cold]
#[inline(never)]
pub(crate) fn mismatch(h: &impl HostExt) -> Fail {
    h.log(level::INFO, "admin token refused: token mismatch");
    Deny::BadCredential.into()
}

/// The operational failure of a digest the host could not compute: `F_LIMIT` for a host limit,
/// `F_UNAVAILABLE` for any other error.
#[cold]
#[inline(never)]
pub(crate) fn digest_failed(error: CryptoErr) -> Fail {
    let code = match error {
        CryptoErr::Limit => failed::F_LIMIT,
        _ => failed::F_UNAVAILABLE,
    };
    Fail::failed_because(code, "admin token verification could not compute SHA-256")
}
