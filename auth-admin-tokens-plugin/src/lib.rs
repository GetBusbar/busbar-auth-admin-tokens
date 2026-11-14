// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The `admin-tokens` admin-auth module as a droppable `kind: auth` plugin: the logic crate
//! exposes only its ABI entry, and its door (`busbar_auth_admin_tokens::door`) exported as this image's
//! ONE symbol, `busbar_plugin_door` (`export_door!`). The logic crate holds no `unsafe` and exports
//! nothing, so a build that links it carries no door symbol.

#![deny(unsafe_code)]
#![deny(missing_docs)]

pub use busbar_auth_admin_tokens::{door, MACRO_DOOR};

/// The exported door: the macro's `#[no_mangle]` symbol is the one exemption.
// busbar:request-path
#[cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
mod exported {
    #[expect(
        unsafe_code,
        reason = "boot: export_door! emits the image's one #[no_mangle] door symbol"
    )]
    busbar_contract::export_door!(busbar_auth_admin_tokens::door);
}
