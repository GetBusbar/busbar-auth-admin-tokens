// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The `admin-tokens` admin-auth module as a droppable `kind: auth` plugin: the logic crate exposes
//! only its `PLUGIN` header, exported here as this image's ONE symbol, `busbar_plugin` (`export!`, which compiles under `#![forbid(unsafe_code)]`: rustc does not apply the unsafe-code lint inside another crate's macro expansion). The logic crate holds no `unsafe` and exports nothing,
//! so a build that links it carries no symbol.

#![deny(missing_docs)]
#![forbid(unsafe_code)]
#![doc(test(attr(forbid(unsafe_code))))]

busbar_plugin_sdk::export!(busbar_auth_admin_tokens::PLUGIN);
