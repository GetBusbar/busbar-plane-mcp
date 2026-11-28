// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use busbar_plugin_sdk::plane as p;
use busbar_plugin_sdk::records::{Reply, Writer};
use busbar_ports::codec::plane::encode_refusal;

/// The address core minted for alice's consent to `gh` (`RF_CONNECT_URL`): opaque to the plane, rendered as is.
pub(super) const CONNECT_URL: &str =
    "https://gateway.example.com/auth/connect?id=q9Zx-3_kWm0aVb7cYd1eFg2hIj4kLm5n";

pub(super) fn connection_refusal(url: Option<&str>) -> Reply {
    let mut error = Reply::new();
    encode_refusal(
        &mut error,
        403,
        busbar_plugin_sdk::fail::refused::R_CONNECT_REQUIRED,
        "a connection to the upstream is required",
    )
    .expect("a refusal fits");
    if let Some(url) = url {
        error
            .put_text(p::tag::RF_CONNECT_URL, url)
            .expect("the URL fits");
    }
    error
}
