// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A CALLER'S UPSTREAM CONNECTION IS CORE'S, PURE (E01 D7, CONNECT-URL). Core keeps the grant (consent, PKCE,
//! the token exchange, refresh, revocation) and serves the consent itself at its own `/auth/connect`. When a
//! caller-mode binding holds no connection for the verified caller, core fails the exchange with `P_ERROR`
//! carrying `REFUSAL R_CONNECT_REQUIRED`, and, when core mints an address, `RF_CONNECT_URL` where that caller consents.
//! The plane states no `CONNECT` and serves none of the 1.5.5 `connections/*` verbs; it reads the address here
//! and hands it to the caller as is (MCP 2025-11-25 URL-mode elicitation, `-32042`). It never parses, rewrites,
//! stores or logs it.

use busbar_plugin_abi::fail::refused::R_CONNECT_REQUIRED;
use busbar_plugin_abi::plane::{tag, RefusalRec};
use busbar_plugin_abi::records::Records;

/// The longest `RF_CONNECT_URL` (ABI E01-NAMES: a TEXT absolute URL of at most 2,048 bytes).
pub(crate) const CONNECT_URL_MAX: usize = 2048;

/// A recognized core refusal. Core may be unable to mint an address for this caller.
pub(crate) struct Required<'a> {
    pub url: Option<&'a str>,
}

pub(crate) fn required(bytes: &[u8]) -> Option<Required<'_>> {
    let mut required = None;
    for rec in Records::new(bytes).flatten() {
        match rec.tag {
            tag::REFUSAL => {
                let (head, _) = rec.pod_tail::<RefusalRec>().ok()?;
                required = (head.code == R_CONNECT_REQUIRED).then_some(Required { url: None });
            }
            tag::RF_CONNECT_URL => {
                if let Some(ref mut refusal) = required {
                    refusal.url = std::str::from_utf8(rec.body)
                        .ok()
                        .filter(|url| !url.is_empty() && url.len() <= CONNECT_URL_MAX);
                }
            }
            _ => {}
        }
    }
    required
}
