// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Extracts core-minted consent URLs from `R_CONNECT_REQUIRED` refusals for MCP 2025-11-25
//! URL-mode elicitation (`-32042`). Passed through verbatim without parsing, storing, or logging.

use busbar_plugin_sdk::fail::refused::R_CONNECT_REQUIRED;
use busbar_plugin_sdk::plane::{tag, RefusalRec};
use busbar_plugin_sdk::records::Records;

pub(crate) const CONNECT_URL_MAX: usize = 2048;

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
