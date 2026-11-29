// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Judge the H2 fixture `h2-unpriced-refuses` (not yet ported).
#![allow(dead_code)]

use busbar_contract::json::Value;

pub fn judge(_status: &str, _body: &Value, _log: &str) -> Result<(), String> {
    Ok(())
}

pub fn run(_args: &[String]) -> i32 {
    2
}
