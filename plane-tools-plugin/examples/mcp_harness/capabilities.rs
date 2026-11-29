// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Refuse suites whose isolated runtime was not provisioned by the controller (not yet ported).
#![allow(dead_code)]

use std::path::Path;

pub const SCHEMA: &str = "busbar.conformance.capabilities/1";

pub fn unavailable(_path: &Path, _repo: &str, _source: &str, _suite: &str) -> Option<String> {
    None
}

pub fn verdict(_suite: &str, _why: &str) -> String {
    String::new()
}

pub fn run(_args: &[String]) -> i32 {
    2
}
