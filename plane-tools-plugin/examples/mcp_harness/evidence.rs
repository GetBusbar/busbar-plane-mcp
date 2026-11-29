// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Read scenario identities and scored checks from the pinned official MCP suite (not yet ported).
#![allow(dead_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Server,
    Client,
}

pub fn server_listing(
    _text: &str,
    _revision: &str,
    _selector: &str,
) -> Result<(BTreeSet<String>, BTreeSet<String>), String> {
    Ok((BTreeSet::new(), BTreeSet::new()))
}

pub fn check_client_roster(
    _log: &str,
    _suite: &str,
    _identities: &BTreeSet<String>,
) -> Result<(), String> {
    Ok(())
}

pub fn stamp_start(_name: &str) -> Option<usize> {
    None
}

pub fn scenario_results(
    _role: Role,
    _directory: &Path,
) -> Result<BTreeMap<String, PathBuf>, String> {
    Ok(BTreeMap::new())
}

pub fn coverage(
    _expected: &BTreeSet<String>,
    _unscored: &BTreeSet<String>,
    _results: &BTreeMap<String, PathBuf>,
) -> Result<Vec<String>, String> {
    Ok(Vec::new())
}

pub fn passed(_role: Role, _counts: &[u64; 5]) -> bool {
    false
}

pub fn summarize(
    _role: Role,
    _results: &BTreeMap<String, PathBuf>,
    _label: &str,
    _failures: Option<&Path>,
) -> (String, Vec<String>) {
    (String::new(), Vec::new())
}

pub fn run(_args: &[String]) -> i32 {
    2
}
