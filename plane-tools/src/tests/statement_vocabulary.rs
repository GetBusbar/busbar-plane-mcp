// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

#[derive(serde::Serialize)]
pub(crate) struct OAuthError<'a> {
    pub(crate) error: &'a str,
    pub(crate) error_description: &'a str,
}

pub const ADMIN_VERBS: &[(&str, &str)] = &[
    ("POST", "/tools/{name}/connect"),
    ("GET", "/tools/{name}/changes"),
    ("GET", "/tools/{name}/health"),
];
