// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Serialization and route expectations used only by tests.

/// An OAuth-style error object (`{"error", "error_description"}`), serialized from borrowed words:
/// what the two body constants below are the written bytes of (a test holds them to it).
#[derive(serde::Serialize)]
pub(crate) struct OAuthError<'a> {
    pub(crate) error: &'a str,
    pub(crate) error_description: &'a str,
}

/// The trust verbs the plane serves on the admin mount, relative to it: `(verb, target)`.
pub const ADMIN_VERBS: &[(&str, &str)] = &[
    ("POST", "/tools/{name}/connect"),
    ("GET", "/tools/{name}/changes"),
    ("GET", "/tools/{name}/health"),
];
