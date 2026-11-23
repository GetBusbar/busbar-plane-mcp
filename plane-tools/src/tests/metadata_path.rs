// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The metadata-path oracle used by the claims tests.

/// THE DISCOVERY PATH FOR A GIVEN MOUNT (RFC 9728: the well-known segment, then the mount).
pub fn protected_resource_metadata_path(mount_path: &str) -> String {
    let path: String = format!("/.well-known/oauth-protected-resource{mount_path}");
    path
}
