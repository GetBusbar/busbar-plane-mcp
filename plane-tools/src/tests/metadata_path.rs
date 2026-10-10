// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

/// RFC 9728 protected-resource metadata discovery path for `mount_path`.
pub fn protected_resource_metadata_path(mount_path: &str) -> String {
    let path: String = format!("/.well-known/oauth-protected-resource{mount_path}");
    path
}
