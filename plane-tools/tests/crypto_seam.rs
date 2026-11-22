// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

#[test]
fn request_digests_use_the_swappable_crypto_facade() {
    for (name, source) in [
        ("ask", include_str!("../src/ask.rs")),
        ("apps", include_str!("../src/apps.rs")),
        ("lib", include_str!("../src/lib.rs")),
    ] {
        assert!(
            !source
                .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == ':'))
                .any(|token| token.trim_start_matches("::").starts_with("ring::")),
            "{name} bypasses the crypto facade"
        );
    }
    assert!(!include_str!("../Cargo.toml").contains("ring ="));
}
