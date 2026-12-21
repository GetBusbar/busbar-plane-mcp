// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use busbar_plugin_sdk::json::{JsonContainerTrait, JsonValueTrait, Value};
const _: () = {
    fn check<T: JsonContainerTrait + JsonValueTrait + ?Sized>() {}
    let _ = check::<Value>;
};
use std::path::Path;

fn check_sources(dir: &Path) {
    for entry in std::fs::read_dir(dir).expect("plane source directory") {
        let path = entry.expect("source entry").path();
        if path.is_dir() {
            check_sources(&path);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            let source = std::fs::read_to_string(&path).expect("Rust source");
            assert!(
                !source
                    .split(|ch: char| !(ch.is_ascii_alphanumeric() || ch == '_' || ch == ':'))
                    .any(|token| token.trim_start_matches("::").starts_with("ring::")),
                "{} bypasses the crypto facade",
                path.display()
            );
        }
    }
}

#[test]
fn request_digests_use_the_swappable_crypto_facade() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    check_sources(&root.join("src"));
    let output = std::process::Command::new(env!("CARGO"))
        .current_dir(root)
        .args([
            "metadata",
            "--no-deps",
            "--offline",
            "--locked",
            "--format-version",
            "1",
        ])
        .output()
        .expect("read declared Cargo dependencies");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let metadata: Value =
        busbar_plugin_sdk::json::parse(&output.stdout).expect("Cargo package metadata");
    let plane = metadata["packages"]
        .as_array()
        .expect("workspace packages")
        .iter()
        .find(|pkg| pkg["name"] == env!("CARGO_PKG_NAME"))
        .expect("plane package");
    for dep in plane["dependencies"]
        .as_array()
        .expect("declared dependencies")
    {
        assert_ne!(
            dep["name"].as_str(),
            Some("ring"),
            "the plane must use the shared crypto facade"
        );
    }
}
