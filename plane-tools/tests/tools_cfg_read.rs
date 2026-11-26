// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE 2A-MOVE CONDITION: `ToolsCfg` is read only through `ToolsCfg::read` (the engine's
//! `read_section`, then the plane's rules outside serde), so no second path can judge the section
//! inside serde and mask a refusal as the facade's fixed text.

use std::path::Path;

fn scan(dir: &Path, forbidden: &[String]) {
    for entry in std::fs::read_dir(dir).expect("source directory") {
        let path = entry.expect("source entry").path();
        if path.is_dir() {
            scan(&path, forbidden);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            let source = std::fs::read_to_string(&path).expect("Rust source");
            for pattern in forbidden {
                assert!(
                    !source.contains(pattern.as_str()),
                    "{} reads the tools section by `{pattern}`: read it through ToolsCfg::read",
                    path.display()
                );
            }
        }
    }
}

#[test]
fn tools_cfg_is_read_only_through_tools_cfg_read() {
    let name = ["Tools", "Cfg"].concat();
    let forbidden = vec![
        format!("::<{name}>"),
        format!("::<{name},"),
        format!("{name}::deserialize"),
        ["split", "_section"].concat(),
    ];
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    scan(&root.join("src"), &forbidden);
    scan(&root.join("tests"), &forbidden);
    scan(&root.join("../plane-tools-plugin/src"), &forbidden);
    let source = std::fs::read_to_string(root.join("src/tools_config.rs")).expect("tools_config");
    assert!(
        source.contains(&["read", "_section::<McpServerDefCfg>"].concat()),
        "ToolsCfg::read goes through the engine's read_section"
    );
}
