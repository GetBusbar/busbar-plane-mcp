// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Tools-section parsing shared by the plane's tests.

use crate::tools_config::ToolsCfg;

/// The bare `tools:` section, as bytes (what the tests state a section as): read and judged as `open`
/// reads and judges it. An empty blob is the empty section.
///
/// # Errors
///
/// The first rule the section breaks, in the grammar's words.
pub fn read_tools_section(settings: &[u8]) -> Result<ToolsCfg, String> {
    if settings.is_empty() {
        return Ok(ToolsCfg::default());
    }
    // Through `parse_foreign`: the section split reads each registration as a foreign YAML value.
    let cfg =
        busbar_contract::json::parse_foreign::<ToolsCfg>(settings).map_err(|e| e.to_string())?;
    crate::tools_config::validate_published_names(&cfg)?;
    Ok(cfg)
}
