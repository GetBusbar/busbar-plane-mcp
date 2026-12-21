// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use crate::tools_config::ToolsCfg;

pub fn read_tools_section(settings: &[u8]) -> Result<ToolsCfg, String> {
    if settings.is_empty() {
        return Ok(ToolsCfg::default());
    }
    let cfg = ToolsCfg::read(settings)?;
    crate::tools_config::validate_published_names(&cfg)?;
    Ok(cfg)
}
