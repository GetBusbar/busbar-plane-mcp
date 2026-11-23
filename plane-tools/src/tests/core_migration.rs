// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Read legacy fixtures through core's actual one-time conversion, then read plane policy.

use busbar_contract::json::{
    self, json, JsonContainerTrait as _, JsonValueMutTrait as _, JsonValueTrait as _, Value,
};

/// Core converts and judges legacy consent metadata before the plane ever sees a registration.
pub(crate) fn grammar(section: &Value) -> Result<crate::tools_config::ToolsCfg, String> {
    let section = converted(section)?;
    json::parse_foreign(&json::to_vec(&section).map_err(|e| e.to_string())?)
        .map_err(|e| e.to_string())
}

pub(crate) fn converted(section: &Value) -> Result<Value, String> {
    let scratch = Scratch::new();
    let path = scratch.0.join("config.yaml");
    let source = json!({"store": {"module": "sqlite"}, "tools": section});
    let source = busbar_contract::yaml::to_string(&json::to_yaml(&source).unwrap()).unwrap();
    std::fs::write(&path, source).unwrap();
    std::fs::write(scratch.0.join("providers.yaml"), "{}\n").unwrap();
    let mut facts = busbar_migrate::Facts::of_process(Vec::new(), Vec::new(), "BUSBAR_PROVIDERS");
    facts.env = |_| None;
    facts.cwd.clone_from(&scratch.0);
    let plan = busbar_migrate::plan(&busbar_migrate::Inputs::new(&path, &facts, &|_, _| Ok(())))
        .map_err(|e| e.to_string())?;
    let mut root: Value =
        busbar_contract::yaml::from_str(plan.planned()).map_err(|e| e.to_string())?;
    let mut section = root.as_object_mut().unwrap().remove(&"tools").unwrap();
    let section_default = section
        .get("upstream_credentials")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let section_default = section_default.as_deref();
    for (name, def) in section.as_object_mut().unwrap() {
        if matches!(name, "hooks" | "upstream_credentials") {
            continue;
        }
        if let Some(fields) = def.as_object_mut() {
            // As in the plane's production reader, the host-owned form is opaque plane input.
            let exchanges_token = fields.contains_key(&"auth")
                && fields
                    .get(&"upstream_credentials")
                    .and_then(Value::as_str)
                    .or(section_default)
                    != Some("connection");
            fields.remove(&"auth");
            fields.remove(&"aud");
            if exchanges_token {
                fields.insert("exchanges_token", true);
            }
            fields.insert("core_upstream", true);
        }
    }
    Ok(section)
}

struct Scratch(std::path::PathBuf);

impl Scratch {
    fn new() -> Self {
        let base = std::env::var_os("BUSBAR_TEST_TMP")
            .map_or_else(std::env::temp_dir, std::path::PathBuf::from);
        std::fs::create_dir_all(&base).unwrap();
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = base.join(format!("mcp-core-migration-{}-{stamp}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).unwrap();
    }
}
