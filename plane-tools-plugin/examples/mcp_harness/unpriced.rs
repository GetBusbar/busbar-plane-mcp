// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Verifies the `h2-unpriced-refuses` fixture: startup warning for unpriced `bytes` and HTTP 409
//! `unpriced_class` refusal with no monetary figure.
#![allow(dead_code)]

use std::fs;
use std::path::Path;

use busbar_plugin_sdk::json::{JsonContainerTrait, JsonValueTrait, Value};
const _: () = {
    fn check<T: JsonContainerTrait + JsonValueTrait + ?Sized>() {}
    let _ = check::<Value>;
};

pub const WARNING: &str =
    "tools.rate_card has no configured rate for lane 'mcp_server:probe' billable class(es) bytes";
const UNPRICED: &str = "these classes remain unpriced";
const REFUSAL: &str =
    "usage cannot be priced: the rate card in force names no price for class `bytes` of `";
/// The generic ledger may qualify the lane with its plane key and unit separator.
const LANES: [&str; 2] = ["mcp_server:probe", "mcp\u{1f}mcp_server:probe"];
const MONETARY: [&str; 2] = ["spend_cents", "spend_micros"];

fn refused_lane(message: &str) -> Option<&str> {
    let lane = message.strip_prefix(REFUSAL)?.strip_suffix('`')?;
    (!lane.is_empty() && !lane.contains('`')).then_some(lane)
}

pub fn judge(status: &str, body: &Value, log: &str) -> Result<(), String> {
    if !log
        .lines()
        .any(|line| line.contains(WARNING) && line.contains(UNPRICED))
    {
        return Err(String::from(
            "startup did not warn about this lane's unpriced bytes",
        ));
    }
    if status != "409" {
        return Err(format!(
            "monetary usage read returned HTTP {status}, expected 409"
        ));
    }
    let error = body.get("error").filter(|e| e.as_object().is_some());
    let (Some(error), true) = (error, body.as_object().is_some()) else {
        return Err(String::from("monetary usage read has no error object"));
    };
    if error.get("code").and_then(|c| c.as_str()) != Some("unpriced_class") {
        return Err(String::from(
            "monetary usage read did not refuse with unpriced_class",
        ));
    }
    let lane = error
        .get("message")
        .and_then(|m| m.as_str())
        .and_then(refused_lane);
    if !lane.is_some_and(|lane| LANES.contains(&lane)) {
        return Err(String::from(
            "unpriced refusal did not name bytes on the probe lane",
        ));
    }
    if MONETARY
        .iter()
        .any(|key| body.get(*key).is_some() || error.get(*key).is_some())
    {
        return Err(String::from(
            "an unpriced refusal must not supply a monetary figure",
        ));
    }
    Ok(())
}

fn judged(args: &[String]) -> Result<(), String> {
    let [status, body, log] = args else {
        return Err(String::from(
            "usage: judge-unpriced <status> <usage.json> <busbar.log>",
        ));
    };
    let bytes = fs::read(Path::new(body)).map_err(|e| format!("{body}: {e}"))?;
    let body = busbar_plugin_sdk::json::parse_value(&bytes).map_err(|e| format!("{body}: {e}"))?;
    let log = fs::read_to_string(Path::new(log)).map_err(|e| format!("{log}: {e}"))?;
    judge(status, &body, &log)
}

pub fn run(args: &[String]) -> i32 {
    match judged(args) {
        Ok(()) => 0,
        Err(why) => {
            eprintln!("unpriced fixture: {why}");
            1
        }
    }
}
