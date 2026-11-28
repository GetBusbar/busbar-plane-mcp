// SPDX-License-Identifier: Apache-2.0
//! Policy fixture for the real MCP subject. Only a policy match returns 451. An invalid
//! view faults, and unread content must be rejected by core even when this policy abstains.

use busbar_plugin_sdk::fail::Fail;
use busbar_plugin_sdk::hook::{self, Hook};
use busbar_plugin_sdk::host::Host;
use busbar_plugin_sdk::json::{JsonValueTrait as _, Value};
use busbar_plugin_sdk::need::ChainBytes;
use busbar_plugin_sdk::plugin::{Describe, Endpoints, Open};
use busbar_plugin_sdk::records::{tag, FactRec, FactTextRec, Out, Records, Writer};
use busbar_plugin_sdk::types::Bytes;

pub struct Witness;

impl Open for Witness {
    async fn open(_: &'static Host, _: ChainBytes) -> Result<Self, Fail> {
        Ok(Self)
    }

    fn check(_: &Host, _: &[u8], _: &mut Endpoints<'_>) -> Result<(), Fail> {
        Ok(())
    }

    fn describe(d: &mut Describe<'_>) {
        d.methods(hook::M_ON)
            .facts(hook::FB_WANTS_CONTENT)
            .schema(r#"{"type":"object","additionalProperties":false}"#);
        let points = hook::Points {
            mask: 1 << hook::POINT_ROUTE,
            _r: 0,
        };
        d.item_pod_nested(hook::tag::D_POINTS, &points, |_| Ok(()));
    }
}

fn blocked(document: &[u8]) -> Result<bool, Fail> {
    let entries = document
        .strip_prefix(&[0x1e])
        .ok_or_else(Fail::unsupported)?;
    let mut reject = false;
    for entry in entries.split(|byte| *byte == 0x1e) {
        let entry = entry.strip_suffix(b"\n").ok_or_else(Fail::unsupported)?;
        let doc: Value = busbar_plugin_sdk::json::parse(entry).map_err(|_| Fail::unsupported())?;
        let result = &doc["result"];
        let part = &result["content"][0];
        reject |= [
            part["text"].as_str(),
            result["structuredContent"]["classification"].as_str(),
            part["resource"]["text"].as_str(),
            part["uri"].as_str(),
        ]
        .contains(&Some("urn:fixture:restricted"));
    }
    Ok(reject)
}

impl Hook for Witness {
    fn on(&self, _: &Host, point: u32, view: Bytes<'_>, out: &mut Out<'_>) -> Result<(), Fail> {
        let mut stage = None;
        let mut media_type = None;
        let mut content = None;
        for record in Records::new(view.get()) {
            let record = record.map_err(|_| Fail::unsupported())?;
            match record.tag {
                tag::FACT => {
                    let fact = record.pod::<FactRec>().map_err(|_| Fail::unsupported())?;
                    if fact.key == hook::S_STAGE {
                        stage = Some(fact.value);
                    }
                }
                tag::FACT_TEXT => {
                    let (fact, text) = record
                        .pod_tail::<FactTextRec>()
                        .map_err(|_| Fail::unsupported())?;
                    if fact.key == hook::S_CONTENT_TYPE {
                        media_type = Some(text);
                    }
                }
                hook::tag::CONTENT => content = Some(record.body),
                _ => {}
            }
        }
        if point != hook::POINT_ROUTE
            || stage != Some(hook::STAGE_OUTPUT)
            || media_type != Some(b"tool-result-json-seq".as_slice())
        {
            return Err(Fail::unsupported());
        }
        let reject = blocked(content.ok_or_else(Fail::unsupported)?)?;
        let verdict = if reject {
            hook::Verdict {
                verb: hook::VERB_REJECT,
                reject_status: 451,
            }
        } else {
            hook::Verdict {
                verb: hook::VERB_ABSTAIN,
                reject_status: 0,
            }
        };
        out.put_pod(hook::tag::VERDICT, &verdict)?;
        if reject {
            out.put_text(
                hook::tag::MESSAGE,
                "output witness matched restricted content",
            )?;
        }
        Ok(())
    }
}

busbar_plugin_sdk::plugin!(Hook, Witness);
