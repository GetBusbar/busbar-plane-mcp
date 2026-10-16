// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The result half of the invocation IR. Dialect decoding raises an answer once; screening
//! serializes these semantic fields as RFC 7464 records, never relaying the envelope bytes.

use crate::raw::Raw;
use busbar_plugin_sdk::fail::Fail;
use busbar_plugin_sdk::plane::tag;
use busbar_plugin_sdk::records::Writer;
use serde::de::{Error as _, MapAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use std::collections::BTreeMap;
use std::io::Write as _;

pub(crate) const CONTENT_TYPE: &str = "tool-result-json-seq";

#[derive(Debug, Deserialize, Serialize)]
pub(crate) struct Answer {
    #[serde(skip_serializing_if = "Option::is_none")]
    result: Option<ResultBody>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<Raw>,
}

#[derive(Debug, Serialize)]
struct ResultBody {
    #[serde(skip_serializing_if = "Option::is_none")]
    content: Option<Vec<Raw>>,
    #[serde(rename = "structuredContent", skip_serializing_if = "Option::is_none")]
    structured_content: Option<Raw>,
    #[serde(flatten)]
    fields: BTreeMap<String, Raw>,
}

// Hand-written to avoid serde's `flatten` buffering unknown entries through a content tree.
impl<'de> Deserialize<'de> for ResultBody {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Members;

        impl<'de> Visitor<'de> for Members {
            type Value = ResultBody;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a tool result object")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<ResultBody, A::Error> {
                let mut content: Option<Option<Vec<Raw>>> = None;
                let mut structured_content: Option<Option<Raw>> = None;
                let mut fields = BTreeMap::new();
                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "content" => {
                            if content.is_some() {
                                return Err(A::Error::duplicate_field("content"));
                            }
                            content = Some(map.next_value()?);
                        }
                        "structuredContent" => {
                            if structured_content.is_some() {
                                return Err(A::Error::duplicate_field("structuredContent"));
                            }
                            structured_content = Some(map.next_value()?);
                        }
                        _ => {
                            fields.insert(key, map.next_value()?);
                        }
                    }
                }
                Ok(ResultBody {
                    content: content.flatten(),
                    structured_content: structured_content.flatten(),
                    fields,
                })
            }
        }

        deserializer.deserialize_map(Members)
    }
}

impl ResultBody {
    fn unread(&self) -> bool {
        self.content.as_ref().is_some_and(|items| {
            items.iter().any(|item| {
                match item.text_at("/type").as_deref() {
                    Some("text") => item.text_at("/text").is_none(),
                    Some("resource_link") => item.text_at("/uri").is_none(),
                    Some("resource") => {
                        item.has("/resource/blob") || item.text_at("/resource/text").is_none()
                    }
                    // Binary content and future content kinds cannot be screened as text.
                    _ => true,
                }
            })
        })
    }
}

/// Raise the dialect answer at the upstream decoder boundary, before any client rendering.
pub(crate) fn raise(body: &[u8]) -> Option<Answer> {
    let mut answer = busbar_plugin_sdk::json::parse::<Answer>(body).ok()?;
    let result = answer.result.as_mut()?;
    result
        .fields
        .entry("resultType".into())
        .or_insert_with(|| Raw::of(&"complete"));
    Some(answer)
}

impl Answer {
    fn estimated_json_len(&self) -> usize {
        let mut len = 64usize;
        if let Some(error) = &self.error {
            len = len.saturating_add(error.as_bytes().len());
        }
        if let Some(result) = &self.result {
            if let Some(content) = &result.content {
                for item in content {
                    len = len.saturating_add(item.as_bytes().len().saturating_add(1));
                }
            }
            if let Some(sc) = &result.structured_content {
                len = len.saturating_add(sc.as_bytes().len());
            }
            for (k, v) in &result.fields {
                len = len
                    .saturating_add(k.len().saturating_add(v.as_bytes().len()).saturating_add(4));
            }
        }
        len
    }
}

pub(crate) fn state(answer: Option<&Answer>, out: &mut impl Writer) -> Result<(), Fail> {
    let Some(answer) = answer else {
        out.put(tag::OUTPUT_UNREAD, &[])?;
        return Ok(());
    };
    if answer.result.as_ref().is_some_and(ResultBody::unread) {
        out.put(tag::OUTPUT_UNREAD, &[])?;
    }
    let mut document =
        busbar_plugin_sdk::secure::SecureVec::with_capacity(answer.estimated_json_len())
            .map_err(|_| Fail::unsupported())?;
    document
        .write_all(&[0x1e])
        .map_err(|_| Fail::unsupported())?;
    busbar_plugin_sdk::json::to_writer(&mut document, answer).map_err(|_| Fail::unsupported())?;
    document.write_all(b"\n").map_err(|_| Fail::unsupported())?;
    out.put(tag::OUTPUT, &document)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use busbar_plugin_sdk::records::{Records, Reply};

    #[test]
    fn state_emits_rfc7464_record_and_unread_flags() {
        let mut empty = Reply::new();
        state(None, &mut empty).unwrap();
        let tags: Vec<u16> = Records::new(empty.as_bytes())
            .map(|r| r.unwrap().tag)
            .collect();
        assert_eq!(tags, vec![tag::OUTPUT_UNREAD]);

        let answer = raise(
            br#"{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"ok"}]}}"#,
        )
        .expect("raised answer");
        let mut reply = Reply::new();
        state(Some(&answer), &mut reply).unwrap();
        let recs: Vec<_> = Records::new(reply.as_bytes()).map(|r| r.unwrap()).collect();
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0].tag, tag::OUTPUT);
        assert_eq!(recs[0].body.first(), Some(&0x1e));
        assert_eq!(recs[0].body.last(), Some(&b'\n'));
        let payload: busbar_plugin_sdk::json::Value =
            busbar_plugin_sdk::json::parse(&recs[0].body[1..recs[0].body.len() - 1]).unwrap();
        assert_eq!(payload["result"]["resultType"], "complete");
        assert_eq!(payload["result"]["content"][0]["text"], "ok");

        let binary = raise(
            br#"{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"image","data":"AA=="}]}}"#,
        )
        .expect("binary answer");
        let mut binary_reply = Reply::new();
        state(Some(&binary), &mut binary_reply).unwrap();
        let binary_tags: Vec<u16> = Records::new(binary_reply.as_bytes())
            .map(|r| r.unwrap().tag)
            .collect();
        assert_eq!(binary_tags, vec![tag::OUTPUT_UNREAD, tag::OUTPUT]);
    }
}
