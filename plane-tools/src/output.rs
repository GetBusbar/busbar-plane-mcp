// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The result half of the invocation IR. Dialect decoding raises an answer once; screening
//! serializes these semantic fields as RFC 7464 records, never relaying the envelope bytes.

use crate::raw::Raw;
use busbar_plugin_sdk::fail::Fail;
use busbar_plugin_sdk::plane::tag;
use busbar_plugin_sdk::records::{Out, Writer};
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

/// Read as one map: `content` and `structuredContent` are the named members, every other member is kept as it
/// came (a derived `flatten` buffers each unknown key and value through serde's content tree, which copies).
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

pub(crate) fn state(answer: Option<&Answer>, out: &mut Out<'_>) -> Result<(), Fail> {
    let Some(answer) = answer else {
        out.put(tag::OUTPUT_UNREAD, &[])?;
        return Ok(());
    };
    if answer.result.as_ref().is_some_and(ResultBody::unread) {
        out.put(tag::OUTPUT_UNREAD, &[])?;
    }
    let mut document = busbar_plugin_sdk::secure::SecureVec::default();
    document
        .write_all(&[0x1e])
        .map_err(|_| Fail::unsupported())?;
    busbar_plugin_sdk::json::to_writer(&mut document, answer).map_err(|_| Fail::unsupported())?;
    document.write_all(b"\n").map_err(|_| Fail::unsupported())?;
    out.put(tag::OUTPUT, &document)?;
    Ok(())
}
