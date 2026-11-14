// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE TWO READS ANSWERED FROM THE SECTION: `prompts/get` and `resources/read`. No upstream is
//! contacted; the content is the operator's own, with the caller's text substituted into it and the
//! whole passed through the markup strip after substitution, never before.
//!
//! Pure: the request's params, the generation's [`Catalogue`] and the caller's `admit` predicate
//! in; the answer's bytes or its refusal out. A prompt that asks its caller for input first
//! ([`PromptEntry::ask_caller`]) reaches [`prompts_get`] only once that exchange let it through.
//!
//! The answers and the refusals are the served engine's: a missing member is `400` + `-32602`;
//! resources not found and not granted are one `404` + `-32602`; a uri two reachable approvals answer is
//! `409` + `-32000` naming them.

use std::borrow::Cow;
use std::cell::Cell;
use std::collections::BTreeMap;

use serde::ser::{Error as _, SerializeSeq, Serializer};
use serde::Serialize;
use serde_json::{json, Value};

use crate::answer::complete_typed;
use crate::call::error;
use crate::catalogue::{
    Catalogue, Lookup, PromptEntry, ResourceEntry, ResourceTemplateEntry, CACHE_SCOPE, CACHE_TTL_MS,
};
use crate::codec::{CODE_INVALID_PARAMS, CODE_REFUSED, RESULT_TYPE_COMPLETE};
use crate::sanitize::normalise;
use crate::tool_arrival::Refusal;
use crate::tools_config::PromptContentCfg;

/// The status of a read that names nothing the caller may see.
const STATUS_NOT_FOUND: u32 = 404;
const MAX_RENDER_BYTES: usize = 8 * 1024 * 1024;
const MAX_READ_SELECTOR_BYTES: usize = 8192;

fn render_refusal(id: &Value) -> Refusal {
    error(
        crate::checks::STATUS,
        id,
        CODE_INVALID_PARAMS,
        "The requested content exceeds the rendering byte limit.".into(),
        None,
    )
}
pub(crate) fn check_selector(id: &Value, selector: &str) -> Result<(), Refusal> {
    if selector.len() > MAX_READ_SELECTOR_BYTES {
        Err(error(
            crate::checks::STATUS,
            id,
            CODE_INVALID_PARAMS,
            "The requested name or URI exceeds the byte limit.".into(),
            None,
        ))
    } else {
        Ok(())
    }
}

fn string_param<'a>(params: Option<&'a Value>, key: &str) -> Option<&'a str> {
    params.and_then(|p| p.get(key)).and_then(Value::as_str)
}

/// Substitute `{arg}` placeholders from `params.arguments`, in ONE pass over the template: an
/// argument's value is never read for placeholders, and an unknown placeholder is left as written.
/// Only string arguments substitute; with no arguments the template is the text, borrowed.
fn substitute_arguments<'t>(template: &'t str, params: Option<&Value>) -> Result<Cow<'t, str>, ()> {
    let Some(args) = params
        .and_then(|p| p.get("arguments"))
        .and_then(Value::as_object)
    else {
        return (template.len() <= MAX_RENDER_BYTES)
            .then_some(Cow::Borrowed(template))
            .ok_or(());
    };
    substitute_with(template, |name| args.get(name).and_then(Value::as_str)).map(Cow::Owned)
}

/// The `messages` a prompt renders, in whichever form the operator declared: substituted first,
/// normalised second, each text as it is written. A text past the rendering bound fails the write
/// and marks `failed`, which the answer reads as its refusal.
struct Messages<'a> {
    prompt: &'a PromptEntry,
    params: Option<&'a Value>,
    remaining: Cell<usize>,
    failed: Cell<bool>,
}

impl Messages<'_> {
    fn render<E: serde::ser::Error>(&self, s: &str) -> Result<String, E> {
        let rendered = substitute_arguments(s, self.params).ok().and_then(|text| {
            let left = self.remaining.get().checked_sub(text.len())?;
            self.remaining.set(left);
            Some(normalise(&text))
        });
        rendered.ok_or_else(|| {
            self.failed.set(true);
            E::custom("the rendering byte limit")
        })
    }
}

/// One rendered message. Members in byte order.
#[derive(Serialize)]
struct Message<'a, C> {
    content: C,
    role: &'a str,
}

/// A `text` content block.
#[derive(Serialize)]
struct TextContent {
    text: String,
    #[serde(rename = "type")]
    kind: &'static str,
}

/// An `image` or `audio` content block.
#[derive(Serialize)]
struct DataContent<'a> {
    data: &'a str,
    #[serde(rename = "mimeType")]
    mime_type: &'a str,
    #[serde(rename = "type")]
    kind: &'static str,
}

/// A `resource` content block.
#[derive(Serialize)]
struct ResourceContent<'a> {
    resource: EmbeddedResource<'a>,
    #[serde(rename = "type")]
    kind: &'static str,
}

/// The resource a `resource` block embeds, its uri and text rendered. Members in byte order.
#[derive(Serialize)]
struct EmbeddedResource<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    blob: Option<&'a str>,
    #[serde(rename = "mimeType", skip_serializing_if = "Option::is_none")]
    mime_type: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    text: Option<String>,
    uri: String,
}

impl Serialize for Messages<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut seq = serializer.serialize_seq(None)?;
        if self.prompt.messages.is_empty() {
            let text = self.render::<S::Error>(self.prompt.template.as_deref().unwrap_or(""))?;
            seq.serialize_element(&Message {
                content: TextContent { text, kind: "text" },
                role: "user",
            })?;
            return seq.end();
        }
        for m in &self.prompt.messages {
            let role = m.role.as_str();
            match &m.content {
                PromptContentCfg::Text { text } => seq.serialize_element(&Message {
                    content: TextContent {
                        text: self.render::<S::Error>(text)?,
                        kind: "text",
                    },
                    role,
                })?,
                PromptContentCfg::Image { data, mime_type } => seq.serialize_element(&Message {
                    content: DataContent {
                        data,
                        mime_type,
                        kind: "image",
                    },
                    role,
                })?,
                PromptContentCfg::Audio { data, mime_type } => seq.serialize_element(&Message {
                    content: DataContent {
                        data,
                        mime_type,
                        kind: "audio",
                    },
                    role,
                })?,
                PromptContentCfg::Resource { resource } => {
                    let uri = self.render::<S::Error>(&resource.uri)?;
                    let text = match &resource.text {
                        Some(t) => Some(self.render::<S::Error>(t)?),
                        None => None,
                    };
                    seq.serialize_element(&Message {
                        content: ResourceContent {
                            resource: EmbeddedResource {
                                blob: resource.blob.as_deref(),
                                mime_type: resource.mime_type.as_deref(),
                                text,
                                uri,
                            },
                            kind: "resource",
                        },
                        role,
                    })?;
                }
            }
        }
        seq.end()
    }
}

/// The prompt `params.name` names, under the caller's grants.
///
/// # Errors
///
/// `400` + `-32602` without a string `params.name`; `404` + `-32000` for a prompt that does not
/// exist or is not the caller's, in one sentence.
pub fn prompt_named<'c>(
    catalogue: &'c Catalogue,
    id: &Value,
    params: Option<&Value>,
    admit: &impl Fn(&str, &str) -> bool,
) -> Result<&'c PromptEntry, Refusal> {
    let Some(name) = string_param(params, "name") else {
        #[expect(
            clippy::disallowed_methods,
            reason = "error: the refusal owns its message"
        )]
        return Err(error(
            crate::checks::STATUS,
            id,
            CODE_INVALID_PARAMS,
            "`params.name` is required and must be a string.".to_string(),
            None,
        ));
    };
    check_selector(id, name)?;
    catalogue.prompt_for(admit, name).ok_or_else(|| {
        #[expect(
            clippy::disallowed_methods,
            reason = "error: the refusal names the prompt it did not find"
        )]
        let message = format!("`{name}` is not a prompt this server exposes.");
        error(STATUS_NOT_FOUND, id, CODE_INVALID_PARAMS, message, None)
    })
}

/// `prompts/get`'s result. Members in byte order.
#[derive(Serialize)]
struct PromptResult<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    description: Option<String>,
    messages: Messages<'a>,
    #[serde(rename = "resultType")]
    result_type: &'static str,
}

/// `prompts_get`'s answer for a prompt [`prompt_named`] found.
pub fn prompts_get(
    prompt: &PromptEntry,
    id: &Value,
    params: Option<&Value>,
) -> Result<Vec<u8>, Refusal> {
    let result = PromptResult {
        description: prompt.description.as_deref().map(normalise),
        messages: Messages {
            prompt,
            params,
            remaining: Cell::new(MAX_RENDER_BYTES),
            failed: Cell::new(false),
        },
        result_type: RESULT_TYPE_COMPLETE,
    };
    let body = complete_typed(id, &result);
    if result.messages.failed.get() {
        return Err(render_refusal(id));
    }
    Ok(body)
}

/// One `contents` entry: the uri, its media type, and the blob or else the text (normalised).
/// Members in byte order.
#[derive(Serialize)]
struct Content<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    blob: Option<&'a str>,
    #[serde(rename = "mimeType", skip_serializing_if = "Option::is_none")]
    mime_type: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    text: Option<String>,
    uri: &'a str,
}

fn content<'a>(
    uri: &'a str,
    mime_type: Option<&'a String>,
    blob: Option<&'a String>,
    text: &str,
) -> Content<'a> {
    Content {
        blob: blob.map(String::as_str),
        mime_type: mime_type.map(String::as_str),
        text: blob.is_none().then(|| normalise(text)),
        uri,
    }
}

/// `template` with each `{name}` that `bindings` holds replaced by its value, in ONE pass over the
/// template: a bound value is copied as it is, so a value that itself spells `{other}` is never
/// substituted again.
fn substitute(template: &str, bindings: &BTreeMap<String, String>) -> Result<String, ()> {
    substitute_with(template, |name| bindings.get(name).map(String::as_str))
}
fn substitute_with<'a>(
    template: &str,
    binding: impl Fn(&str) -> Option<&'a str>,
) -> Result<String, ()> {
    if template.len() > MAX_RENDER_BYTES {
        return Err(());
    }
    let mut out = String::with_capacity(template.len());
    let mut opening = None;
    let mut copied = 0;
    for (at, ch) in template.char_indices() {
        match ch {
            '{' => opening = Some(at),
            '}' => {
                if let Some(start) = opening.take() {
                    if let Some(value) = binding(&template[start + 1..at]) {
                        if out
                            .len()
                            .saturating_add(start - copied)
                            .saturating_add(value.len())
                            > MAX_RENDER_BYTES
                        {
                            return Err(());
                        }
                        out.push_str(&template[copied..start]);
                        out.push_str(value);
                        copied = at + 1;
                    }
                }
            }
            _ => {}
        }
    }
    if out.len().saturating_add(template.len() - copied) > MAX_RENDER_BYTES {
        return Err(());
    }
    out.push_str(&template[copied..]);
    Ok(out)
}

fn concrete_content(res: &ResourceEntry) -> Content<'_> {
    let text = res.text.as_deref().unwrap_or("");
    content(&res.uri, res.mime_type.as_ref(), res.blob.as_ref(), text)
}

fn templated_content<'a>(
    requested: &'a str,
    template: &'a ResourceTemplateEntry,
    bindings: &BTreeMap<String, String>,
) -> Result<Content<'a>, ()> {
    let text = substitute(template.text.as_deref().unwrap_or_default(), bindings)?;
    Ok(content(requested, template.mime_type.as_ref(), None, &text))
}

fn ambiguous(id: &Value, uri: &str, candidates: &[String]) -> Refusal {
    #[expect(
        clippy::disallowed_methods,
        reason = "error: the refusal names every approval that answered"
    )]
    let message = format!(
        "`{uri}` is answered by more than one approval you are granted ({}). \
         Narrow the grant so exactly one of them applies.",
        candidates.join(", ")
    );
    #[expect(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        reason = "error: the refusal's data names every approval that answered"
    )]
    let data = json!({ "reason": "resource_ambiguous", "candidates": candidates });
    error(409, id, CODE_REFUSED, message, Some(data))
}

/// `resources/read`'s result. Members in byte order.
#[derive(Serialize)]
struct ReadResult<'a> {
    #[serde(rename = "cacheScope")]
    cache_scope: &'static str,
    contents: [Content<'a>; 1],
    #[serde(rename = "resultType")]
    result_type: &'static str,
    #[serde(rename = "ttlMs")]
    ttl_ms: i64,
}

/// `resources/read`: a concrete approval first, a template second, never a guess between two.
///
/// # Errors
///
/// `400` + `-32602` without a string `params.uri`; `409` + `-32000` for an ambiguity; `404` +
/// `-32602` for a uri nothing the caller may see answers. This dispatch serves `2026-07-28`,
/// which retires `-32002`; legacy session adaptation preserves the standard Invalid params code.
pub fn resources_read(
    catalogue: &Catalogue,
    id: &Value,
    params: Option<&Value>,
    admit: &impl Fn(&str, &str) -> bool,
) -> Result<Vec<u8>, Refusal> {
    let Some(uri) = string_param(params, "uri") else {
        #[expect(
            clippy::disallowed_methods,
            reason = "error: the refusal owns its message"
        )]
        return Err(error(
            crate::checks::STATUS,
            id,
            CODE_INVALID_PARAMS,
            "`params.uri` is required and must be a string.".to_string(),
            None,
        ));
    };
    check_selector(id, uri)?;
    let content = match catalogue.resource_by_uri(admit, uri) {
        Lookup::One(res) => concrete_content(res),
        Lookup::Ambiguous(candidates) => return Err(ambiguous(id, uri, &candidates)),
        Lookup::NotFound => match catalogue.resource_template_for(admit, uri) {
            Lookup::One((template, bindings)) => {
                templated_content(uri, template, &bindings).map_err(|()| render_refusal(id))?
            }
            Lookup::Ambiguous(candidates) => return Err(ambiguous(id, uri, &candidates)),
            Lookup::NotFound => {
                #[expect(
                    clippy::disallowed_methods,
                    reason = "error: the refusal names the uri it did not find"
                )]
                let message = format!("`{uri}` is not a resource this server exposes.");
                #[expect(
                    clippy::disallowed_macros,
                    clippy::disallowed_methods,
                    clippy::disallowed_types,
                    reason = "error: the refusal's data names the uri it did not find"
                )]
                let data = json!({"uri": uri});
                return Err(error(
                    STATUS_NOT_FOUND,
                    id,
                    CODE_INVALID_PARAMS,
                    message,
                    Some(data),
                ));
            }
        },
    };
    let result = ReadResult {
        cache_scope: CACHE_SCOPE,
        contents: [content],
        result_type: RESULT_TYPE_COMPLETE,
        ttl_ms: CACHE_TTL_MS,
    };
    Ok(complete_typed(id, &result))
}

#[cfg(test)]
#[path = "tests/reads.rs"]
mod tests;
