// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Local `prompts/get` and `resources/read` handlers answered from catalogue config (no upstream).
//! Markup normalization runs strictly after template substitution.

use std::borrow::Cow;
use std::cell::Cell;
use std::collections::BTreeMap;

use serde::ser::{SerializeSeq, Serializer};
use serde::Serialize;

use crate::answer::complete_bounded;
use crate::call::error;
use crate::catalogue::{
    Catalogue, Lookup, PromptEntry, ResourceEntry, ResourceTemplateEntry, CACHE_SCOPE, CACHE_TTL_MS,
};
use crate::checks::{member, text_member, text_of};
use crate::codec::{CODE_INVALID_PARAMS, CODE_REFUSED, RESULT_TYPE_COMPLETE};
use crate::raw::Raw;
use crate::sanitize::normalise;
use crate::tool_arrival::Refusal;
use crate::tools_config::PromptContentCfg;

const STATUS_NOT_FOUND: u32 = 404;
const MAX_RENDER_BYTES: usize = 8 * 1024 * 1024;
pub(crate) const MAX_READ_SELECTOR_BYTES: usize = 8192;

pub(crate) fn render_refusal(id: &impl Serialize) -> Refusal {
    error(
        crate::checks::STATUS,
        id,
        CODE_INVALID_PARAMS,
        "The requested content exceeds the rendering byte limit.",
        None,
    )
}
pub(crate) fn check_selector(id: &impl Serialize, selector: &str) -> Result<(), Refusal> {
    if selector.len() > MAX_READ_SELECTOR_BYTES {
        Err(error(
            crate::checks::STATUS,
            id,
            CODE_INVALID_PARAMS,
            "The requested name or URI exceeds the byte limit.",
            None,
        ))
    } else {
        Ok(())
    }
}

fn string_param<'a>(params: Option<&'a Raw>, key: &str) -> Option<Cow<'a, str>> {
    params.and_then(|p| text_member(p.as_bytes(), key))
}

/// String arguments indexed once per render; repeated keys take last occurrence.
struct Arguments<'a>(BTreeMap<Cow<'a, str>, Cow<'a, str>>);

impl<'a> Arguments<'a> {
    #[cfg(test)]
    fn gather(params: Option<&'a Raw>) -> Self {
        Self::gather_with_answers(params, None).unwrap_or(Self(BTreeMap::new()))
    }

    fn gather_with_answers(params: Option<&'a Raw>, answers: Option<&'a Raw>) -> Result<Self, ()> {
        let mut bindings = BTreeMap::new();
        if let Some(args) = params.and_then(|p| member(p.as_bytes(), "arguments")) {
            let object = busbar_plugin_sdk::spans::scan(args, 0, |m| {
                if let Some(key) = text_of(m.raw_key) {
                    if let Some(value) = text_of(&args[m.value_start..m.value_end]) {
                        bindings.insert(key, value);
                    } else {
                        bindings.remove(key.as_ref());
                    }
                }
            });
            if object.is_none() {
                bindings.clear();
            }
        }
        if let Some(answers) = answers {
            let bytes = answers.as_bytes();
            let mut declined = false;
            let _ = busbar_plugin_sdk::spans::scan(bytes, 0, |m| {
                if declined {
                    return;
                }
                let val = &bytes[m.value_start..m.value_end];
                if member(val, "action").is_some() {
                    if text_member(val, "action").as_deref() != Some("accept") {
                        declined = true;
                        return;
                    }
                    if let Some(content) = member(val, "content") {
                        let _ = busbar_plugin_sdk::spans::scan(content, 0, |cm| {
                            if let Some(key) = text_of(cm.raw_key) {
                                let raw = &content[cm.value_start..cm.value_end];
                                if let Some(value) = text_of(raw) {
                                    bindings.insert(key, value);
                                } else if raw == b"true"
                                    || raw == b"false"
                                    || raw
                                        .first()
                                        .is_some_and(|b| b.is_ascii_digit() || *b == b'-')
                                {
                                    if let Ok(text) = std::str::from_utf8(raw) {
                                        bindings.insert(key, Cow::Borrowed(text));
                                    }
                                }
                            }
                        });
                    }
                } else if let Some(content) = member(val, "content") {
                    if let (Some(key), Some(text)) =
                        (text_of(m.raw_key), text_member(content, "text"))
                    {
                        bindings.insert(key, text);
                    }
                }
            });
            if declined {
                return Err(());
            }
        }
        Ok(Self(bindings))
    }

    fn substitute<'t>(&self, template: &'t str) -> Result<Cow<'t, str>, ()> {
        if self.0.is_empty() {
            return (template.len() <= MAX_RENDER_BYTES)
                .then_some(Cow::Borrowed(template))
                .ok_or(());
        }
        substitute_with(template, |name| self.0.get(name).map(AsRef::as_ref)).map(Cow::Owned)
    }
}

struct Messages<'a> {
    prompt: &'a PromptEntry,
    arguments: Arguments<'a>,
    remaining: Cell<usize>,
}

impl Messages<'_> {
    fn render<E: serde::ser::Error>(&self, s: &str) -> Result<String, E> {
        let rendered = self.arguments.substitute(s).ok().and_then(|text| {
            let left = self.remaining.get().checked_sub(text.len())?;
            self.remaining.set(left);
            Some(normalise(&text))
        });
        rendered.ok_or_else(|| E::custom("the rendering byte limit"))
    }
}

#[derive(Serialize)]
struct Message<'a, C> {
    content: C,
    role: &'a str,
}

#[derive(Serialize)]
struct TextContent {
    text: String,
    #[serde(rename = "type")]
    kind: &'static str,
}

#[derive(Serialize)]
struct DataContent<'a> {
    data: &'a str,
    #[serde(rename = "mimeType")]
    mime_type: &'a str,
    #[serde(rename = "type")]
    kind: &'static str,
}

#[derive(Serialize)]
struct ResourceContent<'a> {
    resource: EmbeddedResource<'a>,
    #[serde(rename = "type")]
    kind: &'static str,
}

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
                        None if resource.blob.is_none() => Some(String::new()),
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

pub fn prompt_named<'c>(
    catalogue: &'c Catalogue,
    id: &impl Serialize,
    params: Option<&Raw>,
    admit: &impl Fn(&str, &str) -> bool,
) -> Result<&'c PromptEntry, Refusal> {
    let Some(name) = string_param(params, "name") else {
        return Err(error(
            crate::checks::STATUS,
            id,
            CODE_INVALID_PARAMS,
            crate::cold::owned!("`params.name` is required and must be a string."),
            None,
        ));
    };
    check_selector(id, &name)?;
    let prompt = catalogue.prompt_for(admit, &name).ok_or_else(|| {
        let message = crate::cold::fmt(format_args!(
            "`{name}` is not a prompt this server exposes."
        ));
        error(STATUS_NOT_FOUND, id, CODE_INVALID_PARAMS, message, None)
    })?;
    if let Some(args) = params.and_then(|p| member(p.as_bytes(), "arguments")) {
        let mut all_strings = true;
        let object = busbar_plugin_sdk::spans::scan(args, 0, |m| {
            all_strings &= args.get(m.value_start) == Some(&b'"');
        });
        if object.is_none() || !all_strings {
            return Err(error(
                crate::checks::STATUS,
                id,
                CODE_INVALID_PARAMS,
                "`params.arguments` must be an object with string values.",
                None,
            ));
        }
    }
    Ok(prompt)
}

#[derive(Serialize)]
struct PromptResult<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    description: Option<&'a str>,
    messages: Messages<'a>,
    #[serde(rename = "resultType")]
    result_type: &'static str,
}

pub fn prompts_get(
    prompt: &PromptEntry,
    id: &impl Serialize,
    params: Option<&Raw>,
    revision: crate::revision::Revision,
) -> Result<Vec<u8>, Refusal> {
    prompts_get_with_answers(prompt, id, params, None, revision)
}

pub(crate) fn prompts_get_with_answers(
    prompt: &PromptEntry,
    id: &impl Serialize,
    params: Option<&Raw>,
    answers: Option<&Raw>,
    revision: crate::revision::Revision,
) -> Result<Vec<u8>, Refusal> {
    if revision == crate::revision::Revision::R2024_11_05
        && prompt
            .messages
            .iter()
            .any(|message| matches!(&message.content, PromptContentCfg::Audio { .. }))
    {
        return Err(error(
            200,
            id,
            crate::codec::CODE_INTERNAL,
            "This prompt cannot be expressed in the negotiated revision.",
            None,
        ));
    }
    let arguments = Arguments::gather_with_answers(params, answers).map_err(|()| {
        error(
            400,
            id,
            crate::codec::CODE_INVALID_PARAMS,
            "The prompt input request was declined.",
            None,
        )
    })?;
    let result = PromptResult {
        description: prompt.description.as_deref(),
        messages: Messages {
            prompt,
            arguments,
            remaining: Cell::new(MAX_RENDER_BYTES),
        },
        result_type: RESULT_TYPE_COMPLETE,
    };
    complete_bounded(id, &result)
}

#[derive(Serialize)]
struct Content<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    blob: Option<&'a str>,
    #[serde(rename = "mimeType", skip_serializing_if = "Option::is_none")]
    mime_type: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    text: Option<Cow<'a, str>>,
    uri: &'a str,
}

/// Single-pass `{name}` substitution so substituted values are never re-expanded.
fn substitute<K: Ord + std::borrow::Borrow<str>, V: AsRef<str>>(
    template: &str,
    bindings: &BTreeMap<K, V>,
) -> Result<String, ()> {
    substitute_with(template, |name| bindings.get(name).map(AsRef::as_ref))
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
    Content {
        uri: &res.uri,
        mime_type: res.mime_type.as_deref(),
        blob: res.blob.as_deref(),
        text: res
            .blob
            .is_none()
            .then(|| Cow::Borrowed(res.text.as_deref().unwrap_or(""))),
    }
}

fn templated_content<'a>(
    requested: &'a str,
    template: &'a ResourceTemplateEntry,
    bindings: &BTreeMap<&str, &str>,
) -> Result<Content<'a>, ()> {
    let text = substitute(template.text.as_deref().unwrap_or_default(), bindings)?;
    Ok(Content {
        uri: requested,
        mime_type: template.mime_type.as_deref(),
        blob: None,
        text: Some(Cow::Owned(normalise(&text))),
    })
}

fn ambiguous(
    id: &impl Serialize,
    uri: &str,
    candidates: &std::collections::BTreeSet<String>,
) -> Refusal {
    let mut listed = String::new();
    for candidate in candidates {
        if !listed.is_empty() {
            listed.push_str(", ");
        }
        listed.push_str(candidate);
    }
    let message = crate::cold::fmt(format_args!(
        "`{uri}` is answered by more than one approval you are granted ({listed}). \
         Narrow the grant so exactly one of them applies."
    ));
    let data = crate::cold::object2(
        "reason",
        crate::cold::string("resource_ambiguous"),
        "candidates",
        crate::cold::value_of(candidates),
    );
    error(
        409,
        id,
        CODE_REFUSED,
        message,
        Some(crate::raw::Raw::of(&data)),
    )
}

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

/// Resolve concrete resource first, then template; `2026-07-28` retires `-32002` in favor of `-32602`.
pub fn resources_read(
    catalogue: &Catalogue,
    id: &impl Serialize,
    params: Option<&Raw>,
    admit: &impl Fn(&str, &str) -> bool,
) -> Result<Vec<u8>, Refusal> {
    let Some(uri) = string_param(params, "uri") else {
        return Err(error(
            crate::checks::STATUS,
            id,
            CODE_INVALID_PARAMS,
            crate::cold::owned!("`params.uri` is required and must be a string."),
            None,
        ));
    };
    check_selector(id, &uri)?;
    let content = match catalogue.resource_by_uri(admit, &uri) {
        Lookup::One(res) => concrete_content(res),
        Lookup::Ambiguous(candidates) => return Err(ambiguous(id, &uri, &candidates)),
        Lookup::NotFound => match catalogue.resource_template_for(admit, &uri) {
            Lookup::One((template, bindings)) => {
                templated_content(&uri, template, &bindings).map_err(|()| render_refusal(id))?
            }
            Lookup::Ambiguous(candidates) => return Err(ambiguous(id, &uri, &candidates)),
            Lookup::NotFound => {
                #[derive(Serialize)]
                struct NotFoundUri<'a> {
                    uri: &'a str,
                }
                let message = crate::cold::fmt(format_args!(
                    "`{uri}` is not a resource this server exposes."
                ));
                return Err(error(
                    STATUS_NOT_FOUND,
                    id,
                    CODE_INVALID_PARAMS,
                    message,
                    Some(crate::raw::Raw::of(&NotFoundUri { uri: &uri })),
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
    complete_bounded(id, &result)
}

#[cfg(test)]
#[path = "tests/reads.rs"]
mod tests;
