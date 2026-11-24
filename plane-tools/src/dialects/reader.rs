// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use crate::ir::{
    Ask, AskKind, AskParameters, Completion, Content, ContentKind, Elicitation, ElicitationMode,
    Error, Extensions, Json, Resource, ResourceBody, ResultData,
};
use std::borrow::Cow;

fn string<'a>(object: Json<'a>, name: &str, path: &'static str) -> Result<Cow<'a, str>, Error> {
    object.member(name).and_then(Json::text).ok_or(Error(path))
}

fn extensions<'a>(object: Json<'a>, known: &[&str]) -> Extensions<'a> {
    let mut out = Vec::new();
    object.members(|key, value| {
        if !known.contains(&key.as_ref()) {
            if let Some((_, old)) = out.iter_mut().find(|(name, _)| name == &key) {
                *old = value;
            } else {
                out.push((key, value));
            }
        }
    });
    out
}

type ReadExtensions<'a> = fn(Json<'a>, &[&str]) -> Extensions<'a>;

fn content<'a>(value: Json<'a>, extensions: ReadExtensions<'a>) -> Result<Content<'a>, Error> {
    if let Some(meta) = value.member("_meta").filter(|_| STRUCTURED) {
        object(meta, "content[]._meta")?;
    }
    if let Some(annotations) = value.member("annotations") {
        object(annotations, "content[].annotations")?;
    }
    let kind = string(value, "type", "content[].type")?;
    let kind = match kind.as_ref() {
        "text" => ContentKind::Text(string(value, "text", "content[].text")?),
        _ => return content_other(value, &kind, extensions),
    };
    Ok(Content {
        kind,
        annotations: value.member("annotations"),
        extensions: extensions(value, &["type", "text", "annotations"]),
    })
}

fn content_other<'a>(
    value: Json<'a>,
    kind: &str,
    extensions: ReadExtensions<'a>,
) -> Result<Content<'a>, Error> {
    let (kind, known): (_, &[&str]) = match kind {
        "image" => (
            ContentKind::Image {
                data: string(value, "data", "content[].data")?,
                media_type: string(value, "mimeType", "content[].mimeType")?,
            },
            &["type", "data", "mimeType", "annotations"],
        ),
        "audio" => (
            ContentKind::Audio {
                data: string(value, "data", "content[].data")?,
                media_type: string(value, "mimeType", "content[].mimeType")?,
            },
            &["type", "data", "mimeType", "annotations"],
        ),
        "resource_link" => (
            ContentKind::ResourceLink {
                uri: string(value, "uri", "content[].uri")?,
                name: string(value, "name", "content[].name")?,
            },
            &["type", "uri", "name", "annotations"],
        ),
        "resource" => {
            let resource = value
                .member("resource")
                .ok_or(Error("content[].resource"))?;
            if let Some(meta) = resource.member("_meta").filter(|_| STRUCTURED) {
                object(meta, "resource._meta")?;
            }
            // The schema uses anyOf. When both representations occur, preserve the
            // second as an open member of the representation selected here.
            let (body, body_key) = if let Some(text) = resource.member("text").and_then(Json::text)
            {
                (ResourceBody::Text(text), "text")
            } else if let Some(blob) = resource.member("blob").and_then(Json::text) {
                (ResourceBody::Blob(blob), "blob")
            } else {
                return Err(Error("resource.text|blob"));
            };
            (
                ContentKind::Resource(Resource {
                    uri: string(resource, "uri", "resource.uri")?,
                    media_type: resource
                        .member("mimeType")
                        .map(|v| v.text().ok_or(Error("resource.mimeType")))
                        .transpose()?,
                    body,
                    extensions: extensions(resource, &["uri", "mimeType", body_key]),
                }),
                &["type", "resource", "annotations"],
            )
        }
        _ => return Err(Error("content[].type")),
    };
    Ok(Content {
        kind,
        annotations: value.member("annotations"),
        extensions: extensions(value, known),
    })
}

pub(crate) fn ask_kind(method: Option<&str>) -> AskKind {
    match method {
        Some("roots/list") => AskKind::Roots,
        Some("elicitation/create") => AskKind::Elicitation,
        _ => AskKind::Sampling,
    }
}

pub(crate) fn input_required(result: Json<'_>) -> bool {
    ["resultType", "type"]
        .into_iter()
        .any(|key| result.member(key).and_then(Json::text).as_deref() == Some("input_required"))
}

fn completion(result: Json<'_>) -> Result<Completion, Error> {
    if input_required(result) {
        return Ok(Completion::InputRequired);
    }
    match result.member("resultType") {
        None => Ok(Completion::Complete),
        Some(value) if value.text().as_deref() == Some("complete") => Ok(Completion::Complete),
        _ => Err(Error("resultType")),
    }
}

fn is_error(object: Json<'_>) -> Result<Option<bool>, Error> {
    object
        .member("isError")
        .map(|value| match value.bytes() {
            b"true" => Ok(true),
            b"false" => Ok(false),
            _ => Err(Error("isError")),
        })
        .transpose()
}

// A byte-preserving relay must give all readers the same interpretation of protocol fields.
// Only track the specified names. Application output and extension maps stay opaque.
fn unique<const N: usize>(value: Json<'_>, keys: [&'static str; N]) -> Result<(), Error> {
    let mut seen = [false; N];
    let mut duplicate = None;
    value.members(|name, _| {
        if let Some(i) = keys.iter().position(|key| *key == name.as_ref()) {
            if std::mem::replace(&mut seen[i], true) {
                duplicate = Some(keys[i]);
            }
        }
    });
    duplicate.map_or(Ok(()), |name| Err(Error(name)))
}

fn array(
    value: Json<'_>,
    path: &'static str,
    mut check: impl FnMut(Json<'_>) -> Result<(), Error>,
) -> Result<(), Error> {
    let mut checked = Ok(());
    if !value.elements(|element| {
        if checked.is_ok() {
            checked = check(element);
        }
    }) {
        return Err(Error(path));
    }
    checked
}

fn optional_string(value: Json<'_>, key: &'static str) -> Result<(), Error> {
    if value
        .member(key)
        .is_some_and(|field| !field.bytes().starts_with(b"\""))
    {
        return Err(Error(key));
    }
    Ok(())
}

fn number<'a>(
    value: Json<'a>,
    path: &'static str,
) -> Result<crate::ir::decimal::Decimal<'a>, Error> {
    match value.bytes().first() {
        Some(b'-' | b'0'..=b'9') => Ok(crate::ir::decimal::Decimal::of(value.bytes())),
        _ => Err(Error(path)),
    }
}

fn validate_annotations(value: Json<'_>) -> Result<(), Error> {
    unique(value, ["audience", "priority"])?;
    if STRUCTURED {
        unique(value, ["lastModified"])?;
        optional_string(value, "lastModified")?;
    }
    if let Some(priority) = value.member("priority") {
        if !number(priority, "annotations.priority")?.is_unit_interval() {
            return Err(Error("annotations.priority"));
        }
    }
    if let Some(audience) = value.member("audience") {
        array(audience, "annotations.audience", |role| {
            match role.text().as_deref() {
                Some("assistant" | "user") => Ok(()),
                _ => Err(Error("annotations.audience")),
            }
        })?;
    }
    Ok(())
}

fn validate_icon(icon: Json<'_>) -> Result<(), Error> {
    unique(icon, ["src", "mimeType", "sizes", "theme"])?;
    string(icon, "src", "icons[].src")?;
    optional_string(icon, "mimeType")?;
    if let Some(theme) = icon.member("theme") {
        if !matches!(theme.text().as_deref(), Some("light" | "dark")) {
            return Err(Error("icons[].theme"));
        }
    }
    if let Some(sizes) = icon.member("sizes") {
        array(sizes, "icons[].sizes", |size| {
            if size.bytes().starts_with(b"\"") {
                Ok(())
            } else {
                Err(Error("icons[].sizes"))
            }
        })?;
    }
    Ok(())
}

fn validate_block(value: Json<'_>) -> Result<(), Error> {
    unique(value, ["type", "annotations"])?;
    if STRUCTURED {
        unique(value, ["_meta"])?;
    }
    let block = content(value, |_, _| Vec::new())?;
    representable_block(&block)?;
    if let Some(annotations) = block.annotations {
        validate_annotations(annotations)?;
    }
    match block.kind {
        ContentKind::Text(_) => unique(value, ["text"]),
        ContentKind::Image { .. } | ContentKind::Audio { .. } => {
            unique(value, ["data", "mimeType"])
        }
        ContentKind::Resource(_) => {
            unique(value, ["resource"])?;
            let resource = value
                .member("resource")
                .ok_or(Error("content[].resource"))?;
            if STRUCTURED {
                unique(resource, ["_meta"])?;
            }
            unique(resource, ["uri", "text", "blob", "mimeType"])
        }
        ContentKind::ResourceLink { .. } => {
            unique(
                value,
                ["uri", "name", "description", "title", "mimeType", "size"],
            )?;
            for key in ["description", "title", "mimeType"] {
                optional_string(value, key)?;
            }
            if let Some(size) = value.member("size") {
                if !number(size, "content[].size")?.is_integer() {
                    return Err(Error("content[].size"));
                }
            }
            if ICONS {
                unique(value, ["icons"])?;
                if let Some(icons) = value.member("icons") {
                    array(icons, "content[].icons", validate_icon)?;
                }
            }
            Ok(())
        }
    }
}

/// Check the result on its way to the caller. Inspect and discard each content block
/// independently. Extension values and application output stay in their original wire buffer.
pub(crate) fn validate_complete(bytes: &[u8], destination: bool) -> Result<(), Error> {
    let result = Json::read(bytes).map_err(|_| Error("result"))?;
    object(result, "result")?;
    unique(
        result,
        ["resultType", "type", "content", "isError", "_meta"],
    )?;
    if completion(result)? != Completion::Complete {
        return Err(Error("resultType"));
    }
    if let Some(meta) = result.member("_meta") {
        object(meta, "_meta")?;
        if MODERN {
            const SERVER_INFO: &str = "io.modelcontextprotocol/serverInfo";
            if let Some(info) = meta.single_member(SERVER_INFO)? {
                unique(
                    info,
                    [
                        "name",
                        "version",
                        "title",
                        "description",
                        "websiteUrl",
                        "icons",
                    ],
                )?;
                string(info, "name", "serverInfo.name")?;
                string(info, "version", "serverInfo.version")?;
                for key in ["title", "description", "websiteUrl"] {
                    optional_string(info, key)?;
                }
                if let Some(icons) = info.member("icons") {
                    array(icons, "serverInfo.icons", validate_icon)?;
                }
            }
        }
    }
    let _ = is_error(result)?;
    if STRUCTURED || destination {
        unique(result, ["structuredContent"])?;
        representable_structured(result.member("structuredContent"))?;
    }
    let blocks = result.member("content").ok_or(Error("content"))?;
    array(blocks, "content", validate_block)
}

pub(crate) fn read_result(bytes: &[u8]) -> Result<ResultData<'_>, Error> {
    let object = Json::read(bytes).map_err(|_| Error("result"))?;
    if object
        .bytes()
        .iter()
        .find(|b| !b.is_ascii_whitespace())
        .is_none_or(|b| *b != b'{')
    {
        return Err(Error("result"));
    }
    let completion = completion(object)?;
    let content = object
        .member("content")
        .map(|array| {
            let mut blocks = Vec::new();
            let mut failure = None;
            if !array.elements(|value| match content(value, extensions) {
                Ok(block) => blocks.push(block),
                Err(error) => failure = Some(error),
            }) {
                return Err(Error("content"));
            }
            if let Some(error) = failure {
                return Err(error);
            }
            Ok(blocks)
        })
        .transpose()?;
    let asks = object
        .member("inputRequests")
        .map(|requests| {
            if !requests.bytes().starts_with(b"{") {
                return Err(Error("inputRequests"));
            }
            let mut asks = Vec::new();
            let mut failure = None;
            requests.members(|id, request| {
                let method = request.member("method").and_then(Json::text);
                let parameters =
                    match read_ask_parameters(method.as_deref(), request.member("params")) {
                        Ok(parameters) => parameters,
                        Err(error) => {
                            failure = Some(error);
                            return;
                        }
                    };
                let ask = Ask {
                    kind: ask_kind(method.as_deref()),
                    id,
                    method,
                    parameters,
                    extensions: extensions(request, &["method", "params"]),
                };
                if let Some(old) = asks.iter_mut().find(|old: &&mut Ask<'_>| old.id == ask.id) {
                    *old = ask;
                } else {
                    asks.push(ask);
                }
            });
            failure.map_or(Ok(asks), Err)
        })
        .transpose()?;
    let is_error = is_error(object)?;
    Ok(ResultData {
        completion,
        explicit_completion: object.member("resultType").is_some(),
        content,
        structured: object.member("structuredContent"),
        is_error,
        asks,
        extensions: extensions(
            object,
            &[
                "resultType",
                "content",
                "structuredContent",
                "isError",
                "inputRequests",
            ],
        ),
    })
}

fn object(value: Json<'_>, path: &'static str) -> Result<(), Error> {
    if value.bytes().starts_with(b"{") {
        Ok(())
    } else {
        Err(Error(path))
    }
}

fn read_ask_parameters<'a>(
    method: Option<&str>,
    params: Option<Json<'a>>,
) -> Result<Option<AskParameters<'a>>, Error> {
    let Some(params) = params else {
        return if matches!(
            method,
            Some("elicitation/create" | "sampling/createMessage")
        ) {
            Err(Error("inputRequests[].params"))
        } else {
            Ok(None)
        };
    };
    object(params, "inputRequests[].params")?;
    let parameters = match method {
        Some("roots/list") => AskParameters::Roots(extensions(params, &[])),
        Some("elicitation/create") => {
            let message = string(params, "message", "params.message")?;
            let mode = params
                .member("mode")
                .map(|mode| mode.text().ok_or(Error("params.mode")))
                .transpose()?;
            let (interaction, known): (_, &[&str]) = match mode.as_deref() {
                None | Some("form") => {
                    let schema = params
                        .member("requestedSchema")
                        .ok_or(Error("params.requestedSchema"))?;
                    object(schema, "params.requestedSchema")?;
                    if schema.member("type").and_then(Json::text).as_deref() != Some("object") {
                        return Err(Error("params.requestedSchema.type"));
                    }
                    object(
                        schema
                            .member("properties")
                            .ok_or(Error("params.requestedSchema.properties"))?,
                        "params.requestedSchema.properties",
                    )?;
                    (
                        ElicitationMode::Form {
                            schema,
                            explicit: mode.is_some(),
                        },
                        &["message", "mode", "requestedSchema", "task"],
                    )
                }
                Some("url") => (
                    ElicitationMode::Url {
                        url: string(params, "url", "params.url")?,
                        id: optional(params, "elicitationId")?,
                    },
                    &["message", "mode", "url", "elicitationId", "task"],
                ),
                _ => return Err(Error("params.mode")),
            };
            let elicitation = Elicitation {
                message,
                interaction,
                task: optional(params, "task")?,
                extensions: extensions(params, known),
            };
            elicitation_fits(&elicitation)?;
            AskParameters::Elicitation(elicitation)
        }
        Some("sampling/createMessage") => {
            let sampling = Sampling::decode(params, "params")?;
            sampling_fits(&sampling)?;
            AskParameters::Sampling(Box::new(sampling))
        }
        _ => AskParameters::Unknown(params),
    };
    Ok(Some(parameters))
}

pub(crate) fn read_tool_call(bytes: &[u8]) -> Result<crate::ir::ToolCall<'_>, Error> {
    let params = Json::read(bytes).map_err(|_| Error("params"))?;
    let call = crate::ir::ToolCall::decode(params, "params")?;
    tool_call_fits(&call)?;
    Ok(call)
}
