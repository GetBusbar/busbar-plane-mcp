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

fn content<'a>(value: Json<'a>) -> Result<Content<'a>, Error> {
    let kind = string(value, "type", "content[].type")?;
    let kind = match kind.as_ref() {
        "text" => ContentKind::Text(string(value, "text", "content[].text")?),
        _ => return content_other(value, &kind),
    };
    Ok(Content {
        kind,
        annotations: value.member("annotations"),
        extensions: extensions(value, &["type", "text", "annotations"]),
    })
}

fn content_other<'a>(value: Json<'a>, kind: &str) -> Result<Content<'a>, Error> {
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
            let body = match (resource.member("text"), resource.member("blob")) {
                (Some(text), None) => {
                    ResourceBody::Text(text.text().ok_or(Error("resource.text"))?)
                }
                (None, Some(blob)) => {
                    ResourceBody::Blob(blob.text().ok_or(Error("resource.blob"))?)
                }
                _ => return Err(Error("resource.text|blob")),
            };
            (
                ContentKind::Resource(Resource {
                    uri: string(resource, "uri", "resource.uri")?,
                    media_type: resource
                        .member("mimeType")
                        .map(|v| v.text().ok_or(Error("resource.mimeType")))
                        .transpose()?,
                    body,
                    extensions: extensions(resource, &["uri", "mimeType", "text", "blob"]),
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
    let discriminator = object
        .member("resultType")
        .or_else(|| object.member("type"));
    let input_required = ["resultType", "type"]
        .into_iter()
        .any(|key| object.member(key).and_then(Json::text).as_deref() == Some("input_required"));
    let completion = if input_required {
        Completion::InputRequired
    } else {
        match discriminator.and_then(Json::text).as_deref() {
            None | Some("complete") => Completion::Complete,
            Some("input_required") => Completion::InputRequired,
            _ => return Err(Error("resultType")),
        }
    };
    let content = object
        .member("content")
        .map(|array| {
            let mut blocks = Vec::new();
            let mut failure = None;
            if !array.elements(|value| match content(value) {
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
    let is_error = object
        .member("isError")
        .map(|value| match value.bytes() {
            b"true" => Ok(true),
            b"false" => Ok(false),
            _ => Err(Error("isError")),
        })
        .transpose()?;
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

/// Authority facts are independent of parameter validation: an elicitation remains an
/// elicitation even when its parameters are malformed. Never substitute another grant.
pub(crate) fn input_required_kind(bytes: &[u8]) -> Option<AskKind> {
    let result = Json::read(bytes).ok()?;
    if !["resultType", "type"]
        .into_iter()
        .any(|key| result.member(key).and_then(Json::text).as_deref() == Some("input_required"))
    {
        return None;
    }
    let mut kind = None;
    if let Some(requests) = result.member("inputRequests") {
        requests.members(|_, request| {
            let method = request.member("method").and_then(Json::text);
            let required = ask_kind(method.as_deref());
            kind = Some(kind.map_or(required, |old: AskKind| old.max(required)));
        });
    }
    Some(kind.unwrap_or(AskKind::Sampling))
}
