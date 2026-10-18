// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use crate::ir::{Metadata, Request, RequestMetadata};
use std::collections::BTreeMap;

const REQUEST_REVISION: &str = "io.modelcontextprotocol/protocolVersion";
const REQUEST_CAPABILITIES: &str = "io.modelcontextprotocol/clientCapabilities";

const REQUEST_CLIENT: &str = "io.modelcontextprotocol/clientInfo";
const REQUEST_LOG_LEVEL: &str = "io.modelcontextprotocol/logLevel";

fn metadata_fits(metadata: &RequestMetadata<'_>) -> Result<(), Error> {
    if !MODERN && metadata.client.is_some() {
        return Err(Error(REQUEST_CLIENT));
    }
    if !MODERN && metadata.log_level.is_some() {
        return Err(Error(REQUEST_LOG_LEVEL));
    }
    Ok(())
}

pub(crate) fn read_request(bytes: &[u8]) -> Result<Request<'_>, Error> {
    let object = Json::read(bytes).map_err(|_| Error("request"))?;
    let name = string(object, "method", "method")?;
    let version = object.member("jsonrpc");
    if version.is_some_and(|v| v.text().as_deref() != Some("2.0")) {
        return Err(Error("jsonrpc"));
    }
    if object.member("result").is_some() || object.member("error").is_some() {
        return Err(Error("response"));
    }
    let params = object.member("params");
    let has_parameters = params.is_some();
    let params = params.unwrap_or(Json::EMPTY_OBJECT);
    if !params.bytes().starts_with(b"{") {
        return Err(Error("params"));
    }
    let metadata = params
        .member("_meta")
        .map(|meta| -> Result<Metadata<'_>, Error> {
            if !meta.bytes().starts_with(b"{") {
                return Ok(Metadata::Malformed(meta));
            }
            let metadata = RequestMetadata {
                revision: meta
                    .member(REQUEST_REVISION)
                    .map(|v| v.text().ok_or(Error("params._meta.protocolVersion")))
                    .transpose()?,
                capabilities: meta.member(REQUEST_CAPABILITIES),
                client: optional(meta, REQUEST_CLIENT)?,
                log_level: optional(meta, REQUEST_LOG_LEVEL)?,
                progress: meta.member("progressToken"),
                extensions: extensions(
                    meta,
                    &[
                        REQUEST_REVISION,
                        REQUEST_CAPABILITIES,
                        REQUEST_CLIENT,
                        REQUEST_LOG_LEVEL,
                        "progressToken",
                    ],
                ),
            };
            metadata_fits(&metadata)?;
            Ok(Metadata::Fields(metadata))
        })
        .transpose()?;
    let operation = operation(name, params)?;
    operation_fits(&operation)?;
    Ok(Request {
        has_jsonrpc: version.is_some(),
        id: optional(object, "id")?,
        operation,
        has_parameters,
        metadata,
        extensions: extensions(object, &["id", "jsonrpc", "method", "params"]),
    })
}

/// Rebinding an operation id also rebinds its non-null progress token. The id is numeric on
/// the upstream session leg, as required by the session's monotonically allocated ids.
enum RequestField<'r, 'a> {
    Json(Json<'a>),
    Text(&'r str),
    Client(&'r ClientInfo<'a>),
    Level(Severity),
    Id(u64),
    Parameters(ParametersWire<'r, 'a>),
}
impl Serialize for RequestField<'_, '_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Json(value) => value.serialize(serializer),
            Self::Text(value) => value.serialize(serializer),
            Self::Client(value) => value.encode(serializer),
            Self::Level(value) => value.encode(serializer),
            Self::Id(value) => value.serialize(serializer),
            Self::Parameters(value) => value.serialize(serializer),
        }
    }
}

struct RequestWire<'r, 'a> {
    request: &'r Request<'a>,
    original_id: Option<Json<'a>>,
    id: Option<u64>,
}

struct MetadataWire<'r, 'a> {
    metadata: &'r RequestMetadata<'a>,
    id: Option<u64>,
}

impl Serialize for MetadataWire<'_, '_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let meta = self.metadata;
        let mut fields: BTreeMap<&str, RequestField<'_, '_>> = BTreeMap::new();
        for (key, value) in &meta.extensions {
            fields.insert(key, RequestField::Json(*value));
        }
        if MODERN {
            if let Some(client) = &meta.client {
                fields.insert(REQUEST_CLIENT, RequestField::Client(client));
            }
            if let Some(level) = meta.log_level {
                fields.insert(REQUEST_LOG_LEVEL, RequestField::Level(level));
            }
            if let Some(revision) = &meta.revision {
                fields.insert(REQUEST_REVISION, RequestField::Text(revision));
            }
            if let Some(capabilities) = &meta.capabilities {
                fields.insert(REQUEST_CAPABILITIES, RequestField::Json(*capabilities));
            }
        }
        let rebound;
        if let Some(progress) = &meta.progress {
            if let Some(id) = self.id.filter(|_| progress.bytes() != b"null") {
                rebound = format!("busbar-{id}");
                fields.insert("progressToken", RequestField::Text(&rebound));
            } else {
                fields.insert("progressToken", RequestField::Json(*progress));
            }
        }
        fields.serialize(serializer)
    }
}

struct ParametersWire<'r, 'a> {
    request: &'r Request<'a>,
    id: Option<u64>,
}
impl Serialize for ParametersWire<'_, '_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(None)?;
        if let Some(meta) = &self.request.metadata {
            match meta {
                Metadata::Fields(meta)
                    if MODERN || meta.progress.is_some() || !meta.extensions.is_empty() =>
                {
                    map.serialize_entry(
                        "_meta",
                        &MetadataWire {
                            metadata: meta,
                            id: self.id,
                        },
                    )?;
                }
                Metadata::Fields(_) => (),
                Metadata::Malformed(value) => map.serialize_entry("_meta", value)?,
            }
        }
        self.request.operation.entries(&mut map)?;
        map.end()
    }
}

impl Serialize for RequestWire<'_, '_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let request = self.request;
        let mut fields: BTreeMap<&str, RequestField<'_, '_>> = BTreeMap::new();
        for (key, value) in &request.extensions {
            fields.insert(key, RequestField::Json(*value));
        }
        if let Some(id) = &self.id {
            fields.insert("id", RequestField::Id(*id));
        } else if let Some(id) = self.original_id {
            fields.insert("id", RequestField::Json(id));
        }
        if request.has_jsonrpc {
            fields.insert("jsonrpc", RequestField::Text("2.0"));
        }
        fields.insert("method", RequestField::Text(method(&request.operation)));
        let parameters;
        if request.has_parameters || request.metadata.is_some() {
            parameters = ParametersWire {
                request,
                id: self.id,
            };
            fields.insert("params", RequestField::Parameters(parameters));
        }
        fields.serialize(serializer)
    }
}

pub(crate) fn write_request(
    request: &Request<'_>,
    original_id: Option<Json<'_>>,
    id: Option<u64>,
    out: &mut Vec<u8>,
) -> Result<(), Error> {
    operation_fits(&request.operation)?;
    if let Some(Metadata::Fields(metadata)) = &request.metadata {
        metadata_fits(metadata)?;
    }
    busbar_plugin_sdk::json::to_writer(
        out,
        &RequestWire {
            request,
            original_id,
            id,
        },
    )
    .map_err(|_| Error("request"))
}
