// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use crate::ir::{Metadata, Parameters, Request, RequestMetadata};
use std::collections::BTreeMap;

const REQUEST_REVISION: &str = "io.modelcontextprotocol/protocolVersion";
const REQUEST_CAPABILITIES: &str = "io.modelcontextprotocol/clientCapabilities";

pub(crate) fn read_request(bytes: &[u8]) -> Result<Request<'_>, Error> {
    let object = Json::read(bytes).map_err(|_| Error("request"))?;
    let parameters = object
        .member("params")
        .map(|params| {
            if !params.bytes().starts_with(b"{") {
                return Err(Error("params"));
            }
            let metadata = params
                .member("_meta")
                .map(|meta| -> Result<Metadata<'_>, Error> {
                    if !meta.bytes().starts_with(b"{") {
                        return Ok(Metadata::Malformed(meta));
                    }
                    Ok(Metadata::Fields(RequestMetadata {
                        revision: meta
                            .member(REQUEST_REVISION)
                            .map(|v| v.text().ok_or(Error("params._meta.protocolVersion")))
                            .transpose()?,
                        capabilities: meta.member(REQUEST_CAPABILITIES),
                        progress: meta.member("progressToken"),
                        extensions: extensions(
                            meta,
                            &[REQUEST_REVISION, REQUEST_CAPABILITIES, "progressToken"],
                        ),
                    }))
                })
                .transpose()?;
            Ok(Parameters {
                metadata,
                members: extensions(params, &["_meta"]),
            })
        })
        .transpose()?;
    Ok(Request {
        id: object.member("id"),
        method: string(object, "method", "method")?,
        parameters,
        extensions: extensions(object, &["id", "method", "params"]),
    })
}

/// Rebinding an operation id also rebinds its non-null progress token. The id is numeric on
/// the upstream session leg, as required by the session's monotonically allocated ids.
enum RequestField<'r, 'a> {
    Json(&'r Json<'a>),
    Text(&'r str),
    Id(u64),
    Parameters(ParametersWire<'r, 'a>),
    Metadata(MetadataWire<'r, 'a>),
}
impl Serialize for RequestField<'_, '_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Json(value) => value.serialize(serializer),
            Self::Text(value) => value.serialize(serializer),
            Self::Id(value) => value.serialize(serializer),
            Self::Parameters(value) => value.serialize(serializer),
            Self::Metadata(value) => value.serialize(serializer),
        }
    }
}

struct RequestWire<'r, 'a> {
    request: &'r Request<'a>,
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
            fields.insert(key, RequestField::Json(value));
        }
        if MODERN {
            if let Some(revision) = &meta.revision {
                fields.insert(REQUEST_REVISION, RequestField::Text(revision));
            }
            if let Some(capabilities) = &meta.capabilities {
                fields.insert(REQUEST_CAPABILITIES, RequestField::Json(capabilities));
            }
        }
        let rebound;
        if let Some(progress) = &meta.progress {
            if let Some(id) = self.id.filter(|_| progress.bytes() != b"null") {
                rebound = format!("busbar-{id}");
                fields.insert("progressToken", RequestField::Text(&rebound));
            } else {
                fields.insert("progressToken", RequestField::Json(progress));
            }
        }
        fields.serialize(serializer)
    }
}

struct ParametersWire<'r, 'a> {
    parameters: &'r Parameters<'a>,
    id: Option<u64>,
}
impl Serialize for ParametersWire<'_, '_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut fields: BTreeMap<&str, RequestField<'_, '_>> = BTreeMap::new();
        for (key, value) in &self.parameters.members {
            fields.insert(key, RequestField::Json(value));
        }
        if let Some(meta) = &self.parameters.metadata {
            match meta {
                Metadata::Fields(meta)
                    if MODERN || meta.progress.is_some() || !meta.extensions.is_empty() =>
                {
                    fields.insert(
                        "_meta",
                        RequestField::Metadata(MetadataWire {
                            metadata: meta,
                            id: self.id,
                        }),
                    );
                }
                Metadata::Fields(_) => (),
                Metadata::Malformed(value) => {
                    fields.insert("_meta", RequestField::Json(value));
                }
            }
        }
        fields.serialize(serializer)
    }
}

impl Serialize for RequestWire<'_, '_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let request = self.request;
        let mut fields: BTreeMap<&str, RequestField<'_, '_>> = BTreeMap::new();
        for (key, value) in &request.extensions {
            fields.insert(key, RequestField::Json(value));
        }
        if let Some(id) = &self.id {
            fields.insert("id", RequestField::Id(*id));
        } else if let Some(id) = &request.id {
            fields.insert("id", RequestField::Json(id));
        }
        fields.insert("method", RequestField::Text(&request.method));
        let parameters;
        if let Some(params) = &request.parameters {
            parameters = ParametersWire {
                parameters: params,
                id: self.id,
            };
            fields.insert("params", RequestField::Parameters(parameters));
        }
        fields.serialize(serializer)
    }
}

pub(crate) fn write_request(
    request: &Request<'_>,
    id: Option<u64>,
    out: &mut Vec<u8>,
) -> Result<(), Error> {
    busbar_contract::json::to_writer(out, &RequestWire { request, id })
        .map_err(|_| Error("request"))
}
