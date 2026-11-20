// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! What this plane still reads of the contract's old plugin SDK, moved here when the engine deleted
//! it as unused (2947cc1e7b): the invocation IR the hook projection walks and the secret-JSON
//! custody its arguments are held in.

pub(crate) mod invoke;
pub(crate) mod secret_json;
