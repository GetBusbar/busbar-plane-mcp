// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE COMMIT WRITER: a COMMIT (or one STORE) written operation by operation, each key formatted
//! straight into the record body, in the call's reused buffer (`Call::scratch`). It writes the bytes
//! `wire::commit_ops` (deleted, its last caller gone) wrote from owned `String` keys and a `Vec<Op>`; a test
//! holds this writer to the bytes it wrote (and `wire_record_pins` to the joined-buffer bytes before that). The one commit writer.

use std::fmt::{self, Write as _};

use busbar_plugin_abi::fail::Fail;
use busbar_plugin_abi::plane::{self, tag, CommitRec, StoreRec};
use busbar_plugin_abi::records::{
    commit, tag as generic, Out, Pod, RecDelRec, RecPredRec, RecPutRec, Reply, Writer,
};

use crate::tool_tasks::Ops;

/// Run `f` over a commit writer on `buf`, the call's reused buffer (`Call::scratch`).
pub(crate) fn with_writer<R>(buf: &mut Vec<u8>, f: impl FnOnce(&mut CommitWriter<'_>) -> R) -> R {
    f(&mut CommitWriter::new(buf))
}

/// A byte buffer that formatted text is written into.
struct Bytes<'a>(&'a mut Vec<u8>);

impl fmt::Write for Bytes<'_> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.0.extend_from_slice(s.as_bytes());
        Ok(())
    }
}

/// `key` formatted into `body` (cleared first); the key's length.
fn key_into(body: &mut Vec<u8>, key: fmt::Arguments<'_>) -> Result<u32, Fail> {
    body.clear();
    Bytes(body)
        .write_fmt(key)
        .map_err(|_| Fail::unsupported())?;
    u32::try_from(body.len()).map_err(|_| Fail::unsupported())
}

/// `key` formatted into `body` (cleared first), then `value` appended: one record body, and the key's
/// length.
fn body_of(body: &mut Vec<u8>, key: fmt::Arguments<'_>, value: &[u8]) -> Result<u32, Fail> {
    let key_len = key_into(body, key)?;
    body.extend_from_slice(value);
    Ok(key_len)
}

/// Borrow the SDK POD header through its padding-free byte representation.
fn header_bytes<T: Pod>(header: &T) -> &[u8] {
    header.as_bytes()
}

/// [`body_of`] with the value given as format arguments, formatted after the key.
fn body_of_args(
    body: &mut Vec<u8>,
    key: fmt::Arguments<'_>,
    value: fmt::Arguments<'_>,
) -> Result<u32, Fail> {
    let key_len = key_into(body, key)?;
    Bytes(body)
        .write_fmt(value)
        .map_err(|_| Fail::unsupported())?;
    Ok(key_len)
}

/// One COMMIT's operations, in order: predicates first, as the caller writes them.
pub(crate) struct CommitWriter<'b> {
    tail: Reply,
    body: &'b mut Vec<u8>,
}

impl<'b> CommitWriter<'b> {
    /// A writer over `buf`, which it clears: the caller's buffer, kept for the next commit.
    pub(crate) fn new(buf: &'b mut Vec<u8>) -> Self {
        buf.clear();
        CommitWriter {
            tail: Reply::new(),
            body: buf,
        }
    }

    /// The operations written so far, as the COMMIT record's tail.
    #[cfg(test)]
    pub(crate) fn tail(&self) -> &[u8] {
        self.tail.as_bytes()
    }

    /// Refresh an immutable dependency before publishing the buffered transaction.
    pub(crate) fn store_dependency(
        &mut self,
        out: &mut Out<'_>,
        key: fmt::Arguments<'_>,
        value: &[u8],
        ttl_s: u64,
    ) -> Result<(), Fail> {
        store_caller_key(out, self.body, key, value, ttl_s)
    }

    /// The COMMIT record, `check` being the plane's own check word.
    ///
    /// # Errors
    ///
    /// A record the host's buffer cannot take.
    pub(crate) fn finish(&self, out: &mut Out<'_>, check: u32) -> Result<(), Fail> {
        out.put_pod_tail(
            tag::COMMIT,
            &CommitRec { check, _r: 0 },
            self.tail.as_bytes(),
        )?;
        Ok(())
    }
}

impl Ops for CommitWriter<'_> {
    fn pred_absent(&mut self, key: fmt::Arguments<'_>) -> Result<(), Fail> {
        let key_len = body_of(self.body, key, &[])?;
        self.tail.put_pod_tail(
            generic::REC_PRED,
            &RecPredRec {
                flags: commit::PRED_ABSENT | commit::REC_CALLER,
                key_len,
            },
            self.body,
        )?;
        Ok(())
    }

    fn pred_equals(&mut self, key: fmt::Arguments<'_>, expected: &[u8]) -> Result<(), Fail> {
        let key_len = key_into(self.body, key)?;
        let header = RecPredRec {
            flags: commit::PRED_EQUALS | commit::REC_CALLER,
            key_len,
        };
        self.tail.put_parts(
            generic::REC_PRED,
            &[header_bytes(&header), self.body, expected],
        )?;
        Ok(())
    }

    fn put(&mut self, key: fmt::Arguments<'_>, value: &[u8], ttl_s: u64) -> Result<(), Fail> {
        let key_len = key_into(self.body, key)?;
        let header = RecPutRec {
            flags: commit::REC_CALLER,
            key_len,
            ttl_s,
        };
        self.tail
            .put_parts(generic::REC_PUT, &[header_bytes(&header), self.body, value])?;
        Ok(())
    }

    fn put_args(
        &mut self,
        key: fmt::Arguments<'_>,
        value: fmt::Arguments<'_>,
        ttl_s: u64,
    ) -> Result<(), Fail> {
        let key_len = body_of_args(self.body, key, value)?;
        self.tail.put_pod_tail(
            generic::REC_PUT,
            &RecPutRec {
                flags: commit::REC_CALLER,
                key_len,
                ttl_s,
            },
            self.body,
        )?;
        Ok(())
    }

    fn put_json<T: serde::Serialize + ?Sized>(
        &mut self,
        key: fmt::Arguments<'_>,
        value: &T,
        ttl_s: u64,
    ) -> Result<(), Fail> {
        let key_len = key_into(self.body, key)?;
        busbar_contract::json::to_writer(&mut *self.body, value)
            .map_err(|_| Fail::unsupported())?;
        self.tail.put_pod_tail(
            generic::REC_PUT,
            &RecPutRec {
                flags: commit::REC_CALLER,
                key_len,
                ttl_s,
            },
            self.body,
        )?;
        Ok(())
    }

    fn del(&mut self, key: fmt::Arguments<'_>) -> Result<(), Fail> {
        key_into(self.body, key)?;
        self.tail.put_pod_tail(
            generic::REC_DEL,
            &RecDelRec {
                flags: commit::REC_CALLER,
                _r: 0,
            },
            self.body,
        )?;
        Ok(())
    }
}

/// STORE of one record in the caller's scope, its key formatted into `buf` (cleared first), expiring after
/// `ttl_s`.
///
/// # Errors
///
/// A record the host's buffer cannot take.
pub(crate) fn store_caller_key(
    out: &mut Out<'_>,
    buf: &mut Vec<u8>,
    key: fmt::Arguments<'_>,
    value: &[u8],
    ttl_s: u64,
) -> Result<(), Fail> {
    let key_len = body_of(buf, key, value)?;
    out.put_pod_tail(
        tag::STORE,
        &StoreRec {
            flags: plane::LK_CALLER,
            key_len,
            ttl_s,
        },
        buf,
    )?;
    Ok(())
}

#[cfg(test)]
#[path = "tests/commit_writer_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "tests/wire_record_pins.rs"]
mod wire_record_pins;
