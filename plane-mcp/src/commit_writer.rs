// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE COMMIT WRITER: a COMMIT (or one STORE) written operation by operation, each key formatted
//! straight into the record body, in the buffer the caller reuses. It writes the bytes
//! `wire::commit_ops` and `wire::store_caller` write from owned `String` keys and `Vec<Op>`; a test
//! holds it to them. `wire::commit_ops` goes when its last caller does.

use std::fmt::{self, Write as _};

use busbar_plugin_abi::fail::Fail;
use busbar_plugin_abi::plane::{self, tag, CommitRec, StoreRec};
use busbar_plugin_abi::records::{
    commit, tag as generic, Out, RecDelRec, RecPredRec, RecPutRec, Reply, Writer,
};

/// A byte buffer that formatted text is written into.
struct Bytes<'a>(&'a mut Vec<u8>);

impl fmt::Write for Bytes<'_> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.0.extend_from_slice(s.as_bytes());
        Ok(())
    }
}

/// `key` formatted into `body` (cleared first), then `value` appended: one record body, and the key's
/// length.
fn body_of(body: &mut Vec<u8>, key: fmt::Arguments<'_>, value: &[u8]) -> Result<u32, Fail> {
    body.clear();
    Bytes(body)
        .write_fmt(key)
        .map_err(|_| Fail::unsupported())?;
    let key_len = u32::try_from(body.len()).map_err(|_| Fail::unsupported())?;
    body.extend_from_slice(value);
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

    /// The key must hold nothing.
    pub(crate) fn pred_absent(&mut self, key: fmt::Arguments<'_>) -> Result<(), Fail> {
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

    /// The key must hold exactly `expected`.
    pub(crate) fn pred_equals(
        &mut self,
        key: fmt::Arguments<'_>,
        expected: &[u8],
    ) -> Result<(), Fail> {
        let key_len = body_of(self.body, key, expected)?;
        self.tail.put_pod_tail(
            generic::REC_PRED,
            &RecPredRec {
                flags: commit::PRED_EQUALS | commit::REC_CALLER,
                key_len,
            },
            self.body,
        )?;
        Ok(())
    }

    /// Write `value` under the key, expiring after `ttl_s` seconds.
    pub(crate) fn put(
        &mut self,
        key: fmt::Arguments<'_>,
        value: &[u8],
        ttl_s: u64,
    ) -> Result<(), Fail> {
        let key_len = body_of(self.body, key, value)?;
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

    /// Delete the key.
    pub(crate) fn del(&mut self, key: fmt::Arguments<'_>) -> Result<(), Fail> {
        body_of(self.body, key, &[])?;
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

    /// The operations written so far, as the COMMIT record's tail.
    #[cfg(test)]
    pub(crate) fn tail(&self) -> &[u8] {
        self.tail.as_bytes()
    }

    /// The COMMIT record, `check` being the plane's own check word.
    pub(crate) fn finish(self, out: &mut Out<'_>, check: u32) -> Result<(), Fail> {
        out.put_pod_tail(
            tag::COMMIT,
            &CommitRec { check, _r: 0 },
            self.tail.as_bytes(),
        )?;
        Ok(())
    }
}

/// STORE of one record in the caller's scope, its key formatted into `buf` (cleared first), expiring after
/// `ttl_s`.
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
