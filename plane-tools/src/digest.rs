// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The plane's one SHA-256: the host's (`HostExt::digest_into`, core performs it), never a crate of the plane's own.
//!
//! The host table is one process-wide static handed to `open` (`&'static Host`); `open` installs it here, so the
//! digest helpers deep in the catalogue, trust and ask code take no host argument. A host that cannot digest fails
//! closed as a fault: the panic is caught by the entry guard and answered Status::FAULT (FaultReason::Panic), charged
//! to the instance, not a FAILED answer of the call. A digest is a binding (ask state, catalogue
//! generation, trust hash), and a wrong or zero one must never stand in for it. The unit tests run without a host
//! table and hash with `ring` (a dev-dependency), the reference the host's own digest is checked against.
//!
//! CHECK (`Open::check`, `check_settled`, `migrate::settle`) never digests: core runs it on a host that denies crypto, often
//! before `open`, so every hash lives on the open path and later (`ToolsCfg::validate_apps_digests` is called by `open`).
//!
//! [`Sha256`] is the host's digest stream: pieces are absorbed by the host as they arrive.

use busbar_plugin_sdk::codec::hex_lower;

#[cfg(not(test))]
mod host {
    use busbar_plugin_sdk::host::{Digest, Hash, Host, HostExt};
    use std::sync::OnceLock;

    static HOST: OnceLock<&'static Host> = OnceLock::new();

    /// The installed host table, if `open` has run.
    pub(super) fn table() -> Option<&'static Host> {
        HOST.get().copied()
    }

    pub(super) fn install(h: &'static Host) {
        let _ = HOST.set(h);
    }

    pub(super) fn sha256(bytes: &[u8]) -> [u8; 32] {
        let Some(h) = HOST.get() else {
            panic!("the SHA-256 was asked for before the plane was opened");
        };
        let mut digest = Digest::empty();
        if h.digest_into(Hash::Sha256, bytes, &mut digest).is_err() {
            panic!("the host could not compute a SHA-256");
        }
        let mut out = [0u8; 32];
        for (to, from) in out.iter_mut().zip(digest.as_slice()) {
            *to = *from;
        }
        out
    }
}

/// Keep the host table `open` was handed, for [`sha256`].
#[cfg(not(test))]
pub(crate) fn install(h: &'static busbar_plugin_sdk::host::Host) {
    host::install(h);
}

/// Keep the host table `open` was handed, for [`sha256`] (unit tests hash without one).
#[cfg(test)]
pub(crate) fn install(_h: &'static busbar_plugin_sdk::host::Host) {}

/// The SHA-256 of `bytes`.
#[cfg(not(test))]
#[must_use]
pub(crate) fn sha256(bytes: &[u8]) -> [u8; 32] {
    host::sha256(bytes)
}

/// The SHA-256 of `bytes` (unit tests: the reference implementation).
#[cfg(test)]
#[must_use]
pub(crate) fn sha256(bytes: &[u8]) -> [u8; 32] {
    counted();
    let digest = ring::digest::digest(&ring::digest::SHA256, bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(digest.as_ref());
    out
}

/// The SHA-256 of `bytes` as lowercase hex.
#[must_use]
pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    hex_lower(&sha256(bytes))
}

/// A SHA-256 over pieces fed one after another: the host keeps the running digest (`HostExt::hash_stream`), each
/// piece absorbed as it arrives, nothing gathered here. Like [`sha256`], a host that cannot digest fails the call.
#[cfg(not(test))]
pub(crate) struct Sha256 {
    stream: busbar_plugin_sdk::host::HashStream<'static>,
}

#[cfg(not(test))]
impl Sha256 {
    /// An empty hash.
    #[must_use]
    pub(crate) fn new() -> Self {
        use busbar_plugin_sdk::host::{Hash, HostExt};
        let Some(h) = host::table() else {
            panic!("the SHA-256 was asked for before the plane was opened");
        };
        match h.hash_stream(Hash::Sha256) {
            Ok(stream) => Self { stream },
            Err(_) => panic!("the host could not start a SHA-256"),
        }
    }

    /// Add `bytes` to what is hashed.
    pub(crate) fn update(&mut self, bytes: &[u8]) {
        if self.stream.update(bytes).is_err() {
            panic!("the host could not absorb into a SHA-256");
        }
    }

    /// The digest of everything added.
    #[must_use]
    pub(crate) fn finish(self) -> [u8; 32] {
        let mut digest = busbar_plugin_sdk::host::Digest::empty();
        if self.stream.finish_into(&mut digest).is_err() {
            panic!("the host could not finish a SHA-256");
        }
        let mut out = [0u8; 32];
        for (to, from) in out.iter_mut().zip(digest.as_slice()) {
            *to = *from;
        }
        out
    }
}

/// A SHA-256 over pieces fed one after another (unit tests: the reference implementation).
#[cfg(test)]
pub(crate) struct Sha256 {
    context: ring::digest::Context,
}

#[cfg(test)]
impl Sha256 {
    /// An empty hash.
    #[must_use]
    pub(crate) fn new() -> Self {
        counted();
        Self {
            context: ring::digest::Context::new(&ring::digest::SHA256),
        }
    }

    /// Add `bytes` to what is hashed.
    pub(crate) fn update(&mut self, bytes: &[u8]) {
        self.context.update(bytes);
    }

    /// The digest of everything added.
    #[must_use]
    pub(crate) fn finish(self) -> [u8; 32] {
        let mut out = [0u8; 32];
        out.copy_from_slice(self.context.finish().as_ref());
        out
    }
}

#[cfg(test)]
thread_local! {
    static CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
fn counted() {
    CALLS.with(|c| c.set(c.get() + 1));
}

/// How many digests this thread has asked for (unit tests: proves a path hashes, or does not).
#[cfg(test)]
pub(crate) fn calls() -> usize {
    CALLS.with(std::cell::Cell::get)
}
