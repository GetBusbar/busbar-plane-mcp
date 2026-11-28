// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The plane's one SHA-256: the host's (`HostExt::digest_into`, core performs it), never a crate of the plane's own.
//!
//! The host table is one process-wide static handed to `open` (`&'static Host`); `open` installs it here, so the
//! digest helpers deep in the catalogue, trust and ask code take no host argument. A host that cannot digest fails
//! the call it is in (a panic the entry guard turns into FAILED): a digest is a binding (ask state, catalogue
//! generation, trust hash), and a wrong or zero one must never stand in for it. The unit tests run without a host
//! table and hash with `ring` (a dev-dependency), the reference the host's own digest is checked against.
//!
//! [`Sha256`] gathers its pieces and hashes them once (the one-shot form); a streaming host digest replaces the
//! gathering when core offers one.

use busbar_plugin_sdk::codec::hex_lower;

#[cfg(not(test))]
mod host {
    use busbar_plugin_sdk::host::{Digest, Hash, Host, HostExt};
    use std::sync::OnceLock;

    static HOST: OnceLock<&'static Host> = OnceLock::new();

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

/// A SHA-256 over pieces fed one after another: gathered, then hashed once.
#[derive(Default)]
pub(crate) struct Sha256 {
    gathered: Vec<u8>,
}

impl Sha256 {
    /// An empty hash.
    #[must_use]
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Add `bytes` to what is hashed.
    pub(crate) fn update(&mut self, bytes: &[u8]) {
        self.gathered.extend_from_slice(bytes);
    }

    /// The digest of everything added.
    #[must_use]
    pub(crate) fn finish(self) -> [u8; 32] {
        sha256(&self.gathered)
    }
}
