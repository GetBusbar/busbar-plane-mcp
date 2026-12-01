// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The plane's one SHA-256: the host's (`HostExt::digest_into`, core performs it), never a crate of the plane's own.
//!
//! The host table is one process-wide static handed to `open` (`&'static Host`); `open` installs it here, so the
//! digest helpers deep in the catalogue, trust and ask code take no host argument. A host that cannot digest fails
//! closed as a fault: the panic is caught by the entry guard and answered Status::FAULT (FaultReason::Panic), charged
//! to the instance, not a FAILED answer of the call. A digest is a binding (ask state, catalogue
//! generation, trust hash), and a wrong or zero one must never stand in for it. The unit tests run without a host
//! table and hash with the reference SHA-256 below (FIPS 180-4, tests only): no second crypto library in the plane.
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
    let mut hash = reference::Sha256::default();
    hash.update(bytes);
    hash.finish()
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
    context: reference::Sha256,
}

#[cfg(test)]
impl Sha256 {
    /// An empty hash.
    #[must_use]
    pub(crate) fn new() -> Self {
        counted();
        Self {
            context: reference::Sha256::default(),
        }
    }

    /// Add `bytes` to what is hashed.
    pub(crate) fn update(&mut self, bytes: &[u8]) {
        self.context.update(bytes);
    }

    /// The digest of everything added.
    #[must_use]
    pub(crate) fn finish(self) -> [u8; 32] {
        self.context.finish()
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

/// THE REFERENCE SHA-256 (FIPS 180-4) the unit tests hash with in place of the host's digest: tests only,
/// so the plane carries no crypto library of its own (the host's digest is the one every build uses).
#[cfg(test)]
mod reference {
    const K: [u32; 64] = [
        0x428a_2f98,
        0x7137_4491,
        0xb5c0_fbcf,
        0xe9b5_dba5,
        0x3956_c25b,
        0x59f1_11f1,
        0x923f_82a4,
        0xab1c_5ed5,
        0xd807_aa98,
        0x1283_5b01,
        0x2431_85be,
        0x550c_7dc3,
        0x72be_5d74,
        0x80de_b1fe,
        0x9bdc_06a7,
        0xc19b_f174,
        0xe49b_69c1,
        0xefbe_4786,
        0x0fc1_9dc6,
        0x240c_a1cc,
        0x2de9_2c6f,
        0x4a74_84aa,
        0x5cb0_a9dc,
        0x76f9_88da,
        0x983e_5152,
        0xa831_c66d,
        0xb003_27c8,
        0xbf59_7fc7,
        0xc6e0_0bf3,
        0xd5a7_9147,
        0x06ca_6351,
        0x1429_2967,
        0x27b7_0a85,
        0x2e1b_2138,
        0x4d2c_6dfc,
        0x5338_0d13,
        0x650a_7354,
        0x766a_0abb,
        0x81c2_c92e,
        0x9272_2c85,
        0xa2bf_e8a1,
        0xa81a_664b,
        0xc24b_8b70,
        0xc76c_51a3,
        0xd192_e819,
        0xd699_0624,
        0xf40e_3585,
        0x106a_a070,
        0x19a4_c116,
        0x1e37_6c08,
        0x2748_774c,
        0x34b0_bcb5,
        0x391c_0cb3,
        0x4ed8_aa4a,
        0x5b9c_ca4f,
        0x682e_6ff3,
        0x748f_82ee,
        0x78a5_636f,
        0x84c8_7814,
        0x8cc7_0208,
        0x90be_fffa,
        0xa450_6ceb,
        0xbef9_a3f7,
        0xc671_78f2,
    ];

    /// A running SHA-256: the state, the partial block, and how many bytes were added.
    pub(super) struct Sha256 {
        state: [u32; 8],
        block: [u8; 64],
        filled: usize,
        length: u64,
    }

    impl Default for Sha256 {
        fn default() -> Self {
            Self {
                state: [
                    0x6a09_e667,
                    0xbb67_ae85,
                    0x3c6e_f372,
                    0xa54f_f53a,
                    0x510e_527f,
                    0x9b05_688c,
                    0x1f83_d9ab,
                    0x5be0_cd19,
                ],
                block: [0; 64],
                filled: 0,
                length: 0,
            }
        }
    }

    impl Sha256 {
        pub(super) fn update(&mut self, bytes: &[u8]) {
            for &byte in bytes {
                self.block[self.filled] = byte;
                self.filled += 1;
                if self.filled == 64 {
                    self.compress();
                    self.filled = 0;
                }
            }
            self.length = self
                .length
                .wrapping_add(u64::try_from(bytes.len()).unwrap_or(u64::MAX));
        }

        pub(super) fn finish(mut self) -> [u8; 32] {
            let bits = self.length.wrapping_mul(8);
            self.block[self.filled] = 0x80;
            self.filled += 1;
            if self.filled > 56 {
                self.block[self.filled..].fill(0);
                self.compress();
                self.filled = 0;
            }
            self.block[self.filled..56].fill(0);
            self.block[56..].copy_from_slice(&bits.to_be_bytes());
            self.compress();
            let mut out = [0u8; 32];
            for (word, chunk) in self.state.iter().zip(out.as_chunks_mut::<4>().0) {
                *chunk = word.to_be_bytes();
            }
            out
        }

        fn compress(&mut self) {
            let mut w = [0u32; 64];
            for (word, chunk) in w.iter_mut().zip(self.block.as_chunks::<4>().0) {
                *word = u32::from_be_bytes(*chunk);
            }
            for i in 16..64 {
                let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
                let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
                w[i] = w[i - 16]
                    .wrapping_add(s0)
                    .wrapping_add(w[i - 7])
                    .wrapping_add(s1);
            }
            let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.state;
            for (k, wi) in K.iter().zip(w.iter()) {
                let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
                let ch = (e & f) ^ (!e & g);
                let t1 = h
                    .wrapping_add(s1)
                    .wrapping_add(ch)
                    .wrapping_add(*k)
                    .wrapping_add(*wi);
                let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
                let maj = (a & b) ^ (a & c) ^ (b & c);
                let t2 = s0.wrapping_add(maj);
                h = g;
                g = f;
                f = e;
                e = d.wrapping_add(t1);
                d = c;
                c = b;
                b = a;
                a = t1.wrapping_add(t2);
            }
            for (state, add) in self.state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
                *state = state.wrapping_add(add);
            }
        }
    }

    /// The FIPS 180-4 vectors: the empty message, `abc`, and a two-block message.
    #[test]
    fn the_reference_matches_the_standard_vectors() {
        let hex = |bytes: &[u8]| {
            let mut hash = Sha256::default();
            hash.update(bytes);
            busbar_plugin_sdk::codec::hex_lower(&hash.finish())
        };
        assert_eq!(
            hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }
}
