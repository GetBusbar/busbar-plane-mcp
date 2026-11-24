// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! BUSBAR'S OWN ASK (elicitation): an `InputRequiredResult` composed entirely from operator
//! configuration, filtered by the caller's declared capabilities and sealed in a `requestState`
//! busbar mints.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fmt::Write as _;

use busbar_contract::json;
use busbar_contract::jsonrpc::result_bytes;

use crate::codec::json;
use crate::raw::Raw;

use crate::tools_config::{AskRoundCfg, ASK_ELICITATION, ASK_ROOTS, ASK_SAMPLING};

pub use authored::CallerAsk;

/// `{}`: what an operator's ask without `params` sends.
#[derive(serde::Serialize)]
struct EmptyObject {}

/// `{"reason": ..}`: the data of a refused request state (members in key order, as the facade wrote a
/// built object).
#[derive(serde::Serialize)]
struct Reason {
    reason: &'static str,
}

/// The data of a refusal naming the capabilities a round needs (members in key order).
#[derive(serde::Serialize)]
struct MissingCapability<'a> {
    reason: &'static str,
    #[serde(rename = "requiredCapabilities")]
    required_capabilities: BTreeMap<&'a str, EmptyObject>,
}

/// READING WRITTEN JSON WITHOUT A TREE: the member, element and string readers over the bytes a
/// [`Raw`] holds (compact, as the facade writes them), and [`Verbatim`](read::Verbatim), a member
/// kept as its bytes in a map the facade writes in key order.
pub(crate) mod read {
    use std::borrow::Cow;
    use std::collections::BTreeMap;

    use busbar_contract::json::{self, LazyValue};
    use busbar_contract::spans;
    /// One member's value, as its written bytes, in a map the facade writes in key order.
    pub(crate) struct Verbatim<'a>(pub(crate) &'a [u8]);

    impl serde::Serialize for Verbatim<'_> {
        fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            let lazy: LazyValue<'_> = json::parse(self.0).map_err(serde::ser::Error::custom)?;
            lazy.serialize(serializer)
        }
    }

    /// The members of an object, by key (unescaped): each value as written.
    pub(crate) type Members<'a> = BTreeMap<Cow<'a, str>, Verbatim<'a>>;

    /// The text of the JSON string `bytes` holds, unescaped; `None` when it is not a string.
    pub(crate) fn text(bytes: &[u8]) -> Option<Cow<'_, str>> {
        let inner = bytes.strip_prefix(b"\"")?.strip_suffix(b"\"")?;
        if inner.contains(&b'\\') {
            json::parse::<String>(bytes).ok().map(Cow::Owned)
        } else {
            std::str::from_utf8(inner).ok().map(Cow::Borrowed)
        }
    }

    /// The members of the object `bytes` holds, each key unescaped and each value as written;
    /// `false` when `bytes` is not an object. Nothing is built: the keys borrow from `bytes`
    /// unless escaped.
    pub(crate) fn members<'a>(
        bytes: &'a [u8],
        mut each: impl FnMut(Cow<'a, str>, &'a [u8]),
    ) -> bool {
        spans::scan(bytes, 0, |member| {
            let Some(key) = text(member.raw_key) else {
                return;
            };
            if let Some(value) = bytes.get(member.value_start..member.value_end) {
                each(key, value);
            }
        })
        .is_some()
    }

    /// The members of the object `bytes` holds, in key order (the last of a repeated key); an empty
    /// map when `bytes` is not an object.
    pub(crate) fn map_of(bytes: &[u8]) -> Members<'_> {
        let mut map = BTreeMap::new();
        members(bytes, |key, value| {
            map.insert(key, Verbatim(value));
        });
        map
    }

    /// The value of member `key` of the object `bytes` holds, as written; the last such member.
    pub(crate) fn member<'a>(bytes: &'a [u8], key: &str) -> Option<&'a [u8]> {
        let mut found = None;
        spans::scan(bytes, 0, |m| {
            if m.is(key) {
                found = bytes.get(m.value_start..m.value_end);
            }
        })?;
        found
    }

    /// Whether `bytes` is a JSON object that has a member `key`.
    pub(crate) fn has_member(bytes: &[u8], key: &str) -> bool {
        member(bytes, key).is_some()
    }

    /// Whether `bytes` is a JSON object.
    pub(crate) fn is_object(bytes: &[u8]) -> bool {
        spans::scan(bytes, 0, |_| {}).is_some()
    }

    /// Whether `bytes` is a JSON object with no member.
    pub(crate) fn is_empty_object(bytes: &[u8]) -> bool {
        let mut any = false;
        spans::scan(bytes, 0, |_| any = true).is_some() && !any
    }

    /// `at` moved past the JSON whitespace at it.
    fn past_ws(bytes: &[u8], mut at: usize) -> usize {
        while matches!(bytes.get(at), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            at += 1;
        }
        at
    }

    /// The elements of the array `bytes` holds, each as written, and how many there were; `None`
    /// when `bytes` is not an array.
    pub(crate) fn elements<'a>(bytes: &'a [u8], mut each: impl FnMut(&'a [u8])) -> Option<usize> {
        let mut at = past_ws(bytes, 0);
        if bytes.get(at) != Some(&b'[') {
            return None;
        }
        at = past_ws(bytes, at + 1);
        if bytes.get(at) == Some(&b']') {
            return Some(0);
        }
        let mut count = 0;
        loop {
            let end = spans::value_end(bytes, at)?;
            each(bytes.get(at..end)?);
            count += 1;
            at = past_ws(bytes, end);
            match bytes.get(at) {
                Some(b',') => at = past_ws(bytes, at + 1),
                Some(b']') => return Some(count),
                _ => return None,
            }
        }
    }

    /// The text of the JSON string `bytes` holds, as an owned `String` read out by the facade.
    pub(crate) fn owned_text(bytes: &[u8]) -> Option<Cow<'static, str>> {
        json::parse::<String>(bytes).ok().map(Cow::Owned)
    }

    /// What a sink is handed to write into.
    struct SinkWriter<'a, F>(&'a mut F);

    impl<F: FnMut(&[u8])> std::io::Write for SinkWriter<'_, F> {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            (self.0)(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// `bytes` written with every object's members in key order, recursively, to `sink`, piece by
    /// piece: key order is not part of what a digest binds, any change of key, value or shape is.
    pub(crate) fn canonical<F: FnMut(&[u8])>(bytes: &[u8], sink: &mut F) {
        match bytes.first() {
            Some(b'{') => {
                sink(b"{");
                let mut first = true;
                for (key, value) in &map_of(bytes) {
                    if !first {
                        sink(b",");
                    }
                    first = false;
                    // A string always has a written form.
                    let _written = json::to_writer(&mut SinkWriter(sink), key);
                    sink(b":");
                    canonical(value.0, sink);
                }
                sink(b"}");
            }
            Some(b'[') => {
                sink(b"[");
                let mut first = true;
                elements(bytes, |element| {
                    if !first {
                        sink(b",");
                    }
                    first = false;
                    canonical(element, sink);
                });
                sink(b"]");
            }
            _ => sink(bytes),
        }
    }
}

use read::{has_member, is_object, member, members, Verbatim};

/// THE PRIVACY BOUNDARY: outside this module a [`CallerAsk`]'s fields do not exist, so the one way
/// to make one is [`CallerAsk::from_config`].
mod authored {
    use crate::raw::Raw;
    use crate::tools_config::AskEntryCfg;

    /// One ask busbar makes of its caller: an entry of the `inputRequests` map.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct CallerAsk {
        key: String,
        method: String,
        params: Raw,
    }

    impl CallerAsk {
        /// THE ONLY CONSTRUCTOR: an operator-written map entry.
        #[must_use]
        pub fn from_config(key: &str, cfg: &AskEntryCfg) -> Self {
            // What a task that parks on this ask keeps of it: made once here, owned by the park.
            CallerAsk {
                key: String::from(key),
                method: cfg.method.clone(),
                params: match &cfg.params {
                    Some(params) => Raw::of(params),
                    None => Raw::empty_object(),
                },
            }
        }

        /// The entry's key in `inputRequests`.
        #[must_use]
        pub fn key(&self) -> &str {
            &self.key
        }

        /// The ask taken apart, its key, method and `params` moved out: what a parked task
        /// keeps of it.
        #[must_use]
        pub fn into_parts(self) -> (String, String, Raw) {
            (self.key, self.method, self.params)
        }
    }
}

/// The client capability that gates an ask of `method`.
fn capability_of(method: &str) -> Option<&'static str> {
    match method {
        ASK_ELICITATION => Some("elicitation"),
        ASK_SAMPLING => Some("sampling"),
        ASK_ROOTS => Some("roots"),
        _ => None,
    }
}

impl CallerAsk {}

/// How long a minted `requestState` stands, in seconds: a short replay window.
pub const DEFAULT_TTL_SECS: u64 = 300;

/// The notification a caller announces its roots moved with: every state it was sealed under that
/// carries a roots answer stops verifying.
pub const NOTIFY_ROOTS_LIST_CHANGED: &str = "notifications/roots/list_changed";

/// The principal an ungoverned deployment's state is bound to: it has exactly one.
pub const UNGOVERNED: &str = "<ungoverned>";

/// THE SEALED PAYLOAD: who, which request, which round, and when.
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct AskState {
    /// The authenticated principal.
    #[serde(rename = "p")]
    pub principal: String,
    /// `tools/call` or `prompts/get`.
    #[serde(rename = "m")]
    pub method: String,
    /// The published capability name.
    #[serde(rename = "c")]
    pub capability: String,
    /// The digest of the request's arguments.
    #[serde(rename = "d")]
    pub args_digest: String,
    /// The catalogue generation it was minted under.
    #[serde(rename = "g")]
    pub generation: u64,
    /// The round this state ends.
    #[serde(rename = "r")]
    pub round: u32,
    /// Fresh randomness.
    #[serde(rename = "n")]
    pub nonce: String,
    /// Unix seconds at mint.
    #[serde(rename = "i")]
    pub issued_at: u64,
    /// Seconds of validity.
    #[serde(rename = "t")]
    pub ttl_secs: u64,
    /// The principal's roots epoch at mint, when the exchange includes a roots ask.
    #[serde(rename = "e", default, skip_serializing_if = "Option::is_none")]
    pub roots_epoch: Option<u64>,
    /// Keys actually issued for this round. A new upstream leg seals an empty list.
    #[serde(rename = "k", default, skip_serializing_if = "Option::is_none")]
    pub issued: Option<Vec<String>>,
    /// An earlier accepted operator roots answer is present in the answer bag.
    #[serde(rename = "b", default, skip_serializing_if = "std::ops::Not::not")]
    pub retained_roots: bool,
    /// The upstream's ask relayed to the caller (busbar answers nothing on the caller's
    /// behalf): the member that asked, and its own `requestState`, nested in this one sealed state.
    /// Present only on a state minted for a relayed ask; busbar's own rounds were already answered.
    #[serde(rename = "u", default, skip_serializing_if = "Option::is_none")]
    pub upstream: Option<UpstreamLeg>,
    /// BUSBAR'S OWN ANSWERS SO FAR: every earlier round's `inputResponses`, sealed. A retry answers
    /// the `inputRequests` of the result it retries (MRTR), so an earlier round's answers ride here
    /// and the exchange's last retry merges them all. `None` before any round was answered.
    #[serde(rename = "a", default, skip_serializing_if = "Option::is_none")]
    pub answers: Option<crate::raw::Raw>,
}

/// AN UPSTREAM'S ASK, RELAYED: the pool member that asked (the retry goes back to it), the state it
/// sealed for itself (handed back to it verbatim on the retry; `None` when it sealed none), and how
/// many of its rounds this call has relayed.
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct UpstreamLeg {
    /// The registration that asked.
    #[serde(rename = "m")]
    pub member: String,
    /// The upstream's own `requestState`, verbatim.
    #[serde(rename = "s", default, skip_serializing_if = "Option::is_none")]
    pub state: Option<crate::raw::Raw>,
    /// The upstream rounds relayed so far: the next request is round `round`.
    #[serde(rename = "r")]
    pub round: u32,
    /// A STDIO CHILD'S OWN REQUESTS, relayed: present only when the ask was the child's JSON-RPC
    /// request read while its call was in flight (not an `input_required` result). The retry
    /// answers each on the child's input under the child's own id, then reads on for the call.
    #[serde(rename = "c", default, skip_serializing_if = "Option::is_none")]
    pub child: Option<ChildLeg>,
    /// BUSBAR'S OWN ANSWERS the call went out with (its `ask_caller` rounds' keys, as merged into
    /// the arguments): merged again on the retry, so the retry is the same request plus the
    /// upstream's answers. `None` when the call went out with none.
    #[serde(rename = "a", default, skip_serializing_if = "Option::is_none")]
    pub answers: Option<crate::raw::Raw>,
}

/// THE CHILD'S SIDE OF A RELAYED ASK (across separate HTTP arrivals the
/// ask is correlated with `work.*`): the child generation that asked (an answer is never written to
/// the next), the id of the call the child still owes an answer to, each `inputRequests` key the
/// caller was handed with the child's own request id, and the reference of the work handle the
/// exchange is correlated under.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ChildLeg {
    /// The checked host (member incarnation, child generation), sealed as correlation metadata.
    /// Rooted reuse also requires the originating plane's local child-work custody; this pair
    /// does not authorize transfer across plane or host restarts. Missing proof refuses reuse.
    #[serde(rename = "l", default, skip_serializing_if = "Option::is_none")]
    pub launch: Option<(u64, u64)>,
    /// The generation of the child that asked.
    #[serde(rename = "g")]
    pub generation: u64,
    /// The id of the call in flight on the child.
    #[serde(rename = "w")]
    pub wait: crate::raw::Raw,
    /// `(inputRequests key, the child's request id)`, in the order the child asked.
    #[serde(rename = "i")]
    pub asks: Vec<(String, crate::raw::Raw)>,
    /// The work handle's reference (`work.open`), once one is opened.
    #[serde(rename = "h", default, skip_serializing_if = "Option::is_none")]
    pub work: Option<String>,
}

/// Why a presented `requestState` was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rejected {
    /// Past its window.
    Expired,
    /// Sealed for another principal.
    WrongPrincipal,
    /// Sealed for another method, capability or argument set.
    WrongRequest,
    /// Sealed under a generation that is no longer live.
    WrongGeneration,
    /// Already redeemed.
    AlreadySpent,
    /// Sealed under a roots epoch the caller has since moved.
    StaleRoots,
    /// The store could not verify the records needed by the exchange.
    Unavailable,
}

impl Rejected {
    /// The stable audit reason word.
    #[must_use]
    pub fn audit_reason(self) -> &'static str {
        match self {
            Rejected::Expired => "state_expired",
            Rejected::WrongPrincipal => "state_wrong_principal",
            Rejected::WrongRequest => "state_wrong_request",
            Rejected::WrongGeneration => "state_wrong_generation",
            Rejected::AlreadySpent => "state_already_spent",
            Rejected::StaleRoots => "state_stale_roots",
            Rejected::Unavailable => "state_unavailable",
        }
    }
}

impl std::fmt::Display for Rejected {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Rejected::Unavailable => {
                f.write_str("The server could not verify the records for this input exchange.")
            }
            Rejected::StaleRoots => f.write_str(
                "`requestState` was minted before you sent `notifications/roots/list_changed`, and \
                 the exchange it continues includes a `roots/list` answer — which your notification \
                 declared stale. Retry the request without `requestState` to restart the exchange \
                 and answer with your current roots.",
            ),
            _ => f.write_str(
                "`requestState` failed integrity verification and was refused. It is an opaque \
                 value minted by this server for one caller, one request and a short window; it \
                 cannot be modified, reused by another caller, replayed after it lapses, or \
                 presented on a different request.",
            ),
        }
    }
}

/// THE SEALED PAYLOAD, AS IT IS MINTED: [`AskState`]'s members, borrowed from what the call holds
/// (written in the same order, so the bytes are the record's).
#[derive(Clone, Copy, serde::Serialize)]
pub struct AskStateRef<'a> {
    #[serde(rename = "p")]
    principal: &'a str,
    #[serde(rename = "m")]
    method: &'a str,
    #[serde(rename = "c")]
    capability: &'a str,
    #[serde(rename = "d")]
    args_digest: &'a str,
    #[serde(rename = "g")]
    generation: u64,
    #[serde(rename = "r")]
    round: u32,
    #[serde(rename = "n")]
    nonce: &'a str,
    #[serde(rename = "i")]
    issued_at: u64,
    #[serde(rename = "t")]
    ttl_secs: u64,
    #[serde(rename = "e", skip_serializing_if = "Option::is_none")]
    pub(crate) roots_epoch: Option<u64>,
    #[serde(rename = "k", skip_serializing_if = "Option::is_none")]
    issued: Option<&'a [&'a str]>,
    #[serde(rename = "b", skip_serializing_if = "std::ops::Not::not")]
    retained_roots: bool,
    #[serde(rename = "u", skip_serializing_if = "Option::is_none")]
    upstream: Option<&'a UpstreamLeg>,
    #[serde(rename = "a", skip_serializing_if = "Option::is_none")]
    answers: Option<&'a Raw>,
}

impl AskStateRef<'_> {
    pub(crate) fn expires_at(&self) -> u64 {
        self.issued_at.saturating_add(self.ttl_secs)
    }

    /// Seconds of validity.
    #[must_use]
    pub fn ttl_secs(&self) -> u64 {
        self.ttl_secs
    }
}

impl<'a> AskStateRef<'a> {
    /// A fresh state for `bind`'s request over `args_digest`, round `round`, standing `ttl_secs`.
    fn minted(
        bind: Bind<'a>,
        args_digest: &'a str,
        round: u32,
        nonce: &'a str,
        ttl_secs: u64,
    ) -> Self {
        AskStateRef {
            principal: bind.principal,
            method: bind.method,
            capability: bind.capability,
            args_digest,
            generation: bind.generation,
            round,
            nonce,
            issued_at: bind.now,
            ttl_secs,
            roots_epoch: None,
            issued: None,
            retained_roots: false,
            upstream: None,
            answers: None,
        }
    }
}

impl AskState {
    /// When its window closes.
    fn expires_at(&self) -> u64 {
        self.issued_at.saturating_add(self.ttl_secs)
    }

    /// Whether this state was minted for `bind`'s principal, request and generation over
    /// `args_digest`, and is still inside its window at `bind.now`.
    ///
    /// # Errors
    ///
    /// The first check it fails.
    pub fn matches(&self, bind: Bind<'_>, args_digest: &str) -> Result<(), Rejected> {
        if bind.now > self.expires_at() {
            return Err(Rejected::Expired);
        }
        if self.principal != bind.principal {
            return Err(Rejected::WrongPrincipal);
        }
        if self.method != bind.method
            || self.capability != bind.capability
            || self.args_digest != args_digest
        {
            return Err(Rejected::WrongRequest);
        }
        if self.generation != bind.generation {
            return Err(Rejected::WrongGeneration);
        }
        Ok(())
    }
}

/// THE SEAL THE DOOR HANDS IN: minting and opening the integrity-protected state, a fresh nonce,
/// and the one-time redemption of a completed exchange.
pub trait Seal {
    /// The sealed form of `state`; `None` when it cannot be sealed.
    fn mint(&mut self, state: &AskStateRef<'_>) -> Option<String>;
    /// The state `blob` seals.
    ///
    /// # Errors
    ///
    /// [`Rejected::AlreadySpent`] for a state it does not hold (unknown, spent or expired).
    fn open(&mut self, blob: &str) -> Result<AskState, Rejected>;
    /// A fresh nonce; `None` when no randomness is reachable.
    fn nonce(&mut self) -> Option<String>;
    /// Spend `nonce`, standing until `expires_at`, exactly once: `true` for the first spend.
    fn redeem(&mut self, nonce: &str, expires_at: u64, now: u64) -> bool;
}

/// What the ask decision answers.
#[derive(Clone, Debug, PartialEq)]
pub enum AskDecision {
    /// No ask stands between the caller and the call.
    Proceed,
    /// THE EXCHANGE COMPLETED: busbar's own asks were answered, every round's answers here (the
    /// sealed earlier rounds' and the last retry's), to be merged into the arguments.
    Answered(Raw, Option<u64>),
    /// Ask the caller.
    Ask {
        /// The round whose asks the caller is asked (those it can answer: [`input_required_result`]).
        round: u32,
        /// The sealed state the retry presents.
        request_state: String,
    },
    /// Refused.
    Refuse(AskRefusal),
    /// THE RETRY OF A RELAYED UPSTREAM ASK: the caller's answers go to the member that asked,
    /// with the upstream's own state, verbatim. Busbar's own rounds were answered before the call
    /// went out, and this state is spent once.
    Relayed(UpstreamLeg, Option<u64>),
}

/// Why the caller's side of the exchange was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AskRefusal {
    /// The caller declares none of the capabilities the round needs.
    NoDeclaredCapability {
        /// The round.
        round: u32,
        /// The capabilities it needs (distinct, in the order the round names them).
        required: [Option<&'static str>; 3],
    },
    /// The round cap was reached.
    RoundCapExceeded {
        /// The cap.
        cap: u32,
    },
    /// The presented state was refused.
    StateRejected(Rejected),
    /// State or answers presented where nothing was asked.
    Unsolicited,
    /// A retry answered nothing.
    Unanswered {
        /// What was asked.
        missing: String,
    },
    /// No seal: the state cannot be protected.
    NoSealer,
}

impl AskRefusal {
    /// The stable audit reason word.
    #[must_use]
    pub fn audit_reason(&self) -> &'static str {
        match self {
            AskRefusal::NoDeclaredCapability { .. } => "ask_no_declared_capability",
            AskRefusal::RoundCapExceeded { .. } => "ask_round_cap",
            AskRefusal::StateRejected(r) => r.audit_reason(),
            AskRefusal::Unsolicited => "ask_unsolicited_state",
            AskRefusal::Unanswered { .. } => "ask_unanswered",
            AskRefusal::NoSealer => "ask_no_sealer",
        }
    }

    /// The refusal as the caller is answered: `400` `-32602` for refused state, `400` `-32021`
    /// naming the capabilities for an undeclared one, `503` if the records are unavailable,
    /// `403` `-32000` otherwise.
    #[must_use]
    pub fn refusal(
        &self,
        capability: &str,
        id: &impl serde::Serialize,
    ) -> crate::tool_arrival::Refusal {
        let reason = Raw::of(&Reason {
            reason: self.audit_reason(),
        });
        let (status, code, data) = match self {
            AskRefusal::StateRejected(Rejected::Unavailable) => {
                (503, crate::codec::CODE_INTERNAL, reason)
            }
            AskRefusal::StateRejected(_) => (400, crate::codec::CODE_INVALID_PARAMS, reason),
            AskRefusal::NoDeclaredCapability { required, .. } => {
                let mut caps: BTreeMap<&str, EmptyObject> = BTreeMap::new();
                for k in required.iter().flatten() {
                    caps.insert(k, EmptyObject {});
                }
                (
                    400,
                    crate::codec::CODE_MISSING_CLIENT_CAPABILITY,
                    Raw::of(&MissingCapability {
                        reason: self.audit_reason(),
                        required_capabilities: caps,
                    }),
                )
            }
            _ => (403, crate::codec::CODE_REFUSED, reason),
        };
        let message: String = crate::cold::fmt(format_args!("{}", self.described(capability)));
        crate::tool_arrival::Refusal {
            status,
            id: Some(Raw::of(id)),
            code,
            message: message.into(),
            data: Some(data),
        }
    }
}

impl AskRefusal {
    /// The refusal in words, naming the capability it was made over.
    #[must_use]
    pub fn described<'a>(&'a self, capability: &'a str) -> Described<'a> {
        Described {
            refusal: self,
            capability,
        }
    }
}

/// An [`AskRefusal`] with the capability it was made over: it displays as the caller is told.
pub struct Described<'a> {
    refusal: &'a AskRefusal,
    capability: &'a str,
}

impl std::fmt::Display for Described<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let capability = self.capability;
        match self.refusal {
            AskRefusal::NoDeclaredCapability { round, .. } => write!(
                f,
                "`{capability}` requires input from you before it runs, and your \
                 `_meta.io.modelcontextprotocol/clientCapabilities` declares none of the \
                 capabilities round {round} of that exchange needs. Declaring no capabilities does \
                 not skip the operator's gate; it means the call cannot proceed."
            ),
            AskRefusal::RoundCapExceeded { cap } => write!(
                f,
                "this exchange with `{capability}` has already used its {cap} input rounds. The cap \
                 is hard and it is carried inside the request state, so it cannot be reset by \
                 replaying an earlier one."
            ),
            AskRefusal::StateRejected(r) => write!(f, "{r}"),
            AskRefusal::Unsolicited => write!(
                f,
                "`{capability}` did not ask you for any input, so `inputResponses` and \
                 `requestState` have nothing to answer. This server does not accept request state it \
                 did not mint."
            ),
            AskRefusal::Unanswered { missing } => write!(
                f,
                "the retry of `{capability}` is missing requested inputs: `{missing}`."
            ),
            AskRefusal::NoSealer => write!(
                f,
                "`{capability}` is configured to request input, but core has no sealing key \
                 configured and therefore cannot mint the integrity-protected `requestState` \
                 the protocol requires. The call is refused rather than served with unprotected \
                 state."
            ),
        }
    }
}

/// What the request presented on a retry.
#[derive(Clone, Copy, Debug, Default)]
pub struct Retry<'a> {
    /// `params.inputResponses`.
    pub responses: Option<&'a Raw>,
    /// `params.requestState`.
    pub state: Option<&'a str>,
}

/// What the state is bound to.
#[derive(Clone, Copy, Debug)]
pub struct Bind<'a> {
    /// The authenticated principal.
    pub principal: &'a str,
    /// `tools/call` or `prompts/get`.
    pub method: &'a str,
    /// The published capability.
    pub capability: &'a str,
    /// The live catalogue generation.
    pub generation: u64,
    /// Unix seconds now.
    pub now: u64,
    /// The principal's roots epoch now.
    pub roots_epoch: u64,
}

/// The digest of a request's arguments: SHA-256 over their serialisation (key-ordered), hex.
///
/// The serialisation is streamed into the hash through a stack buffer (no copy of the arguments
/// is built), and the hash uses the swappable crypto facade; the bytes hashed
/// and the hex answered are `sha256_hex(&json::to_vec(arguments).unwrap_or_default())`'s.
#[must_use]
pub fn digest_arguments(arguments: &(impl serde::Serialize + ?Sized)) -> String {
    let mut hashing = Hashing {
        context: busbar_contract::crypto::Sha256::new(),
        buf: [0; HASHING_CHUNK],
        len: 0,
    };
    let digest = match json::to_writer(&mut hashing, arguments) {
        Ok(()) => hashing.finish(),
        // As `to_vec(..).unwrap_or_default()`: a serialisation that fails hashes nothing.
        Err(_) => busbar_contract::crypto::sha256(b""),
    };
    hex_text(digest.as_ref())
}

/// [`digest_arguments`] of arguments held as the bytes they are written as: the same digest, the hash
/// taken straight over those bytes.
#[must_use]
pub fn digest_written(arguments: &crate::raw::Raw) -> String {
    hex_text(busbar_contract::crypto::sha256(arguments.as_bytes()).as_ref())
}

/// `bytes` as lowercase hex text: the digest the call keeps.
fn hex_text(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    // Writing to a String cannot fail.
    let _ = write!(out, "{}", Hex(bytes));
    out
}

/// The bytes [`Hashing`] gathers before it hands them to the hash.
const HASHING_CHUNK: usize = 512;

/// A writer hashing what is written, in [`HASHING_CHUNK`] pieces (the facade writes a value in
/// many small pieces; one hash update each would cost more than the copy).
struct Hashing {
    context: busbar_contract::crypto::Sha256,
    buf: [u8; HASHING_CHUNK],
    len: usize,
}

impl Hashing {
    fn finish(mut self) -> [u8; 32] {
        self.context.update(&self.buf[..self.len]);
        self.context.finish()
    }
}

impl std::io::Write for Hashing {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        if self.len + bytes.len() > HASHING_CHUNK {
            self.context.update(&self.buf[..self.len]);
            self.len = 0;
            if bytes.len() >= HASHING_CHUNK {
                self.context.update(bytes);
                return Ok(bytes.len());
            }
        }
        self.buf[self.len..self.len + bytes.len()].copy_from_slice(bytes);
        self.len += bytes.len();
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// `bytes` written in lowercase hex (`hex::encode`).
pub(crate) struct Hex<'a>(pub(crate) &'a [u8]);

impl std::fmt::Display for Hex<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        const DIGITS: &[u8; 16] = b"0123456789abcdef";
        for b in self.0 {
            f.write_char(char::from(DIGITS[usize::from(b >> 4)]))?;
            f.write_char(char::from(DIGITS[usize::from(b & 0x0f)]))?;
        }
        Ok(())
    }
}

/// The entries of `round` whose capability the caller declared, as the operator keyed them.
fn declared_asks<'a>(
    round: &'a AskRoundCfg,
    capabilities: &'a Raw,
) -> impl Iterator<Item = (&'a str, &'a crate::tools_config::AskEntryCfg)> {
    round
        .iter()
        .filter(|(_, cfg)| {
            capability_of(&cfg.method)
                .is_some_and(|k| member(capabilities.as_bytes(), k).is_some_and(|v| v != b"null"))
        })
        .map(|(key, cfg)| (key.as_str(), cfg))
}

/// THE ASKS OF ONE ROUND busbar makes of its caller from inside a task, filtered to the capabilities
/// the caller declared (the served engine's `asks_for_round`): an ask whose capability the caller
/// did not declare is not made.
#[must_use]
pub fn asks_for_round(round: &AskRoundCfg, capabilities: &Raw) -> Vec<CallerAsk> {
    let mut asks = Vec::with_capacity(round.len());
    for (key, cfg) in round {
        if capability_of(&cfg.method)
            .is_some_and(|k| member(capabilities.as_bytes(), k).is_some_and(|v| v != b"null"))
        {
            asks.push(CallerAsk::from_config(key, cfg));
        }
    }
    asks
}

/// The decision, in order: no rounds; the presented state opened and matched; the
/// cap; a completed exchange redeemed once; an unanswered retry; the round's asks filtered by the
/// caller's capabilities; a fresh state sealed.
#[cfg(test)]
pub fn decide(
    rounds: &[AskRoundCfg],
    cap: u32,
    caller_capabilities: &Raw,
    retry: Retry<'_>,
    bind: Bind<'_>,
    args_digest: &str,
    seal: Option<&mut dyn Seal>,
) -> AskDecision {
    decide_digesting(
        rounds,
        cap,
        caller_capabilities,
        retry,
        bind,
        &|| std::borrow::Cow::Borrowed(args_digest),
        seal,
    )
}

/// `decide`, with the arguments' digest computed only if the decision reads it (at most once):
/// a call with no ask rounds and no presented state, the common call, never does.
pub fn decide_digesting<'d>(
    rounds: &[AskRoundCfg],
    cap: u32,
    caller_capabilities: &Raw,
    retry: Retry<'_>,
    bind: Bind<'_>,
    args_digest: &dyn Fn() -> std::borrow::Cow<'d, str>,
    seal: Option<&mut dyn Seal>,
) -> AskDecision {
    let digest = std::cell::OnceCell::new();
    let digest = &digest;
    let args_digest = || -> &str { digest.get_or_init(args_digest) };
    let mut seal = seal;

    let mut opened_state = None;
    if let (Some(blob), Some(sealer)) = (retry.state, seal.as_deref_mut()) {
        {
            let mut opened = match sealer.open(blob) {
                Ok(opened) => opened,
                Err(error) => return AskDecision::Refuse(AskRefusal::StateRejected(error)),
            };
            if let Some(leg) = opened.upstream.take() {
                if let Err(e) = opened.matches(bind, args_digest()) {
                    return AskDecision::Refuse(AskRefusal::StateRejected(e));
                }

                let legacy_roots = opened.issued.is_none()
                    && leg.answers.as_ref().is_some_and(|bag| {
                        rounds
                            .iter()
                            .flat_map(|round| round.iter())
                            .any(|(key, entry)| {
                                entry.method == ASK_ROOTS && has_member(bag.as_bytes(), key)
                            })
                    });
                if legacy_roots
                    || opened
                        .roots_epoch
                        .is_some_and(|epoch| epoch != bind.roots_epoch || epoch == 0)
                {
                    return AskDecision::Refuse(AskRefusal::StateRejected(Rejected::StaleRoots));
                }
                if let Some(missing) = leg.child.as_ref().and_then(|c| unanswered(c, retry)) {
                    return AskDecision::Refuse(AskRefusal::Unanswered { missing });
                }
                if !sealer.redeem(&opened.nonce, opened.expires_at(), bind.now) {
                    return AskDecision::Refuse(AskRefusal::StateRejected(Rejected::AlreadySpent));
                }
                return AskDecision::Relayed(leg, opened.roots_epoch);
            }
            opened_state = Some(opened);
        }
    }
    if rounds.is_empty() {
        if retry.state.is_some() || retry.responses.is_some() {
            return AskDecision::Refuse(AskRefusal::Unsolicited);
        }
        return AskDecision::Proceed;
    }
    let no_sealer = || AskDecision::Refuse(AskRefusal::NoSealer);
    let mut presented: Option<(String, u64)> = None;
    // BUSBAR'S OWN ANSWERS SO FAR, in key order, each value as written: the sealed earlier rounds'
    // (held in `sealed`, which the map borrows from) then the answers this retry gives.
    let mut issued = None;
    let mut retained_epoch = None;
    let mut previous_epoch = None;
    let sealed: Option<Raw>;
    let mut answers: BTreeMap<Cow<'_, str>, Verbatim<'_>> = BTreeMap::new();
    let next_round = match retry.state {
        None => 0u32,
        Some(_) => {
            let Some(opened) = opened_state.take() else {
                return no_sealer();
            };
            if let Err(e) = opened.matches(bind, args_digest()) {
                return AskDecision::Refuse(AskRefusal::StateRejected(e));
            }
            if opened
                .roots_epoch
                .is_some_and(|sealed| sealed != bind.roots_epoch)
            {
                return AskDecision::Refuse(AskRefusal::StateRejected(Rejected::StaleRoots));
            }
            let expires_at = opened.expires_at();
            previous_epoch = opened.roots_epoch;
            let earlier_roots = opened.issued.is_none()
                && opened.answers.as_ref().is_some_and(|bag| {
                    rounds
                        .iter()
                        .take(opened.round as usize)
                        .flat_map(|round| round.iter())
                        .any(|(key, entry)| {
                            entry.method == ASK_ROOTS && has_member(bag.as_bytes(), key)
                        })
                });
            if opened.retained_roots || earlier_roots {
                retained_epoch = opened.roots_epoch;
            }
            // An old mixed-capability round cannot attest which subset was issued.
            if opened.issued.is_none()
                && rounds
                    .iter()
                    .take((opened.round as usize).saturating_add(1))
                    .any(|r| {
                        let mut methods = r.values().map(|entry| capability_of(&entry.method));
                        let first = methods.next();
                        methods.any(|method| Some(method) != first)
                    })
            {
                return AskDecision::Refuse(AskRefusal::StateRejected(Rejected::WrongRequest));
            }
            issued = opened.issued;
            sealed = opened.answers;
            if let Some(earlier) = &sealed {
                members(earlier.as_bytes(), |key, value| {
                    answers.insert(key, Verbatim(value));
                });
            }
            presented = Some((opened.nonce, expires_at));
            opened.round.saturating_add(1)
        }
    };
    if next_round >= cap && (next_round as usize) < rounds.len() {
        return AskDecision::Refuse(AskRefusal::RoundCapExceeded { cap });
    }
    let this_round = rounds.get(next_round as usize);
    if next_round > 0 {
        let Some(previous_round) = rounds.get(next_round as usize - 1) else {
            return AskDecision::Refuse(AskRefusal::StateRejected(Rejected::WrongRequest));
        };
        // Successful legacy single-capability rounds issued every configured key.
        let keys = issued
            .iter()
            .flatten()
            .chain(
                issued
                    .is_none()
                    .then_some(previous_round)
                    .into_iter()
                    .flat_map(|round| round.keys()),
            )
            .map(String::as_str);
        let unanswered = |missing| AskDecision::Refuse(AskRefusal::Unanswered { missing });
        let Some(given) = retry.responses.filter(|m| is_object(m.as_bytes())) else {
            return unanswered(crate::cold::fmt(format_args!("{}", Joined(keys))));
        };
        let missing = keys
            .clone()
            .filter(|key| !has_member(given.as_bytes(), key));
        if missing.clone().next().is_some() {
            return unanswered(crate::cold::fmt(format_args!("{}", Joined(missing))));
        }
        members(given.as_bytes(), |key, value| {
            if keys.clone().any(|issued| issued == key.as_ref())
                && !answers.contains_key(key.as_ref())
            {
                if previous_round
                    .get(key.as_ref())
                    .is_some_and(|cfg| cfg.method == ASK_ROOTS)
                {
                    retained_epoch = previous_epoch;
                }
                answers.insert(key, Verbatim(value));
            }
        });
    }
    // An old zero baseline has no positive anchor that can attest an earlier roots answer.
    // A later round or relay must not give it the lifetime of a fresh marker.
    if issued.is_none() && retained_epoch == Some(0) {
        return AskDecision::Refuse(AskRefusal::StateRejected(Rejected::StaleRoots));
    }
    let Some(this_round) = this_round else {
        let (Some((nonce, expires_at)), Some(seal)) = (presented, seal.as_deref_mut()) else {
            return AskDecision::Refuse(AskRefusal::StateRejected(Rejected::AlreadySpent));
        };
        if !seal.redeem(&nonce, expires_at, bind.now) {
            return AskDecision::Refuse(AskRefusal::StateRejected(Rejected::AlreadySpent));
        }
        return AskDecision::Answered(Raw::of(&answers), retained_epoch);
    };
    let mut request_roots = false;
    let mut keys = Vec::with_capacity(this_round.len());
    for (key, entry) in declared_asks(this_round, caller_capabilities) {
        request_roots |= entry.method == ASK_ROOTS;
        keys.push(key);
    }
    if keys.is_empty() {
        let mut required = [None; 3];
        let mut named = 0;
        for cfg in this_round.values() {
            if let Some(k) = capability_of(&cfg.method) {
                if !required.contains(&Some(k)) {
                    if let Some(slot) = required.get_mut(named) {
                        *slot = Some(k);
                        named += 1;
                    }
                }
            }
        }
        return AskDecision::Refuse(AskRefusal::NoDeclaredCapability {
            round: next_round,
            required,
        });
    }
    let Some(seal) = seal else {
        return no_sealer();
    };
    let Some(nonce) = seal.nonce() else {
        return no_sealer();
    };
    let answered = (!answers.is_empty()).then(|| Raw::of(&answers));
    let Some(request_state) = seal.mint(&AskStateRef {
        roots_epoch: retained_epoch.or_else(|| request_roots.then_some(bind.roots_epoch)),
        issued: Some(&keys),
        retained_roots: retained_epoch.is_some(),
        answers: answered.as_ref(),
        ..AskStateRef::minted(bind, args_digest(), next_round, &nonce, DEFAULT_TTL_SECS)
    }) else {
        return no_sealer();
    };
    if let Some((nonce, expires_at)) = presented {
        if !seal.redeem(&nonce, expires_at, bind.now) {
            return AskDecision::Refuse(AskRefusal::StateRejected(Rejected::AlreadySpent));
        }
    }
    AskDecision::Ask {
        round: next_round,
        request_state,
    }
}

/// An `input_required` result (members in key order): the asks keyed as the operator keyed them, and
/// the sealed state.
#[derive(serde::Serialize)]
struct InputRequired<'a, P> {
    #[serde(rename = "inputRequests")]
    input_requests: BTreeMap<&'a str, AskRequest<'a, P>>,
    #[serde(rename = "requestState")]
    request_state: &'a str,
    #[serde(rename = "resultType")]
    result_type: &'static str,
}

/// One ask of an `inputRequests` map.
#[derive(serde::Serialize)]
struct AskRequest<'a, P> {
    method: &'a str,
    params: Params<'a, P>,
}

/// An ask's `params` as the operator wrote them, `{}` when it wrote none.
struct Params<'a, P>(Option<&'a P>);

impl<P: serde::Serialize> serde::Serialize for Params<'_, P> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self.0 {
            Some(params) => params.serialize(serializer),
            None => EmptyObject {}.serialize(serializer),
        }
    }
}

/// The `input_required` result busbar composes from its own asks: `200`, the asks keyed as the
/// operator keyed them, and the sealed state.
#[must_use]
pub fn input_required_result(
    id: &impl serde::Serialize,
    round: &AskRoundCfg,
    capabilities: &Raw,
    request_state: &str,
) -> Vec<u8> {
    let mut input_requests = BTreeMap::new();
    for (key, cfg) in declared_asks(round, capabilities) {
        input_requests.insert(
            key,
            AskRequest {
                method: &cfg.method,
                params: Params(cfg.params.as_ref()),
            },
        );
    }
    let result = InputRequired {
        input_requests,
        request_state,
        result_type: crate::codec::RESULT_TYPE_INPUT_REQUIRED,
    };
    result_bytes(&json(id), &json(&result))
}

/// Whether the retry answers the child's request `key`.
fn answered(retry: Retry<'_>, key: &str) -> bool {
    retry
        .responses
        .is_some_and(|m| has_member(m.as_bytes(), key))
}

/// The keys of a child's requests the retry did not answer, joined; `None` when it answered all.
fn unanswered(child: &ChildLeg, retry: Retry<'_>) -> Option<String> {
    let missing = Missing {
        child,
        retry,
        any: std::cell::Cell::new(false),
    };
    let joined = crate::cold::fmt(format_args!("{missing}"));
    missing.any.get().then_some(joined)
}

/// A child's requests the retry did not answer, written `, `-separated in the order the child asked.
struct Missing<'a> {
    child: &'a ChildLeg,
    retry: Retry<'a>,
    /// Set when one was written.
    any: std::cell::Cell<bool>,
}

impl std::fmt::Display for Missing<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for (key, _) in &self.child.asks {
            if answered(self.retry, key) {
                continue;
            }
            if self.any.replace(true) {
                f.write_str(", ")?;
            }
            f.write_str(key)?;
        }
        Ok(())
    }
}

/// The items of an iterator, written `, `-separated.
struct Joined<I>(I);

impl<I> std::fmt::Display for Joined<I>
where
    I: Iterator + Clone,
    I::Item: std::fmt::Display,
{
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for (at, item) in self.0.clone().enumerate() {
            if at > 0 {
                f.write_str(", ")?;
            }
            write!(f, "{item}")?;
        }
        Ok(())
    }
}

/// A relayed state standing `ttl_secs`: a task parked on its caller's answer waits as long as the
/// task may stay active ([`crate::tool_tasks::ACTIVE_TASK_ABANDON_MS`]), not a request's replay
/// window.
#[must_use]
pub fn relay_state_for(
    bind: Bind<'_>,
    args_digest: &str,
    leg: &UpstreamLeg,
    roots_epoch: Option<u64>,
    ttl_secs: u64,
    seal: &mut dyn Seal,
) -> Option<String> {
    let nonce = seal.nonce()?;
    seal.mint(&AskStateRef {
        upstream: Some(leg),
        roots_epoch,
        issued: Some(&[]),
        ..AskStateRef::minted(bind, args_digest, 0, &nonce, ttl_secs)
    })
}

/// THE UPSTREAM'S `InputRequiredResult`, RELAYED: its result as it came (`inputRequests` verbatim),
/// its own `requestState` replaced by busbar's sealed `state`.
#[must_use]
pub fn relayed_result(id: &impl serde::Serialize, upstream: &Raw, state: &str) -> Vec<u8> {
    let state = Raw::of(&state);
    let mut result: BTreeMap<Cow<'_, str>, Verbatim<'_>> = BTreeMap::new();
    members(upstream.as_bytes(), |key, value| {
        result.insert(key, Verbatim(value));
    });
    result.insert(Cow::Borrowed("requestState"), Verbatim(state.as_bytes()));
    result_bytes(&json(id), &json(&result))
}

#[cfg(test)]
#[path = "tests/ask.rs"]
pub(crate) mod tests;
