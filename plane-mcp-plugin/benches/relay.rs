// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE RELAYED CALL'S COST, MEASURED THROUGH THE REAL LINKED DOOR. One iteration is one whole
//! `tools/call` as `tests/relayed_call.rs` drives it: `arrive`, the kernel's ATTEMPT piece, the
//! caller's body (the request bound for the member) and the far end's answer. Reports, per call:
//! allocations, bytes allocated, live bytes held afterwards, and thread CPU (least of 7 batches).
//!
//! `cargo bench -p busbar-plane-mcp-plugin --bench relay [-- <filter>]`
//! - `BUSBAR_BENCH_ITERS=n`: calls per batch (default 2000).
//! - `BUSBAR_BENCH_SITES=1`: one extra call per case that prints every allocation's call site.
//! - `BUSBAR_BENCH_PROF=<case>:<n>`: run one case n times and exit (for a profiler).

#[path = "../../plane-mcp/tests/support/door_facts.rs"]
#[allow(dead_code)]
mod door_facts;

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use busbar_contract::abi::mechanism::call::{AbiStr, Blob, Field, Outcome, Span, BLOB_OCTETS};
use busbar_contract::abi::plane::{
    slot, ArriveIn, ArriveOut, OnPieceIn, OnPieceOut, OutField, PlaneOpenIn, PlaneOpenOut,
    RecordWrite, UnitCount, FROM_CALLER, FROM_FAR_END, FROM_KERNEL, PIECE_HAS_STATUS, PIECE_LAST,
};
use busbar_contract::abi::sdk::door::abi_str;
use busbar_contract::services::{Caller, Stored, UNSERVED};
use busbar_plugin_loader::dispatch::kinds::plane::Plane;
use busbar_plugin_loader::dispatch::{
    in_head, load_linked, out_head, Bind, DispatchConfig, Dispatcher, Frame, LinkedRow, NoSink,
    Plugin,
};

use door_facts::{
    H_MCP_METHOD, H_MCP_NAME, H_PROTOCOL_VERSION, PROTOCOL_VERSION, RELAY_CALL, RELAY_FAR_ERROR,
    RELAY_FAR_OK, RELAY_FAR_SSE, RELAY_SECTION,
};

// ---- counting allocator -------------------------------------------------------------------

thread_local! {
    static COUNTING: Cell<bool> = const { Cell::new(false) };
    static ALLOCS: Cell<u64> = const { Cell::new(0) };
    static BYTES: Cell<u64> = const { Cell::new(0) };
    static LIVE: Cell<i64> = const { Cell::new(0) };
}
static SITES: AtomicBool = AtomicBool::new(false);
static IN_SITE: AtomicBool = AtomicBool::new(false);

fn note(size: usize, freed: usize) {
    let _ = COUNTING.try_with(|on| {
        if on.get() {
            let _ = ALLOCS.try_with(|c| c.set(c.get() + 1));
            let _ = BYTES.try_with(|c| c.set(c.get() + size as u64));
            let _ = LIVE.try_with(|c| c.set(c.get() + size as i64 - freed as i64));
            if SITES.load(Ordering::Relaxed) && !IN_SITE.swap(true, Ordering::Acquire) {
                let bt = std::backtrace::Backtrace::force_capture().to_string();
                let names: Vec<&str> = bt
                    .lines()
                    .map(str::trim)
                    .filter(|l| !l.starts_with("at "))
                    .filter_map(|l| l.split_once(": ").map(|(_, n)| n))
                    .collect();
                // The innermost frame past the allocator/std, and the first three plane frames.
                let inner = names
                    .iter()
                    .find(|n| {
                        !n.contains("alloc::")
                            && !n.contains("std::")
                            && !n.contains("core::")
                            && !n.contains("relay::")
                            && !n.contains("__rust")
                            && !n.contains("backtrace")
                            && !n.contains("Counting")
                    })
                    .copied()
                    .unwrap_or("?");
                let plane: Vec<&str> = names
                    .iter()
                    .filter(|n| n.contains("busbar_plane_mcp"))
                    .take(3)
                    .copied()
                    .collect();
                let frames = [vec![inner], plane].concat();
                eprintln!("  alloc {size:>6} B  {}", frames.join("  <  "));
                IN_SITE.store(false, Ordering::Release);
            }
        }
    });
}

fn note_free(size: usize) {
    let _ = COUNTING.try_with(|on| {
        if on.get() {
            let _ = LIVE.try_with(|c| c.set(c.get() - size as i64));
        }
    });
}

struct Counting;

// SAFETY: every operation forwards its arguments unchanged to `System`; the bookkeeping only
// touches const-initialised thread-local `Cell`s (no allocation, no destructor).
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        note(l.size(), 0);
        unsafe { System.alloc(l) }
    }
    unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 {
        note(l.size(), 0);
        unsafe { System.alloc_zeroed(l) }
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
        note(n, l.size());
        unsafe { System.realloc(p, l, n) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        note_free(l.size());
        unsafe { System.dealloc(p, l) }
    }
}

#[global_allocator]
static GLOBAL: Counting = Counting;

#[repr(C)]
struct Timespec {
    sec: i64,
    nsec: i64,
}
extern "C" {
    fn clock_gettime(id: i32, ts: *mut Timespec) -> i32;
}
#[cfg(target_os = "macos")]
const THREAD_CPU: i32 = 16;
#[cfg(not(target_os = "macos"))]
const THREAD_CPU: i32 = 3;

fn thread_ns() -> u64 {
    let mut ts = Timespec { sec: 0, nsec: 0 };
    // SAFETY: `ts` is a valid, writable timespec; the call only writes it.
    unsafe { clock_gettime(THREAD_CPU, &mut ts) };
    ts.sec as u64 * 1_000_000_000 + ts.nsec as u64
}

// ---- the door, driven ---------------------------------------------------------------------

const OUT_FIELD: OutField = OutField {
    name: Span { offset: 0, len: 0 },
    value: Span { offset: 0, len: 0 },
};
const RECORD_WRITE: RecordWrite = RecordWrite {
    kind: 0,
    op: 0,
    key: Span { offset: 0, len: 0 },
    value: Span { offset: 0, len: 0 },
};
const UNIT_COUNT: UnitCount = UnitCount {
    class: 0,
    source: 0,
    amount: 0,
};

fn octets(b: &'static [u8]) -> Blob {
    Blob::of(b).with_fmt(BLOB_OCTETS)
}
fn text(b: &'static [u8]) -> AbiStr {
    AbiStr::of_bytes(b)
}
const fn field(name: &'static str, value: &'static str) -> Field {
    Field {
        name: abi_str(name),
        value: abi_str(value),
    }
}

/// The host-lent buffers of one `on_piece`, reused across calls as the kernel reuses its own.
struct Lent {
    reply: Vec<u8>,
    fields: [OutField; 16],
    arena: Vec<u8>,
    records: [RecordWrite; 16],
    units: [UnitCount; 8],
    /// A checksum of what the door wrote, so the optimiser keeps every answer and so two
    /// builds can be compared byte for byte.
    sum: u64,
    /// Whether to checksum (off in timed loops: the checksum is the bench's cost, not the door's).
    check: bool,
}

impl Lent {
    fn new(cap: usize) -> Self {
        Lent {
            reply: vec![0; cap],
            fields: [OUT_FIELD; 16],
            arena: vec![0; 4096],
            records: [RECORD_WRITE; 16],
            units: [UNIT_COUNT; 8],
            sum: 0xcbf2_9ce4_8422_2325,
            check: false,
        }
    }
    fn fold(&mut self, bytes: &[u8]) {
        if !self.check {
            return;
        }
        for b in bytes {
            self.sum = (self.sum ^ u64::from(*b)).wrapping_mul(0x100_0000_01b3);
        }
    }
}

fn arrive(p: &Plugin<Plane>, unit: u64, body: &'static [u8], fields: &[Field]) -> Outcome {
    let mut a: Frame<ArriveIn, ArriveOut> = Frame::new(
        busbar_contract::abi::sdk::door::blank_in(),
        busbar_contract::abi::sdk::door::blank_out(),
    );
    (a.input.head, a.out.head) = (in_head(), out_head());
    a.input.unit = unit;
    a.input.claim = door_facts::claim("POST", "/mcp", "http");
    (a.input.method, a.input.target) = (text(b"POST"), text(b"/mcp"));
    a.input.body = octets(body);
    (a.input.fields, a.input.fields_len) = (fields.as_ptr(), fields.len());
    p.call(slot::ARRIVE, &mut a).outcome
}

#[derive(Clone, Copy)]
struct Push {
    from: u32,
    flags: u32,
    status: u32,
    attempt: u32,
    member: &'static str,
    head: &'static [Field],
    bytes: &'static [u8],
}

fn push(p: &Plugin<Plane>, unit: u64, given: Push, lent: &mut Lent) -> Outcome {
    let mut first = true;
    let mut calls = 0;
    loop {
        let mut i: OnPieceIn = busbar_contract::abi::sdk::door::blank_in();
        i.head = in_head();
        (i.unit, i.from) = (unit, given.from);
        if first {
            (i.flags, i.bytes) = (given.flags, octets(given.bytes));
            (i.status_code, i.attempt_no) = (given.status, given.attempt);
            i.member = text(given.member.as_bytes());
            (i.head_fields, i.head_fields_len) = (given.head.as_ptr(), given.head.len());
        } else {
            i.bytes = octets(b"");
        }
        (i.reply_buf, i.reply_cap) = (lent.reply.as_mut_ptr(), lent.reply.len());
        (i.fields_buf, i.fields_cap) = (lent.fields.as_mut_ptr(), lent.fields.len());
        (i.arena_buf, i.arena_cap) = (lent.arena.as_mut_ptr(), lent.arena.len());
        (i.records_buf, i.records_cap) = (lent.records.as_mut_ptr(), lent.records.len());
        (i.units_buf, i.units_cap) = (lent.units.as_mut_ptr(), lent.units.len());
        let mut o: OnPieceOut = busbar_contract::abi::sdk::door::blank_out();
        o.head = out_head();
        let mut f = Frame::new(i, o);
        let c = p.call(slot::ON_PIECE, &mut f);
        let emitted = usize::try_from(f.out.emitted).expect("small");
        let reply = std::mem::take(&mut lent.reply);
        lent.fold(&reply[..emitted]);
        lent.reply = reply;
        let arena = std::mem::take(&mut lent.arena);
        let used = lent.fields[..f.out.fields_written as usize]
            .iter()
            .map(|f| (f.value.offset + f.value.len) as usize)
            .chain(
                lent.records[..f.out.records_written as usize]
                    .iter()
                    .map(|r| (r.value.offset + r.value.len) as usize),
            )
            .max()
            .unwrap_or(0);
        lent.fold(&arena[..used.min(arena.len())]);
        lent.arena = arena;
        calls += 1;
        first = false;
        if c.outcome != Outcome::Ready || f.out.more == 0 || calls > 4096 {
            return c.outcome;
        }
    }
}

const POST_FIELDS: &[Field] = &[
    field(H_PROTOCOL_VERSION, PROTOCOL_VERSION),
    field(H_MCP_METHOD, "tools/call"),
    field(H_MCP_NAME, "fs_read_file"),
    field("mcp-param-path", "/a"),
];
const JSON_HEAD: &[Field] = &[field("content-type", "application/json")];
const SSE_HEAD: &[Field] = &[field("content-type", "text/event-stream")];

const ATTEMPT: Push = Push {
    from: FROM_KERNEL,
    flags: 0,
    status: 0,
    attempt: 1,
    member: "fs",
    head: &[],
    bytes: b"",
};
const fn caller(bytes: &'static [u8]) -> Push {
    Push {
        from: FROM_CALLER,
        flags: PIECE_LAST,
        status: 0,
        attempt: 0,
        member: "",
        head: &[],
        bytes,
    }
}
const fn far(head: &'static [Field], bytes: &'static [u8]) -> Push {
    Push {
        from: FROM_FAR_END,
        flags: PIECE_LAST | PIECE_HAS_STATUS,
        status: 200,
        attempt: 0,
        member: "",
        head,
        bytes,
    }
}

/// One whole relayed call.
fn relay(p: &Plugin<Plane>, unit: u64, call: &'static [u8], answer: Push, lent: &mut Lent) {
    assert_eq!(arrive(p, unit, call, POST_FIELDS), Outcome::Ready);
    assert_eq!(push(p, unit, ATTEMPT, lent), Outcome::Ready);
    assert_eq!(push(p, unit, caller(call), lent), Outcome::Ready);
    assert_eq!(push(p, unit, answer, lent), Outcome::Ready);
}
/// A HOST whose entitlement answer is a fixed table of `"<kind>:<name>"` grants, and which
/// serves nothing else: the kernel's entitlement service, as the door asks it.
struct Grants(&'static [&'static str]);

impl busbar_contract::services::HostServices for Grants {
    fn now(&self) -> busbar_plugin_loader::dispatch::Reading {
        busbar_plugin_loader::dispatch::Reading {
            wall_ns: 0,
            mono_ns: 0,
        }
    }
    fn dest_judge(
        &self,
        _: &str,
        _: u32,
        _: u32,
        _: Option<busbar_plugin_loader::dispatch::Later>,
    ) -> busbar_plugin_loader::dispatch::Ran {
        busbar_plugin_loader::dispatch::Ran::Now(Stored::refused(UNSERVED))
    }
    fn records_get(
        &self,
        _: &Caller,
        _: &str,
        _: &[u8],
        _: busbar_plugin_loader::dispatch::Later,
    ) -> busbar_plugin_loader::dispatch::Ran {
        busbar_plugin_loader::dispatch::Ran::Now(Stored::refused(UNSERVED))
    }
    fn records_list(
        &self,
        _: &Caller,
        _: busbar_contract::services::RecordsList,
        _: busbar_plugin_loader::dispatch::Later,
    ) -> busbar_plugin_loader::dispatch::Ran {
        busbar_plugin_loader::dispatch::Ran::Now(Stored::refused(UNSERVED))
    }
    fn records_claim(
        &self,
        _: &Caller,
        _: &str,
        _: &[u8],
        _: u64,
        _: busbar_plugin_loader::dispatch::Later,
    ) -> busbar_plugin_loader::dispatch::Ran {
        busbar_plugin_loader::dispatch::Ran::Now(Stored::refused(UNSERVED))
    }
    fn sign(&self, _: &Caller, _: &[u8]) -> Stored {
        Stored::refused(UNSERVED)
    }
    fn unit_nest(
        &self,
        _: &Caller,
        _: Option<u64>,
        _: busbar_contract::services::NestAsk,
        _: busbar_contract::services::Later,
    ) -> busbar_contract::services::Ran {
        busbar_contract::services::Ran::Now(Stored::refused(UNSERVED))
    }
    fn work_open(
        &self,
        _: &Caller,
        _: Option<u64>,
        _: &str,
        _: &[u8],
        _: busbar_contract::services::Later,
    ) -> busbar_contract::services::Ran {
        busbar_contract::services::Ran::Now(Stored::refused(UNSERVED))
    }
    fn work_find(
        &self,
        _: &Caller,
        _: Option<u64>,
        _: &[u8],
        _: busbar_contract::services::Later,
    ) -> busbar_contract::services::Ran {
        busbar_contract::services::Ran::Now(Stored::refused(UNSERVED))
    }
    fn work_settle(
        &self,
        _: &Caller,
        _: Option<u64>,
        _: u64,
        _: &[u8],
        _: busbar_contract::services::Later,
    ) -> busbar_contract::services::Ran {
        busbar_contract::services::Ran::Now(Stored::refused(UNSERVED))
    }
    fn work_resume(
        &self,
        _: &Caller,
        _: Option<u64>,
        _: u64,
        _: busbar_contract::services::Later,
    ) -> busbar_contract::services::Ran {
        busbar_contract::services::Ran::Now(Stored::refused(UNSERVED))
    }
    fn trust_sight(
        &self,
        _: &Caller,
        _: &str,
        _: &str,
        _: busbar_plugin_loader::dispatch::Later,
    ) -> busbar_plugin_loader::dispatch::Ran {
        busbar_plugin_loader::dispatch::Ran::Now(Stored::refused(UNSERVED))
    }
    /// The kernel's Approve as this section's approvals seed it: `read_file` approved
    /// at its digest, `draft` allowed and pending (ARCHITECT Q3: the door renders the
    /// verdict).
    fn trust_serves(
        &self,
        _: &Caller,
        counterparty: &str,
        item: Option<&str>,
        _: Option<&str>,
    ) -> Stored {
        use busbar_contract::abi::host::service::{
            DISTRUST_NONE, DISTRUST_NOT_APPROVED, DISTRUST_UNKNOWN_ITEM,
        };
        Stored::ready(match (counterparty, item) {
            ("fs", Some("read_file")) => DISTRUST_NONE,
            ("fs", Some("draft")) => DISTRUST_NOT_APPROVED,
            _ => DISTRUST_UNKNOWN_ITEM,
        })
    }
    fn trust_due(&self, _: &Caller) -> Stored {
        Stored::refused(UNSERVED)
    }
    fn trust_verify(&self, _: &Caller, _: &str, _: &[u8], _: &[u8]) -> Stored {
        Stored::refused(UNSERVED)
    }
    fn entitlement_check(&self, _: &Caller, unit: Option<u64>, target: &str) -> Stored {
        Stored::ready(if unit.is_some() && self.0.contains(&target) {
            busbar_contract::abi::host::service::ENTITLED
        } else {
            busbar_contract::abi::host::service::NOT_ENTITLED
        })
    }
    fn random_fill(&self, _: u64) -> Stored {
        Stored::refused(UNSERVED)
    }
    fn records_secret(
        &self,
        _: &str,
        _: &str,
        _: busbar_plugin_loader::dispatch::Later,
    ) -> busbar_plugin_loader::dispatch::Ran {
        busbar_plugin_loader::dispatch::Ran::Now(Stored::refused(UNSERVED))
    }
    fn disk_append(
        &self,
        _: &busbar_contract::services::DiskDest,
        _: Vec<u8>,
        _: busbar_plugin_loader::dispatch::Later,
    ) -> busbar_plugin_loader::dispatch::Ran {
        busbar_plugin_loader::dispatch::Ran::Now(Stored::refused(UNSERVED))
    }
    fn verify_lookup(
        &self,
        _: &Caller,
        _: &[u8],
        _: busbar_plugin_loader::dispatch::Later,
    ) -> busbar_plugin_loader::dispatch::Ran {
        busbar_plugin_loader::dispatch::Ran::Now(Stored::refused(UNSERVED))
    }
    fn verify_store(&self, _: &Caller, _: &[u8], _: &[u8], _: u64) -> Stored {
        Stored::refused(UNSERVED)
    }
    fn content_scan(
        &self,
        _: &Caller,
        _: Option<u64>,
        _: &[u8],
        _: busbar_plugin_loader::dispatch::Later,
    ) -> busbar_plugin_loader::dispatch::Ran {
        busbar_plugin_loader::dispatch::Ran::Now(Stored::refused(UNSERVED))
    }
    fn hook_call(
        &self,
        _: &Caller,
        _: Option<u64>,
        _: busbar_contract::services::HookAsk,
        _: busbar_plugin_loader::dispatch::Later,
    ) -> busbar_plugin_loader::dispatch::Ran {
        busbar_plugin_loader::dispatch::Ran::Now(Stored::refused(UNSERVED))
    }
    fn snapshot_read(
        &self,
        _: &Caller,
        _: u32,
        _later: busbar_contract::services::Later,
    ) -> busbar_contract::services::Ran {
        busbar_contract::services::Ran::Now(
            (busbar_contract::services::Snapshot::Refused(UNSERVED)).stored(),
        )
    }

    fn trust_unreached(
        &self,
        _caller: &busbar_contract::services::Caller,
        _counterparty: &str,
    ) -> busbar_contract::services::Stored {
        busbar_contract::services::Stored::refused(busbar_contract::services::UNSERVED)
    }
    fn trust_sight_item(
        &self,
        _caller: &busbar_contract::services::Caller,
        _counterparty: &str,
        _item: &str,
        _digest: &str,
        _later: busbar_contract::services::Later,
    ) -> busbar_contract::services::Ran {
        busbar_contract::services::Ran::Now(busbar_contract::services::Stored::refused(
            busbar_contract::services::UNSERVED,
        ))
    }
    fn trust_decide(
        &self,
        _caller: &busbar_contract::services::Caller,
        _ticket: busbar_contract::abi::mechanism::ticket::Ticket,
        _key: busbar_contract::services::TrustKeyRef<'_>,
        _expected: Option<&str>,
        _approve: bool,
        _later: busbar_contract::services::Later,
    ) -> busbar_contract::services::Ran {
        busbar_contract::services::Ran::Now(busbar_contract::services::Stored::refused(
            busbar_contract::services::UNSERVED,
        ))
    }
    fn trust_state(
        &self,
        _caller: &busbar_contract::services::Caller,
        _counterparty: &str,
    ) -> busbar_contract::services::Stored {
        busbar_contract::services::Stored::refused(busbar_contract::services::UNSERVED)
    }
    fn session_emit(
        &self,
        _caller: &busbar_contract::services::Caller,
        _session: u64,
        _bytes: &[u8],
    ) -> busbar_contract::services::Stored {
        busbar_contract::services::Stored::refused(busbar_contract::services::UNSERVED)
    }
    fn ticket_mint(
        &self,
        _caller: &busbar_contract::services::Caller,
        _unit: Option<u64>,
        _ttl_secs: u64,
        _record: &[u8],
        _later: busbar_contract::services::Later,
    ) -> busbar_contract::services::Ran {
        busbar_contract::services::Ran::Now(busbar_contract::services::Stored::refused(
            busbar_contract::services::UNSERVED,
        ))
    }
    fn ticket_take(
        &self,
        _caller: &busbar_contract::services::Caller,
        _unit: Option<u64>,
    ) -> busbar_contract::services::Stored {
        busbar_contract::services::Stored::refused(busbar_contract::services::UNSERVED)
    }
}

const PUBLIC_URL: &str = "https://busbar.example";
const ALL: &[&str] = &[
    "mcp_server:fs",
    "mcp_tool:fs_read_file",
    "mcp_tool:fs_draft",
];

fn opened() -> Plugin<Plane> {
    let d = Dispatcher::with_services(
        DispatchConfig::default(),
        Arc::new(Grants(ALL)),
        busbar_contract::services::test_caller_binding(),
    );
    let door: busbar_contract::abi::mechanism::door::DoorFn = busbar_plane_mcp::door;
    let row = LinkedRow::of_loaded(busbar_plugin_loader::dispatch::LoadedDoor::from(door))
        .expect("the linked door states its Statement");
    let p = load_linked(
        &row,
        Bind {
            instance: Arc::from("the-instance"),
            max_inflight_cap: 64,
            sink: Arc::new(NoSink),
            dispatcher: d.adopter(),
            conns: busbar_plugin_loader::dispatch::ConnTable::Probe,
        },
    )
    .expect("the linked door loads");
    let mut i: PlaneOpenIn = busbar_contract::abi::sdk::door::blank_in();
    i.open.head = in_head();
    (i.open.generation, i.open.settings) = (1, octets(RELAY_SECTION));
    i.public_url = text(PUBLIC_URL.as_bytes());
    let mut o: PlaneOpenOut = busbar_contract::abi::sdk::door::blank_out();
    o.open.head = out_head();
    assert_eq!(p.open(&mut Frame::new(i, o)).0.outcome, Outcome::Ready);
    // The dispatcher must outlive the plugin; a bench process can simply keep it.
    std::mem::forget(d);
    p
}

/// A `tools/call` whose `path` argument is `n` bytes of prose.
fn big_call(n: usize) -> &'static [u8] {
    let prose = prose(n);
    format!(
        r#"{{"jsonrpc":"2.0","id":30,"method":"tools/call","params":{{"name":"fs_read_file","arguments":{{"path":"/a","note":"{prose}"}},"_meta":{{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{{}}}}}}}}"#
    )
    .into_bytes()
    .leak()
}

/// A far answer whose one text content is `n` bytes of prose (with escapes, as real file reads).
fn big_answer(n: usize) -> &'static [u8] {
    let prose = prose(n);
    format!(
        r#"{{"jsonrpc":"2.0","id":0,"result":{{"content":[{{"type":"text","text":"{prose}"}}]}}}}"#
    )
    .into_bytes()
    .leak()
}

fn prose(n: usize) -> String {
    let line = "The quick brown fox jumps over the lazy dog; \\\"quoted\\\" text.\\n";
    let mut s = String::with_capacity(n + line.len());
    while s.len() < n {
        s.push_str(line);
    }
    s
}

struct Case {
    name: &'static str,
    call: &'static [u8],
    answer: &'static [u8],
    head: &'static [Field],
    cap: usize,
}

fn main() {
    let filter: Option<String> = std::env::args().skip(1).find(|a| !a.starts_with('-'));
    let iters: u64 = std::env::var("BUSBAR_BENCH_ITERS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(2000);
    let prof = std::env::var("BUSBAR_BENCH_PROF").ok();
    let cases = [
        Case {
            name: "relay_ok",
            call: RELAY_CALL,
            answer: RELAY_FAR_OK,
            head: JSON_HEAD,
            cap: 16 << 10,
        },
        Case {
            name: "relay_error",
            call: RELAY_CALL,
            answer: RELAY_FAR_ERROR,
            head: JSON_HEAD,
            cap: 16 << 10,
        },
        Case {
            name: "relay_sse",
            call: RELAY_CALL,
            answer: RELAY_FAR_SSE,
            head: SSE_HEAD,
            cap: 16 << 10,
        },
        Case {
            name: "relay_ok_cap64",
            call: RELAY_CALL,
            answer: RELAY_FAR_OK,
            head: JSON_HEAD,
            cap: 64,
        },
        Case {
            name: "relay_16k_answer",
            call: RELAY_CALL,
            answer: big_answer(16 << 10),
            head: JSON_HEAD,
            cap: 16 << 10,
        },
        Case {
            name: "relay_256k_answer",
            call: RELAY_CALL,
            answer: big_answer(256 << 10),
            head: JSON_HEAD,
            cap: 16 << 10,
        },
        Case {
            name: "relay_8k_call",
            call: big_call(8 << 10),
            answer: RELAY_FAR_OK,
            head: JSON_HEAD,
            cap: 16 << 10,
        },
    ];
    let p = opened();
    let mut unit = 1_000_u64;
    if let Some(spec) = prof {
        let (name, n) = spec.split_once(':').expect("<case>:<n>");
        let n: u64 = n.parse().expect("a count");
        let c = cases.iter().find(|c| c.name == name).expect("a case");
        let mut lent = Lent::new(c.cap);
        lent.check = true;
        for _ in 0..n {
            unit += 1;
            relay(&p, unit, c.call, far(c.head, c.answer), &mut lent);
        }
        println!("{} sum={:016x}", c.name, lent.sum);
        return;
    }
    println!(
        "{:<20} {:>9} {:>11} {:>10} {:>11} {:>18}",
        "case", "allocs", "bytes", "held", "cpu ns", "answer sum"
    );
    for c in &cases {
        if filter.as_deref().is_some_and(|f| !c.name.contains(f)) {
            continue;
        }
        let mut lent = Lent::new(c.cap);
        // Warm: the door's first calls grow its tables.
        for _ in 0..64 {
            unit += 1;
            relay(&p, unit, c.call, far(c.head, c.answer), &mut lent);
        }
        if std::env::var_os("BUSBAR_BENCH_SITES").is_some() {
            eprintln!("== {}", c.name);
            SITES.store(true, Ordering::Relaxed);
            COUNTING.with(|on| on.set(true));
            unit += 1;
            relay(&p, unit, c.call, far(c.head, c.answer), &mut lent);
            COUNTING.with(|on| on.set(false));
            SITES.store(false, Ordering::Relaxed);
        }
        let n = 200_u64;
        ALLOCS.with(|a| a.set(0));
        BYTES.with(|a| a.set(0));
        LIVE.with(|a| a.set(0));
        COUNTING.with(|on| on.set(true));
        for _ in 0..n {
            unit += 1;
            relay(&p, unit, c.call, far(c.head, c.answer), &mut lent);
        }
        COUNTING.with(|on| on.set(false));
        let allocs = ALLOCS.with(Cell::get) as f64 / n as f64;
        let bytes = BYTES.with(Cell::get) as f64 / n as f64;
        let held = LIVE.with(Cell::get) as f64 / n as f64;
        let mut best = u64::MAX;
        for _ in 0..7 {
            let t = thread_ns();
            for _ in 0..iters {
                unit += 1;
                relay(&p, unit, c.call, far(c.head, c.answer), &mut lent);
            }
            best = best.min((thread_ns() - t) / iters);
        }
        // The checksum of one call's answer, alone.
        let mut one = Lent::new(c.cap);
        one.check = true;
        unit += 1;
        relay(&p, unit, c.call, far(c.head, c.answer), &mut one);
        println!(
            "{:<20} {:>9.1} {:>11.0} {:>10.0} {:>11} {:>18}",
            c.name,
            allocs,
            bytes,
            held,
            best,
            format!("{:016x}", one.sum)
        );
    }
}
