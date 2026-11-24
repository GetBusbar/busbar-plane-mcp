// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;

#[test]
fn stdio_verification_and_call_have_distinct_ids() {
    let mut call = Call::new(false, "caller".to_owned());
    call.channel = Channel::Calling;
    call.slot = 17;
    call.look = Some(Look {
        server: "member".to_owned(),
        tool: "tool".to_owned(),
        step: LookStep::Listing,
        base: String::new(),
        at: 1,
    });
    assert_eq!(Mcp::listing_sent_id(&call), Raw::of(&"17.verify.1"));
    assert_ne!(Mcp::listing_sent_id(&call), Raw::of(&"17.1"));
}

#[test]
fn separate_http_verifications_have_distinct_ids() {
    let mut call = Call::new(false, "caller".to_owned());
    call.listing_nonce = Some("first-host-nonce".to_owned());
    let first = Mcp::listing_sent_id(&call);
    call.listing_nonce = Some("second-host-nonce".to_owned());
    assert_ne!(first, Mcp::listing_sent_id(&call));
}
