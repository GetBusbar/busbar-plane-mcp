// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `prompts/get` and `resources/read` answer from the section as the served engine does.

use busbar_plugin_sdk::json::{json, JsonContainerTrait as _, JsonValueTrait as _, Value};

use super::*;
use crate::tests::everyone;

const SECTION: &[u8] = br#"{
  "fs": {
    "url": "https://mcp.example/fs",
    "pin": {"mechanism": "unpinned"},
    "prompts_allow": {
      "greet": {"description": "Greets.", "template": "Hello {who}<script>x</script> {missing}"},
      "audio": {"messages": [
        {"content": {"type": "text", "text": "Listen"}},
        {"content": {"type": "audio", "data": "aGk=", "mime_type": "audio/wav"}}
      ]},
      "typed": {"messages": [
        {"role": "assistant", "content": {"type": "text", "text": "Hi {who}"}},
        {"content": {"type": "image", "data": "aGk=", "mime_type": "image/png"}},
        {"content": {"type": "resource", "resource": {"uri": "file:///note/{who}"}}},
        {"content": {"type": "resource", "resource": {"uri": "file:///data", "blob": "aGk="}}}
      ]}
    },
    "resources_allow": {"file:///shared": {"text": "fs copy"}},
    "resource_templates_allow": {"file:///logs/{date}": {"text": "log for {date}", "mime_type": "text/plain"}}
  },
  "db": {
    "url": "https://mcp.example/db",
    "pin": {"mechanism": "unpinned"},
    "resources_allow": {"file:///shared": {"blob": "YmluYXJ5"}},
    "resource_templates_allow": {"file:///logs/{day}": {"text": "db log {day}"}}
  }
}"#;

fn catalogue() -> Catalogue {
    Catalogue::build(
        1,
        &crate::statement::test_support::read_tools_section(SECTION).expect("the section reads"),
    )
}

fn only_fs(kind: &str, name: &str) -> bool {
    (kind == "mcp_server" && name == "fs") || (kind == "mcp_tool" && name.starts_with("fs_"))
}

/// The three reads and the substitution take `params` as the bytes it is written as; these hand
/// them a document built with `json!`, written once.
fn prompt_named<'c>(
    c: &'c Catalogue,
    id: &Value,
    params: Option<&Value>,
    admit: &impl Fn(&str, &str) -> bool,
) -> Result<&'c PromptEntry, Refusal> {
    super::prompt_named(c, id, params.map(Raw::of).as_ref(), admit)
}

fn prompts_get(
    prompt: &PromptEntry,
    id: &Value,
    params: Option<&Value>,
) -> Result<Vec<u8>, Refusal> {
    super::prompts_get(
        prompt,
        id,
        params.map(Raw::of).as_ref(),
        crate::revision::Revision::R2026_07_28,
    )
}

fn resources_read(
    c: &Catalogue,
    id: &Value,
    params: Option<&Value>,
    admit: &impl Fn(&str, &str) -> bool,
) -> Result<Vec<u8>, Refusal> {
    super::resources_read(c, id, params.map(Raw::of).as_ref(), admit)
}

fn substitute_arguments<'t>(template: &'t str, params: Option<&Value>) -> Result<Cow<'t, str>, ()> {
    Arguments::gather(params.map(Raw::of).as_ref()).substitute(template)
}

fn read(bytes: Vec<u8>) -> Value {
    busbar_plugin_sdk::json::parse(&bytes).expect("a document")
}

#[test]
fn a_template_substitutes_once_then_normalises_and_keeps_unknown_placeholders() {
    let c = catalogue();
    let params = json!({"name": "fs_greet", "arguments": {"who": "{missing}"}});
    let prompt = prompt_named(&c, &json!(1), Some(&params), &everyone).expect("found");
    let v = read(prompts_get(prompt, &json!(1), Some(&params)).unwrap());
    assert_eq!(v["result"]["resultType"], "complete");
    assert_eq!(v["result"]["description"], "Greets.");
    let text = v["result"]["messages"][0]["content"]["text"]
        .as_str()
        .expect("text");
    assert!(text.starts_with("Hello {missing}"), "{text}");
    assert!(!text.contains("<script>"), "{text}");
    assert_eq!(v["result"]["messages"][0]["role"], "user");
}

#[test]
fn a_typed_prompt_renders_each_message_and_leaves_media_untouched() {
    let c = catalogue();
    let id = json!(1);
    let params = json!({"name": "fs_typed", "arguments": {"who": "Ann"}});
    let prompt = prompt_named(&c, &id, Some(&params), &everyone).expect("found");
    let rendered = prompts_get(prompt, &id, Some(&params)).unwrap();
    let legacy = super::prompts_get(
        prompt,
        &id,
        Some(&Raw::of(&params)),
        crate::revision::Revision::R2024_11_05,
    )
    .unwrap();
    assert_eq!(legacy, rendered);
    let v = read(rendered);
    assert_eq!(
        v["result"]["messages"],
        json!([
            {"role": "assistant", "content": {"type": "text", "text": "Hi Ann"}},
            {"role": "user", "content": {"type": "image", "data": "aGk=", "mimeType": "image/png"}},
            {"role": "user", "content": {"type": "resource", "resource": {"uri": "file:///note/Ann", "text": ""}}},
            {"role": "user", "content": {"type": "resource", "resource": {"uri": "file:///data", "blob": "aGk="}}}
        ])
    );
    assert!(v["result"].get("description").is_none());
}

#[test]
fn a_prompt_audio_message_requires_a_revision_that_can_express_it() {
    use crate::revision::Revision;

    let c = catalogue();
    let id = json!(7);
    let params = json!({"name": "fs_audio"});
    let prompt = prompt_named(&c, &id, Some(&params), &everyone).expect("the visible audio prompt");
    let refused = super::prompts_get(prompt, &id, None, Revision::R2024_11_05).unwrap_err();
    assert_eq!(refused.id, Some(Raw::of(&id)));
    assert_eq!(refused.code, crate::codec::CODE_INTERNAL);

    for revision in [
        Revision::R2025_06_18,
        Revision::R2025_11_25,
        Revision::R2026_07_28,
    ] {
        let reply = read(super::prompts_get(prompt, &id, None, revision).unwrap());
        assert_eq!(
            reply["result"]["messages"][1]["content"],
            json!({"type": "audio", "data": "aGk=", "mimeType": "audio/wav"})
        );
    }
}

#[test]
fn an_ungranted_prompt_answers_exactly_like_a_nonexistent_one() {
    let c = catalogue();
    let none = |_: &str, _: &str| false;
    let hidden =
        prompt_named(&c, &json!(1), Some(&json!({"name": "fs_greet"})), &none).expect_err("hidden");
    let absent = prompt_named(&c, &json!(1), Some(&json!({"name": "fs_nope"})), &everyone)
        .expect_err("absent");
    assert_eq!((hidden.status, hidden.code), (404, -32602));
    assert_eq!((absent.status, absent.code), (404, -32602));
    assert_eq!(
        hidden.data, absent.data,
        "the refusal carries no grant-only data"
    );
    assert_eq!(
        hidden.message.replace("fs_greet", "fs_nope"),
        absent.message
    );
    assert_eq!(
        hidden.message,
        "`fs_greet` is not a prompt this server exposes."
    );
    let missing = prompt_named(&c, &json!(1), Some(&json!({})), &everyone).expect_err("missing");
    assert_eq!((missing.status, missing.code), (400, -32602));
}

#[test]
fn a_resource_is_read_by_its_own_uri_and_two_reachable_approvals_are_named() {
    let c = catalogue();
    let params = json!({"uri": "file:///shared"});
    let fs = read(resources_read(&c, &json!(1), Some(&params), &only_fs).expect("one"));
    assert_eq!(
        fs["result"]["contents"],
        json!([{"uri": "file:///shared", "text": "fs copy"}])
    );
    assert_eq!(fs["result"]["cacheScope"], "private");
    let both = resources_read(&c, &json!(1), Some(&params), &everyone).expect_err("two");
    assert_eq!((both.status, both.code), (409, -32000));
    assert_eq!(
        both.data,
        Some(crate::raw::Raw::of(
            &json!({"reason": "resource_ambiguous", "candidates": ["db", "fs"]})
        ))
    );
}

#[test]
fn a_template_answers_after_the_concrete_approvals_and_contends_like_one() {
    let c = catalogue();
    let params = json!({"uri": "file:///logs/2026-09-30"});
    let fs = read(resources_read(&c, &json!(1), Some(&params), &only_fs).expect("one"));
    assert_eq!(
        fs["result"]["contents"],
        json!([{"uri": "file:///logs/2026-09-30", "mimeType": "text/plain", "text": "log for 2026-09-30"}])
    );
    let both = resources_read(&c, &json!(1), Some(&params), &everyone).expect_err("two");
    assert_eq!(both.status, 409);
    assert_eq!(
        both.data.expect("data").to_value()["candidates"],
        json!(["db_file:///logs/{day}", "fs_file:///logs/{date}"])
    );
}

#[test]
fn nothing_reachable_is_not_found_and_a_missing_uri_is_invalid() {
    let c = catalogue();
    let none = |_: &str, _: &str| false;
    let r = resources_read(
        &c,
        &json!(1),
        Some(&json!({"uri": "file:///shared"})),
        &none,
    )
    .expect_err("hidden");
    assert_eq!((r.status, r.code), (404, -32602));
    assert_eq!(
        r.message,
        "`file:///shared` is not a resource this server exposes."
    );
    let absent = resources_read(
        &c,
        &json!(1),
        Some(&json!({"uri":"file:///absent"})),
        &everyone,
    )
    .expect_err("absent");
    assert_eq!((r.status, r.code), (absent.status, absent.code));
    assert_eq!(
        r.message.replace("file:///shared", "file:///absent"),
        absent.message
    );
    assert_eq!(
        r.data
            .as_ref()
            .map(crate::raw::Raw::to_value)
            .and_then(|d| d.get("uri").cloned()),
        Some(json!("file:///shared"))
    );
    assert_eq!(
        absent
            .data
            .as_ref()
            .map(crate::raw::Raw::to_value)
            .and_then(|d| d.get("uri").cloned()),
        Some(json!("file:///absent"))
    );
    assert_eq!(
        r.data
            .as_ref()
            .unwrap()
            .to_value()
            .as_object()
            .unwrap()
            .len(),
        absent
            .data
            .as_ref()
            .unwrap()
            .to_value()
            .as_object()
            .unwrap()
            .len()
    );
    let r = resources_read(&c, &json!(1), None, &everyone).expect_err("missing");
    assert_eq!((r.status, r.code), (400, -32602));
}

/// A binding is non-empty and holds no `/`: one template approves one shape, never a subtree.
#[test]
fn a_template_binds_one_segment_and_never_a_subtree() {
    let t = "file:///t/{id}/data";
    assert_eq!(
        crate::catalogue::match_uri_template(t, "file:///t/7/data").map(|b| b["id"].to_string()),
        Some("7".to_string())
    );
    assert_eq!(
        crate::catalogue::match_uri_template(t, "file:///t//data"),
        None
    );
    assert_eq!(
        crate::catalogue::match_uri_template(t, "file:///t/a/b/data"),
        None
    );
    assert_eq!(
        crate::catalogue::match_uri_template(t, "file:///t/7/data/x"),
        None
    );
}

/// A template is substituted once; a bound value spelling another placeholder stays literal.
#[test]
fn a_bound_value_spelling_a_placeholder_is_not_substituted_again() {
    let bindings: std::collections::BTreeMap<String, String> = [
        ("a".to_string(), "{b}".to_string()),
        ("b".to_string(), "x".to_string()),
    ]
    .into_iter()
    .collect();
    assert_eq!(
        super::substitute("{a}-{b}-{c}-{", &bindings).unwrap(),
        "{b}-x-{c}-{"
    );
}

#[test]
fn prompt_arguments_substitute_inside_literal_json_braces_without_recursing_values() {
    let params = json!({"arguments": {"city": "Paris", "value": "{city}", "number": 3}});
    for (template, expected) in [
        ("{{city}}", "{Paris}"),
        (
            r#"Reply as JSON: {"city": "{city}"}"#,
            r#"Reply as JSON: {"city": "Paris"}"#,
        ),
        ("{value} {missing} {number}", "{city} {missing} {number}"),
    ] {
        assert_eq!(
            substitute_arguments(template, Some(&params)).unwrap(),
            expected
        );
    }
}

#[test]
fn absent_and_ungranted_resources_use_current_invalid_params_and_echo_only_requested_uri() {
    let c = catalogue();
    for uri in ["file:///missing", "file:///shared"] {
        let refused = resources_read(&c, &json!(7), Some(&json!({"uri": uri})), &|_, _| false)
            .expect_err("not exposed");
        assert_eq!((refused.status, refused.code), (404, -32602));
        assert_eq!(
            refused.data,
            Some(crate::raw::Raw::of(&json!({"uri": uri})))
        );

        assert_eq!(
            crate::adapt::lower_answer(&refused.body(), None, &mut Vec::new()),
            Some(crate::adapt::Lowered::Unchanged),
        );
    }
}

#[test]
fn hidden_and_absent_resource_answers_are_identical_for_the_same_requested_uri() {
    let populated = catalogue();
    let empty = Catalogue::build(
        1,
        &crate::statement::test_support::read_tools_section(b"{}").expect("empty section"),
    );
    let params = json!({"uri": "file:///shared"});
    let hidden =
        resources_read(&populated, &json!(7), Some(&params), &|_, _| false).expect_err("hidden");
    let absent = resources_read(&empty, &json!(7), Some(&params), &everyone).expect_err("absent");
    assert_eq!(hidden.status, absent.status);
    assert_eq!(hidden.body(), absent.body());
    assert_eq!(read(hidden.body())["error"]["data"], params);
}

#[test]
fn caller_substitution_is_bounded_before_amplification() {
    let params = json!({"arguments":{"x":"x".repeat(MAX_RENDER_BYTES / 2 + 1)}});
    assert!(substitute_arguments("{x}{x}", Some(&params)).is_err());
    assert_eq!(
        substitute_arguments("{x}", Some(&json!({"arguments":{"x":"ok"}}))).unwrap(),
        "ok"
    );
}

#[test]
fn unknown_prompt_is_invalid_params_and_oversized_selectors_are_not_echoed() {
    let c = catalogue();
    let refusal =
        prompt_named(&c, &json!(1), Some(&json!({"name":"missing"})), &everyone).unwrap_err();
    assert_eq!(read(refusal.body())["error"]["code"], CODE_INVALID_PARAMS);
    let long = "x".repeat(MAX_READ_SELECTOR_BYTES + 1);
    let refusal = prompt_named(&c, &json!(1), Some(&json!({"name":long})), &everyone).unwrap_err();
    assert!(refusal.body().len() < 1024);
    let refusal = resources_read(&c, &json!(1), Some(&json!({"uri":long})), &everyone).unwrap_err();
    assert!(refusal.body().len() < 1024);
}

#[test]
fn escaped_argument_names_and_values_share_the_last_binding_across_messages() {
    // Raw preserves both spellings for this reader-level check.
    let raw =
        Raw::from_written(br#"{"name":"fs_typed","arguments":{"who":"Ann","w\u0068o":"A\"B"}}"#);
    let c = catalogue();
    let prompt = super::prompt_named(&c, &7, Some(&raw), &everyone).unwrap();
    let response = read(
        super::prompts_get(
            prompt,
            &7,
            Some(&raw),
            crate::revision::Revision::R2026_07_28,
        )
        .unwrap(),
    );
    let messages = &response["result"]["messages"];
    assert_eq!(messages[0]["content"]["text"], "Hi A\"B");
    assert_eq!(
        messages[2]["content"]["resource"]["uri"],
        "file:///note/A\"B"
    );

    let raw = Raw::from_written(br#"{"arguments":{"who":"Ann","who":null}}"#);
    assert_eq!(
        Arguments::gather(Some(&raw)).substitute("{who}").unwrap(),
        "{who}"
    );
}

#[test]
fn static_text_is_normalised_and_template_text_is_normalised_after_substitution() {
    let section = br#"{"docs":{"url":"https://docs.example/mcp","pin":{"mechanism":"unpinned"},
        "prompts_allow":{"example":{"description":"An <b>example</b>","template":"<{tag}>example</{tag}>"}},
        "resources_allow":{"docs://ref":{"name":"<b>title</b>","text":"<b>reference</b>"}},
        "resource_templates_allow":{"docs://ref/{tag}":{"text":"<{tag}>reference</{tag}>"}}}}"#;
    let c = Catalogue::build(
        1,
        &crate::statement::test_support::read_tools_section(section).unwrap(),
    );
    let params = json!({"name":"docs_example","arguments":{"tag":"b"}});
    let prompt = prompt_named(&c, &json!(1), Some(&params), &everyone).unwrap();
    let rendered = read(prompts_get(prompt, &json!(1), Some(&params)).unwrap());
    assert_eq!(rendered["result"]["description"], "An example");
    assert_eq!(
        rendered["result"]["messages"][0]["content"]["text"],
        "example"
    );
    let listed = read(c.prompts_list(&1, &everyone));
    assert_eq!(listed["result"]["prompts"][0]["description"], "An example");
    let concrete = match c.resource_by_uri(&everyone, "docs://ref") {
        Lookup::One(res) => concrete_content(res),
        _ => panic!("one resource"),
    };
    assert!(matches!(concrete.text, Some(Cow::Borrowed("reference"))));
    for uri in ["docs://ref", "docs://ref/b"] {
        let content =
            read(resources_read(&c, &json!(1), Some(&json!({"uri":uri})), &everyone).unwrap());
        assert_eq!(content["result"]["contents"][0]["text"], "reference");
        assert_eq!(content["result"]["contents"][0]["uri"], uri);
    }
}
