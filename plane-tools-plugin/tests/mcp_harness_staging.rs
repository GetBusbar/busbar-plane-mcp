// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Regressions for the MCP conformance harness staging scripts (`build.sh`, `compose.sh`,
//! `mcp-workdir.sh`).
#![cfg(unix)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const SOURCE: &str = "https://github.com/GetBusbar/busbar-plane-mcp";

const FAKE_CARGO: &str = r#"#!/bin/sh
: > "$CALL_RECORD"
for arg in "$@"; do printf '%s\n' "$arg" >> "$CALL_RECORD"; done
printf 'debug=%s\n' "${CARGO_PROFILE_DEV_DEBUG-unset}" >> "$CALL_RECORD"
echo compiler-progress-witness >&2
target="" previous=""
for arg in "$@"; do
  [ "$previous" = --target-dir ] && target="$arg"
  previous="$arg"
done
if [ "$MAKE_ARTIFACT" = 1 ]; then
  if [ -n "$ARTIFACT_TRIPLE" ]; then binary="$target/$ARTIFACT_TRIPLE/debug/busbar"; else binary="$target/debug/busbar"; fi
  mkdir -p "$(dirname "$binary")"
  printf '#!/bin/sh\nexit 0\n' > "$binary"
  chmod 755 "$binary"
  printf '{"reason": "compiler-artifact", "target": {"name": "busbar", "kind": ["bin"]}, "executable": "%s"}\n' "$binary"
fi
exit "$BUILD_EXIT"
"#;

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("the workspace root")
        .to_path_buf()
}

fn script(relative: &str) -> PathBuf {
    root().join(relative)
}

fn writable(path: &Path) {
    let _ = Command::new("chmod")
        .arg("-R")
        .arg("u+w")
        .arg(path)
        .status();
}

// Canonicalized so script `pwd` comparisons match.
fn scratch(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("mcp-staging-{name}"));
    if dir.exists() {
        writable(&dir);
        let _ = fs::remove_dir_all(&dir);
    }
    fs::create_dir_all(&dir).expect("scratch directory");
    fs::canonicalize(&dir).expect("canonical scratch")
}

fn executable(path: &Path, body: &str) {
    fs::create_dir_all(path.parent().expect("parent")).expect("parent directory");
    fs::write(path, body).expect("executable");
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).expect("chmod");
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

struct Build {
    status: i32,
    artifact: bool,
    explicit_target: bool,
    triple: &'static str,
}

const BUILD: Build = Build {
    status: 0,
    artifact: true,
    explicit_target: true,
    triple: "",
};

fn build(name: &str, spec: &Build) -> (Output, PathBuf) {
    let base = scratch(name);
    let commands = base.join("commands");
    executable(&commands.join("cargo"), FAKE_CARGO);
    let manifest = base.join("subject/dist/default/Cargo.toml");
    let dist = manifest.parent().expect("dist").to_path_buf();
    fs::create_dir_all(&dist).expect("dist directory");
    fs::write(&manifest, "# staged full distribution\n").expect("manifest");
    let target = if spec.explicit_target {
        base.join("confined target")
    } else {
        dist.join("target")
    };
    for profile in ["release", "debug"] {
        executable(&target.join(profile).join("busbar"), "#!/bin/sh\nexit 0\n");
    }
    let record = base.join("cargo-call.txt");
    let log = base.join("build.log");
    let path = format!(
        "{}:{}",
        commands.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let mut command = Command::new("bash");
    command
        .arg(script("testing/mcp-conformance/mcp-subject/build.sh"))
        .arg(&manifest)
        .arg(&log)
        .env("PATH", path)
        .env("CALL_RECORD", &record)
        .env("MAKE_ARTIFACT", if spec.artifact { "1" } else { "0" })
        .env("BUILD_EXIT", spec.status.to_string())
        .env("ARTIFACT_TRIPLE", spec.triple)
        .env_remove("CARGO_PROFILE_DEV_DEBUG")
        .env_remove("CARGO_TARGET_DIR");
    if spec.explicit_target {
        command.env("CARGO_TARGET_DIR", &target);
    }
    let result = command.output().expect("build.sh runs");
    let stderr = text(&result.stderr);
    assert!(stderr.contains("compiler-progress-witness"), "{stderr}");
    let logged = fs::read_to_string(&log).expect("build log");
    assert!(logged.contains("compiler-progress-witness"), "{logged}");
    let recorded = fs::read_to_string(&record).expect("cargo call record");
    let manifest_arg = manifest.display().to_string();
    let target_arg = target.display().to_string();
    let expected = [
        "build",
        "--manifest-path",
        manifest_arg.as_str(),
        "--bin",
        "busbar",
        "--target-dir",
        target_arg.as_str(),
        "--message-format=json-render-diagnostics",
        "debug=0",
    ];
    assert_eq!(recorded.lines().collect::<Vec<_>>(), expected);
    (result, target)
}

fn stdout_path(result: &Output) -> PathBuf {
    PathBuf::from(text(&result.stdout).trim())
}

#[test]
fn build_uses_full_distribution_dev_artifact_in_confined_target() {
    let (result, target) = build("confined", &BUILD);
    assert!(result.status.success(), "{}", text(&result.stderr));
    assert_eq!(stdout_path(&result), target.join("debug/busbar"));
}

#[test]
fn build_defaults_to_staged_manifest_target() {
    let spec = Build {
        explicit_target: false,
        ..BUILD
    };
    let (result, target) = build("default-target", &spec);
    assert!(result.status.success(), "{}", text(&result.stderr));
    assert_eq!(stdout_path(&result), target.join("debug/busbar"));
}

#[test]
fn build_uses_the_cargo_reported_target_triple_artifact() {
    let triple = "x86_64-unknown-linux-gnu";
    let spec = Build { triple, ..BUILD };
    let (result, target) = build("triple", &spec);
    assert!(result.status.success(), "{}", text(&result.stderr));
    assert_eq!(
        stdout_path(&result),
        target.join(triple).join("debug/busbar")
    );
}

#[test]
fn build_failure_is_not_hidden_by_tee_or_stale_binary() {
    let spec = Build {
        status: 42,
        ..BUILD
    };
    let (result, _) = build("failure", &spec);
    assert_eq!(result.status.code(), Some(42));
    assert_eq!(text(&result.stdout), "");
}

#[test]
fn build_success_without_artifact_message_refuses_stale_binaries() {
    let spec = Build {
        artifact: false,
        ..BUILD
    };
    let (result, _) = build("no-artifact", &spec);
    assert!(!result.status.success());
    assert_eq!(text(&result.stdout), "");
    let stderr = text(&result.stderr);
    assert!(stderr.contains("built binary missing"), "{stderr}");
}

const PINNED_MANIFEST: &str = r#"[dependencies]
busbar-plane-mcp = { workspace = true }
[dev-dependencies]
busbar-plane-mcp = { workspace = true }
[package.metadata.busbar.always-on]
[package.metadata.busbar.linked]
plane-mcp-door = "busbar-plane-mcp"
[package.metadata.busbar.linked-name]
[package.metadata.busbar.linked-axes]
plane-mcp-door = "min3-images"
[package.metadata.busbar.linked-entry]
plane-mcp-door = "busbar_plane_mcp"
[workspace.dependencies]
busbar-plane-mcp = { git = "https://github.com/GetBusbar/busbar-plane-mcp", rev = "5d214fe67fe3888e42e3b983863e189aa66120eb" }
"#;

// Legacy manifest format with separate `linked-declares` table.
const LEGACY_MANIFEST: &str = r#"[package.metadata.busbar.linked-entry]
plane-mcp-door = "busbar_plane_tools::plane_door"
[package.metadata.busbar.linked-declares]
plane-mcp-door = "busbar_plane_tools::DECLARES"
[workspace.dependencies]
busbar-plane-tools = {git = "https://github.com/GetBusbar/busbar-plane-mcp", rev = "pinned"}
"#;

struct Fixture {
    base: PathBuf,
    checkout: PathBuf,
    manifest: PathBuf,
    plane: PathBuf,
}

fn fixture(name: &str, manifest_text: &str) -> Fixture {
    let base = scratch(name);
    let checkout = base.join("core");
    let manifest = checkout.join("dist/default/Cargo.toml");
    fs::create_dir_all(manifest.parent().expect("dist")).expect("dist directory");
    fs::write(&manifest, manifest_text).expect("distribution manifest");
    let plane = base.join("original candidate").join("plane-tools");
    fs::create_dir_all(plane.join("src")).expect("plane sources");
    fs::write(
        plane.join("Cargo.toml"),
        "[package]\nname = \"busbar-plane-tools\"\n",
    )
    .expect("plane manifest");
    fs::write(plane.join("src/lib.rs"), "pub use plane_door::door;\n").expect("lib.rs");
    fs::write(plane.join("declares.json"), "{}\n").expect("declares.json");
    Fixture {
        base,
        checkout,
        manifest,
        plane,
    }
}

fn compose(f: &Fixture) -> Output {
    Command::new("bash")
        .arg(script("testing/mcp-conformance/mcp-subject/compose.sh"))
        .arg(&f.checkout)
        .arg(&f.plane)
        .arg(f.base.join("staged"))
        .output()
        .expect("compose.sh runs")
}

fn staged(result: &Output) -> String {
    assert!(result.status.success(), "{}", text(&result.stderr));
    fs::read_to_string(stdout_path(result)).expect("staged manifest")
}

#[test]
fn composition_retains_pinned_min3_alias_for_the_candidate() {
    let f = fixture("min3", PINNED_MANIFEST);
    let result = compose(&f);
    let plane = f.plane.display();
    let expected = format!(
        r#"[dependencies]
mcp-output-witness = {{ path = "output-hook" }}
busbar-plane-mcp = {{ workspace = true }}
[dev-dependencies]
busbar-plane-mcp = {{ workspace = true }}
[package.metadata.busbar.always-on]
mcp-output-witness = "mcp-output-witness"
[package.metadata.busbar.linked]
mcp-output-witness = "mcp-output-witness"
plane-mcp-door = "busbar-plane-mcp"
[package.metadata.busbar.linked-name]
mcp-output-witness = "mcp-output-witness"
[package.metadata.busbar.linked-axes]
mcp-output-witness = "min3-images"
plane-mcp-door = "min3-images"
[package.metadata.busbar.linked-entry]
plane-mcp-door = "busbar_plane_mcp"
[workspace.dependencies]
busbar-plane-mcp = {{ package = "busbar-plane-tools", path = "{plane}" }}
"#
    );
    assert_eq!(staged(&result), expected);
    assert!(f
        .base
        .join("staged/dist/default/output-hook/Cargo.toml")
        .is_file());
    assert_eq!(
        fs::read_to_string(&f.manifest).expect("original"),
        PINNED_MANIFEST
    );
}

#[test]
fn composition_persists_original_candidate_patch_without_changing_core() {
    let f = fixture("legacy", LEGACY_MANIFEST);
    let result = compose(&f);
    let plane = f.plane.display();
    let expected = format!(
        r#"[package.metadata.busbar.linked-entry]
plane-mcp-door = "busbar_plane_tools"
[package.metadata.busbar.linked-declares]
plane-mcp-door = """include_str!("{plane}/declares.json")"""
[workspace.dependencies]
busbar-plane-tools = {{git = "{SOURCE}", rev = "pinned"}}

[patch."{SOURCE}"]
busbar-plane-tools = {{ path = "{plane}" }}
"#
    );
    assert_eq!(staged(&result), expected);
    assert_eq!(
        fs::read_to_string(&f.manifest).expect("original"),
        LEGACY_MANIFEST
    );
}

#[test]
fn composition_refuses_an_existing_patch_instead_of_overriding_it() {
    let manifest =
        format!("{LEGACY_MANIFEST}\n[patch.\"{SOURCE}\"]\nother = {{path = \"elsewhere\"}}\n");
    let f = fixture("existing-patch", &manifest);
    let result = compose(&f);
    assert!(!result.status.success());
    let stderr = text(&result.stderr);
    assert!(stderr.contains("already patches"), "{stderr}");
}

fn tree(path: &Path, into: &mut Vec<PathBuf>) {
    into.push(path.to_path_buf());
    if path.is_dir() {
        let mut entries: Vec<PathBuf> = fs::read_dir(path)
            .expect("read_dir")
            .map(|entry| entry.expect("entry").path())
            .collect();
        entries.sort();
        for entry in entries {
            tree(&entry, into);
        }
    }
}

#[test]
fn readonly_harness_gets_fresh_writable_reports_and_scratch() {
    let base = scratch("workdir");
    let source = base.join("candidate");
    let battery = source.join("testing/mcp-conformance");
    let tools = source.join("testing/conformance/mcp-tools");
    fs::create_dir_all(battery.join("reports")).expect("battery");
    fs::create_dir_all(&tools).expect("tools");
    let body =
        "#!/bin/sh\nmkdir -p .mcp-conformance testing/mcp-conformance/reports testing/target/h2-scratch\n";
    fs::write(battery.join("probe.sh"), body).expect("probe");
    fs::write(battery.join("reports/stale.json"), r#"{"status":"pass"}"#).expect("stale report");
    fs::write(
        tools.join("runtime.sh"),
        "# immutable public-tool identity check\n",
    )
    .expect("runtime");
    let mut paths = Vec::new();
    tree(&source, &mut paths);
    for path in &paths {
        let mode = if path.is_dir() { 0o555 } else { 0o444 };
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).expect("read-only");
    }
    let output = base.join("evidence");
    let mut runs = Vec::new();
    for _ in 0..2 {
        let result = Command::new("bash")
            .arg(script("testing/conformance/mcp-workdir.sh"))
            .arg(&source)
            .arg(&output)
            .output()
            .expect("mcp-workdir.sh runs");
        assert!(result.status.success(), "{}", text(&result.stderr));
        let work = stdout_path(&result);
        assert!(work.starts_with(&output), "{}", work.display());
        assert!(!work.join("testing/mcp-conformance/reports").exists());
        assert_eq!(
            fs::read_to_string(work.join("testing/mcp-conformance/probe.sh"))
                .expect("copied probe"),
            body
        );
        let probe = Command::new("sh")
            .arg("testing/mcp-conformance/probe.sh")
            .current_dir(&work)
            .status()
            .expect("probe runs");
        assert!(probe.success());
        runs.push(work);
    }
    assert_ne!(runs[0], runs[1]);
    assert!(!source.join(".mcp-conformance").exists());
    assert!(!source.join("testing/target").exists());
    assert_eq!(
        fs::read_to_string(battery.join("reports/stale.json")).expect("stale report"),
        r#"{"status":"pass"}"#
    );
    let mode = fs::metadata(&battery)
        .expect("battery")
        .permissions()
        .mode();
    assert_eq!(mode & 0o200, 0);
    writable(&source);
}

#[test]
fn h2_meter_row_fails_when_baseline_usage_read_fails_or_omits_spend() {
    for (case, first_usage, verdict) in [
        (
            "http-failure",
            "return 22",
            "FAIL\tbaseline usage request failed",
        ),
        (
            "missing-spend",
            r#"printf '{"id":"k1","requests":0}\n'"#,
            "FAIL\tbaseline usage missing valid spend_cents",
        ),
    ] {
        let dir = scratch(&format!("h2-meter-row-{case}"));
        let rig_src = script("testing/mcp-conformance/mcp-subject/h2-meter-row.sh");
        let rig_dst = dir.join("h2-meter-row.sh");
        fs::copy(&rig_src, &rig_dst).expect("copy h2-meter-row.sh");

        let real_lib = fs::read_to_string(script("testing/mcp-conformance/mcp-subject/h2-lib.sh"))
            .expect("read h2-lib.sh");
        let read_usage_fn_start = real_lib
            .find("h2_read_usage_field() {")
            .expect("h2_read_usage_field in h2-lib.sh");
        let read_usage_fn_end = real_lib[read_usage_fn_start..]
            .find("\n}\n")
            .expect("end of h2_read_usage_field")
            + read_usage_fn_start
            + 3;
        let read_usage_fn = &real_lib[read_usage_fn_start..read_usage_fn_end];

        let int_is_fn_start = real_lib
            .find("h2_int_is() {")
            .expect("h2_int_is in h2-lib.sh");
        let int_is_fn_end = real_lib[int_is_fn_start..]
            .find("\n}\n")
            .expect("end of h2_int_is")
            + int_is_fn_start
            + 3;
        let int_is_fn = &real_lib[int_is_fn_start..int_is_fn_end];

        let stub_lib = format!(
            r#"#!/usr/bin/env bash
h2_boot() {{ :; }}
h2_stop() {{ :; }}
h2_mint() {{ printf 'k1 tok1\n'; }}
h2_call() {{ printf '200 {{}}\n'; }}
h2_served() {{ :; }}
h2_meter_row_field() {{ printf '1\n'; }}
h2_verdict() {{
  printf '%s\t%s\n' "$1" "$2"
  [ "$1" = PASS ] && exit 0
  exit 1
}}
{read_usage_fn}
{int_is_fn}
h2_usage() {{
  local count_file="${{H2_WORK}}/usage.calls"
  mkdir -p "${{H2_WORK}}"
  local n=0
  [ -f "$count_file" ] && n="$(cat "$count_file")"
  n=$((n + 1))
  printf '%s' "$n" > "$count_file"
  if [ "$n" -eq 1 ]; then
    {first_usage}
  else
    printf '{{"id":"k1","requests":1,"spend_cents":1}}\n'
  fi
}}
"#
        );
        fs::write(dir.join("h2-lib.sh"), stub_lib).expect("write stub h2-lib.sh");

        let out = Command::new("bash")
            .arg(&rig_dst)
            .env("H2_WORK", dir.join("work"))
            .output()
            .expect("run h2-meter-row.sh");
        let stdout = text(&out.stdout);
        let stderr = text(&out.stderr);
        assert!(
            !out.status.success(),
            "case {case}: expected FAIL when baseline usage fails, got exit 0 stdout={stdout:?} stderr={stderr:?}"
        );
        assert!(
            stdout.lines().any(|line| line == verdict),
            "case {case}: expected {verdict:?}, got stdout={stdout:?} stderr={stderr:?}"
        );
    }
}

const MCP_SH: &str = "testing/conformance/mcp.sh";
const STAGE_SH: &str = "testing/conformance/mcp-tools/stage.sh";
const REVISIONS_SH: &str = "testing/mcp-conformance/mcp-revisions.sh";
const WIRE_INPUTS: [&str; 4] = [
    "MCP_WIRE_ORIGINAL",
    "MCP_WIRE_ORIGINAL_EVIDENCE",
    "MCP_WIRE_CANDIDATE",
    "MCP_WIRE_CANDIDATE_EVIDENCE",
];

fn source(relative: &str) -> String {
    fs::read_to_string(script(relative)).expect(relative)
}

/// The text of `source` after `start`, up to `end`.
fn between<'a>(source: &'a str, start: &str, end: &str) -> &'a str {
    let from = source.find(start).expect(start) + start.len();
    let rest = &source[from..];
    &rest[..rest.find(end).expect(end)]
}

/// Every function a shell script defines at its top level.
fn shell_functions(source: &str) -> String {
    let mut out = String::new();
    let mut inside = false;
    for line in source.lines() {
        let opens = line.split_once("() {").is_some_and(|(name, _)| {
            !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        });
        if !inside && !opens {
            continue;
        }
        out.push_str(line);
        out.push('\n');
        inside = if inside {
            line != "}"
        } else {
            !line.ends_with('}')
        };
    }
    out
}

fn bash(body: &str, dir: &Path) -> Command {
    let mut command = Command::new("bash");
    command.arg("-c").arg(body).current_dir(dir);
    for name in WIRE_INPUTS {
        command.env_remove(name);
    }
    command.env_remove("BUSBAR_CONFORMANCE_SUBJECT");
    command
}

// The legs and the verdict say what they were asked for instead of doing it.
const MCP_STUBS: &str = r#"
here="$FIXTURE" out="$FIXTURE" failed="" omitted=""
say() { :; }
leg() { printf 'leg %s\n' "$1"; }
verdict() { printf 'verdict %s %s\n' "$1" "$2"; }
sha256sum() { cat >/dev/null; }
"#;
const WIRE_ARMING: &str = "\nif [ -z \"${BUSBAR_CONFORMANCE_SUBJECT:-}\" ]";

fn wire_baseline_runs(name: &str, pinned: bool, set: &[&str]) -> bool {
    let dir = scratch(&format!("wire-arming-{name}"));
    if pinned {
        let pins = dir.join("testing/mcp-conformance/wire-baseline");
        fs::create_dir_all(&pins).expect("wire-baseline directory");
        fs::write(pins.join("original.pin.json"), "{}\n").expect("pin");
    }
    let mcp = source(MCP_SH);
    let functions = shell_functions(&mcp);
    let block = between(&mcp, WIRE_ARMING, "\nfi\n");
    let body = format!("set -uo pipefail\n{functions}{MCP_STUBS}{WIRE_ARMING}{block}\nfi\n");
    let mut command = bash(&body, &dir);
    command.env("FIXTURE", &dir);
    for variable in set {
        command.env(variable, "/given");
    }
    let out = command.output().expect("the arming block runs");
    assert!(out.status.success(), "{name}: {}", text(&out.stderr));
    text(&out.stdout)
        .lines()
        .any(|line| line == "leg wire-baseline")
}

#[test]
fn the_wire_baseline_leg_is_armed_by_the_pin_or_any_capture_input() {
    const SUBJECT: &str = "BUSBAR_CONFORMANCE_SUBJECT";
    assert!(!wire_baseline_runs("subject-only", false, &[SUBJECT]));
    assert!(wire_baseline_runs("pin", true, &[SUBJECT]));
    for input in WIRE_INPUTS {
        assert!(
            wire_baseline_runs(input, false, &[SUBJECT, input]),
            "{input}"
        );
    }
    assert!(wire_baseline_runs("no-subject", false, &[]));
}

/// The reason mcp.sh passes with in gate mode, every leg it runs passing, over a public bundle built for
/// `platform` (empty: the bundle names none).
fn gate_pass_reason(name: &str, platform: &str) -> String {
    let dir = scratch(name);
    let bundle = dir.join("bundle");
    fs::create_dir_all(&bundle).expect("bundle");
    fs::write(
        bundle.join("identity.json"),
        format!("{{\"platform\": \"{platform}\"}}\n"),
    )
    .expect("identity");
    for file in ["subject", "pack"] {
        fs::write(dir.join(file), file).expect("gate artifact");
    }
    let mcp = source(MCP_SH);
    let functions = shell_functions(&mcp);
    let at = mcp.find(WIRE_ARMING).expect("the wire-baseline arming");
    let body = format!("set -uo pipefail\n{functions}{MCP_STUBS}{}", &mcp[at..]);
    let digest = "0".repeat(64);
    let out = bash(&body, &root())
        .env("FIXTURE", &dir)
        .env("MCP_CONTROL_VENV", bundle.join("python"))
        .env("BUSBAR_CONFORMANCE_SUBJECT", dir.join("subject"))
        .env("BUSBAR_CONFORMANCE_SUBJECT_SHA256", &digest)
        .env("BUSBAR_CONFORMANCE_SUBJECT_PLUGIN", dir.join("pack"))
        .env("BUSBAR_CONFORMANCE_SUBJECT_PLUGIN_SHA256", &digest)
        .output()
        .expect("the gate legs run");
    let stdout = text(&out.stdout);
    let reason = stdout
        .lines()
        .find_map(|line| line.strip_prefix("verdict pass "));
    match reason {
        Some(reason) => reason.to_string(),
        None => panic!("no pass: {stdout}{}", text(&out.stderr)),
    }
}

#[test]
fn a_gate_pass_names_the_wire_baseline_it_did_not_run() {
    let reason = gate_pass_reason("gate-wire", "");
    assert!(reason.contains("wire-baseline"), "{reason}");
}

#[test]
fn a_gate_pass_names_the_battery_control_another_platform_left_out() {
    let ran = gate_pass_reason("gate-same-platform", "");
    assert!(!ran.contains("battery-control"), "{ran}");
    let left_out = gate_pass_reason("gate-other-platform", "plan9-mips");
    assert!(left_out.contains("battery-control"), "{left_out}");
}

#[test]
fn a_gate_pass_names_the_subject_legs_it_did_not_run() {
    let reason = gate_pass_reason("gate-subject", "");
    for leg in [
        "official-subject",
        "official-client",
        "battery-subject",
        "h2-",
    ] {
        assert!(reason.contains(leg), "{leg} is not in: {reason}");
    }
}

/// `..` below a directory that does not exist hides where the output really lands.
#[test]
fn staging_refuses_a_parent_step_below_a_missing_directory() {
    let dir = scratch("stage-dotdot");
    let commands = dir.join("commands");
    // Nothing past the path checks may run here: another Node version stops the script there.
    executable(&commands.join("node"), "#!/bin/sh\necho v18.0.0\n");
    let repo = root();
    let name = repo.file_name().expect("the checkout's name");
    let output = repo
        .join("../mcp-staging-missing/..")
        .join(name)
        .join("bundle");
    let path = std::env::var("PATH").unwrap_or_default();
    let out = Command::new("bash")
        .arg(script(STAGE_SH))
        .arg("--work")
        .arg(dir.join("work"))
        .arg("--output")
        .arg(&output)
        .env("PATH", format!("{}:{path}", commands.display()))
        .output()
        .expect("stage.sh runs");
    let stderr = text(&out.stderr);
    assert!(!out.status.success());
    assert!(
        !stderr.contains("stage with Node"),
        "an output inside the checkout got past the path checks: {stderr}"
    );
    assert!(!repo.join("../mcp-staging-missing").exists());
}

/// A reused scratch directory is not trusted: a planted link is not written through, and packages an earlier
/// run left in the store are not installed from.
#[test]
fn staging_starts_from_fresh_npm_configuration_and_a_fresh_store() {
    let dir = scratch("stage-reused-work");
    let sentinel = dir.join("sentinel");
    fs::write(&sentinel, "kept\n").expect("sentinel");
    let work = dir.join("work");
    let marker = work.join("store/planted");
    fs::create_dir_all(work.join("store")).expect("store");
    fs::write(&marker, "planted\n").expect("marker");
    std::os::unix::fs::symlink(&sentinel, work.join("empty.npmrc")).expect("planted link");
    let stage = source(STAGE_SH);
    let segment = between(
        &stage,
        "pnpm=(node \"$work/pnpm/bin/pnpm.cjs\")\n",
        "(cd \"$work/sdk\"",
    );
    let stubs = r#"set -euo pipefail
die() { echo "$*" >&2; exit 1; }
pinned_pnpm() { echo 10.26.1; }
pnpm=(pinned_pnpm)
work="$PWD"
"#;
    let out = bash(&format!("{stubs}{segment}"), &work)
        .output()
        .expect("the npm setup runs");
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert_eq!(
        fs::read_to_string(&sentinel).expect("sentinel"),
        "kept\n",
        "the planted link was written through"
    );
    assert!(!marker.exists(), "the store of an earlier run was kept");
}

/// The kit is fetched twice, as the archive the report names and as the package pnpm installs. Staging holds
/// the two to one integrity value, and reads the version it states from what it installed.
#[test]
fn staging_ties_the_installed_kit_to_the_archive_it_reports() {
    let stage = source(STAGE_SH);
    assert!(
        stage.contains("sha512"),
        "the archive is never compared with the integrity in pnpm-lock.yaml"
    );
    assert!(
        !stage.contains("conformance: \"0.2.0-alpha.12\""),
        "the bundle's identity states a literal kit version"
    );
}

/// Whether stage.sh's wheel listing check accepts a wheel `unzip` describes as `listing` does.
fn wheel_is_accepted(listing: &str) -> bool {
    let stage = source(STAGE_SH);
    let check = between(
        &stage,
        "done < <(unzip -Z1 \"$wheel\")\n",
        "  unzip -q -o \"$wheel\"",
    );
    let stubs = "set -euo pipefail\ndie() { echo \"$*\" >&2; exit 1; }\nwheel=fixture.whl\n";
    let body = format!("{stubs}unzip() {{\n{listing}\n}}\n{check}\necho accepted\n");
    let out = bash(&body, &root()).output().expect("the check runs");
    text(&out.stdout) == "accepted\n"
}

#[test]
fn staging_refuses_a_wheel_with_a_link_or_an_unreadable_listing() {
    let regular = "printf -- '-rw-r--r-- 2.0 unx 1 b- defN fixture.py\\n'";
    assert!(wheel_is_accepted(regular));
    let link = "printf 'lrwxrwxrwx 2.0 unx 1 b- stor fixture\\n'";
    let long = format!("{link}\nfor ((n = 0; n < 20000; n++)); do {regular}; done");
    assert!(
        !wheel_is_accepted(&long),
        "a link early in a long listing was accepted"
    );
    assert!(
        !wheel_is_accepted("return 1"),
        "a listing that could not be read was accepted"
    );
}

#[test]
fn the_staged_interpreter_keeps_the_current_directory_off_the_path_behind_any_option() {
    let dir = scratch("stage-launcher");
    let stage = source(STAGE_SH);
    let launcher = between(&stage, "<<'LAUNCH'\n", "LAUNCH\n");
    let python = dir.join("python/bin/python");
    executable(&python, launcher);
    fs::create_dir_all(dir.join("python/site-packages")).expect("site-packages");
    let pinned = dir.join("pinned");
    executable(
        &pinned,
        "#!/bin/sh\n[ \"$1\" = -V ] && { echo 'Python 3.12.4'; exit 0; }\nprintf '%s\\n' \"$@\"\n",
    );
    let safe_path = |args: &[&str]| {
        let out = Command::new(&python)
            .args(args)
            .env("CONFORMANCE_PYTHON", &pinned)
            .output()
            .expect("the launcher runs");
        assert!(out.status.success(), "{}", text(&out.stderr));
        text(&out.stdout).lines().any(|line| line == "-P")
    };
    assert!(safe_path(&["-c", "pass"]));
    assert!(!safe_path(&["script.py", "-c"]));
    assert!(safe_path(&["-u", "-c", "pass"]), "-u -c");
    assert!(safe_path(&["-W", "ignore", "-m", "pkg"]), "-W ignore -m");
}

const PASSING_SUITE: &str =
    r#"printf '{"suite":"s1","status":"pass","armed":true}' > "$CONFORMANCE_OUT/verdict.json""#;

fn git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(["-c", "user.name=fixture"])
        .args(["-c", "user.email=fixture@example.invalid"])
        .args(["-c", "commit.gpgsign=false"])
        .args(["-c", "core.hooksPath=/dev/null"])
        .args(args)
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE")
        .output()
        .expect("git runs");
    assert!(out.status.success(), "{args:?}: {}", text(&out.stderr));
    text(&out.stdout).trim().to_string()
}

fn commit_all(dir: &Path) -> String {
    git(dir, &["init", "-q"]);
    git(dir, &["add", "-A"]);
    git(dir, &["commit", "-q", "-m", "fixture"]);
    git(dir, &["rev-parse", "HEAD"])
}

/// A committed checkout run.sh judges by itself (it carries no `.busbar-ref`), with one suite, `s1`.
fn judged_checkout(base: &Path, suite: &str) -> PathBuf {
    let repo = base.join("checkout");
    let conformance = repo.join("testing/conformance");
    fs::create_dir_all(&conformance).expect("conformance directory");
    fs::copy(
        script("testing/conformance/run.sh"),
        conformance.join("run.sh"),
    )
    .expect("run.sh");
    fs::write(conformance.join("tools.sh"), "# nothing to provision\n").expect("tools.sh");
    fs::write(conformance.join("suites.tsv"), format!("s1\t{suite}\n")).expect("suites.tsv");
    let contract = repo.join("crates/busbar-contract");
    fs::create_dir_all(&contract).expect("contract directory");
    fs::write(contract.join("Cargo.toml"), "# fixture\n").expect("contract manifest");
    fs::write(repo.join("subject.txt"), "committed\n").expect("subject");
    fs::write(repo.join(".gitignore"), "target/\n").expect("ignore list");
    commit_all(&repo);
    repo
}

fn judged(repo: &Path, body: &str) -> Command {
    let mut command = bash(body, repo);
    command.env("MODERNCI_REPO", "fixture/repo");
    for name in [
        "MODERNCI_COMMIT",
        "MODERNCI_FROM",
        "CI_SERVER_HOST",
        "BUSBAR_CHECKOUT",
        "BUSBAR_ADMISSION_CORE_REVISION",
        "CARGO_TARGET_DIR",
        "CONFORMANCE_CAPABILITIES",
        "CONFORMANCE_TIMEOUT_SECONDS",
    ] {
        command.env_remove(name);
    }
    command
}

const RUN: &str = "exec bash testing/conformance/run.sh";

#[test]
fn a_verdict_that_is_a_pipe_does_not_hold_the_run() {
    let base = scratch("run-pipe-verdict");
    let repo = judged_checkout(&base, r#"mkfifo "$CONFORMANCE_OUT/verdict.json""#);
    // A run still going after the wait is stuck opening the pipe; opening it for writing lets it finish.
    let body = r#"
bash testing/conformance/run.sh >/dev/null 2>&1 &
run=$!
for ((n = 0; n < 150; n++)); do
  kill -0 "$run" 2>/dev/null || break
  sleep 0.2
done
if kill -0 "$run" 2>/dev/null; then
  echo blocked
  sleep 1 9<>target/conformance/s1/verdict.json
fi
wait "$run"
echo "exit $?"
"#;
    let out = judged(&repo, body).output().expect("run.sh runs");
    assert_eq!(text(&out.stdout), "exit 1\n", "{}", text(&out.stderr));
}

#[test]
fn the_receipt_does_not_attest_a_verdict_no_suite_was_judged_for() {
    let base = scratch("run-stray-verdict");
    let suite = format!("{PASSING_SUITE}; echo '{{}}' > target/conformance/verdicts/stray.json");
    let repo = judged_checkout(&base, &suite);
    judged(&repo, RUN).output().expect("run.sh runs");
    let receipt = fs::read_to_string(repo.join("target/conformance/invocation.json"));
    assert!(
        !receipt.unwrap_or_default().contains("stray.json"),
        "a verdict the suite planted is attested beside the judged one"
    );
}

#[test]
fn a_checkout_with_modified_tracked_source_is_not_judged_as_its_commit() {
    let base = scratch("run-modified-checkout");
    let repo = judged_checkout(&base, PASSING_SUITE);
    let clean = judged(&repo, RUN).output().expect("run.sh runs");
    assert!(clean.status.success(), "{}", text(&clean.stderr));
    fs::write(repo.join("subject.txt"), "modified\n").expect("modification");
    let modified = judged(&repo, RUN).output().expect("run.sh runs");
    assert!(
        !modified.status.success(),
        "modified source was stamped with the commit's sha"
    );
}

#[test]
fn a_supplied_host_checkout_with_untracked_build_configuration_is_refused() {
    let base = scratch("run-untracked-host");
    let repo = judged_checkout(&base, PASSING_SUITE);
    fs::write(repo.join(".busbar-ref"), "engine-green\n").expect("reference");
    git(&repo, &["add", "-A"]);
    git(&repo, &["commit", "-q", "-m", "reference"]);
    let host = base.join("host");
    fs::create_dir_all(host.join("scripts")).expect("host scripts");
    fs::write(
        host.join("scripts/ci-product-pins.json"),
        "{\"sdk\": \"engine-green\"}\n",
    )
    .expect("pins");
    let revision = commit_all(&host);
    let run = || {
        judged(&repo, RUN)
            .env("BUSBAR_CHECKOUT", &host)
            .env("BUSBAR_ADMISSION_CORE_REVISION", &revision)
            .output()
            .expect("run.sh runs")
    };
    let clean = run();
    assert!(clean.status.success(), "{}", text(&clean.stderr));
    fs::create_dir_all(host.join(".cargo")).expect("cargo configuration");
    fs::write(host.join(".cargo/config.toml"), "[build]\n").expect("cargo configuration");
    assert!(
        !run().status.success(),
        "a host with an untracked .cargo/config.toml was built as its commit"
    );
}

#[test]
fn the_capability_check_is_held_to_the_suites_time_budget() {
    let base = scratch("run-capability-budget");
    let repo = judged_checkout(&base, PASSING_SUITE);
    let commands = base.join("commands");
    executable(
        &commands.join("cargo"),
        "#!/bin/sh\nsleep 6\necho finished > \"$CARGO_FINISHED\"\n",
    );
    let finished = base.join("finished");
    let path = std::env::var("PATH").unwrap_or_default();
    let out = judged(&repo, RUN)
        .env("PATH", format!("{}:{path}", commands.display()))
        .env("CARGO_FINISHED", &finished)
        .env("CONFORMANCE_CAPABILITIES", "")
        .env("CONFORMANCE_TIMEOUT_SECONDS", "1")
        .output()
        .expect("run.sh runs");
    assert!(
        !finished.exists(),
        "a capability check outlived a one second budget"
    );
    assert!(!out.status.success());
}

const PEER_STUBS: &str = r#"set -euo pipefail
say() { :; }
die() { echo "FAIL: $*"; exit 1; }
curl() { return 0; }
"#;
const EXITED_PEER: &str = "( exit 0 ) &\npeer=$!\nwait \"$peer\"\n";
const LIVE_PEER: &str = "sleep 60 >/dev/null 2>&1 &\npeer=$!\ntrap 'kill \"$peer\"' EXIT\n";

/// Something answered on the port, but the peer this run started has exited: the answer is another process's.
#[test]
fn the_official_control_is_not_ready_when_its_own_peer_has_exited() {
    let dir = scratch("control-peer-exited");
    fs::write(dir.join("control-server.log"), "port in use\n").expect("peer log");
    let conformance = source("testing/mcp-conformance/mcp-conformance.sh");
    let wait = between(
        &conformance,
        "  local started=$SECONDS waited=0\n",
        "  rm -rf \"$dir/control\"\n",
    );
    let ready = |peer: &str| {
        let wait = format!("  local started=$SECONDS waited=0\n{wait}");
        let body = format!(
            "{PEER_STUBS}{peer}server_pid=$peer\nready() {{\n{wait}\n}}\nready\necho ready\n"
        );
        let out = bash(&body, &dir)
            .env("SDK_URL", "http://localhost:1/mcp")
            .env("CONTROL_READY_TIMEOUT", "240")
            .env("dir", &dir)
            .output()
            .expect("the readiness wait runs");
        text(&out.stdout)
    };
    assert_eq!(ready(LIVE_PEER), "ready\n");
    let exited = ready(EXITED_PEER);
    assert!(exited.starts_with("FAIL: "), "{exited}");
}

fn revisions_peer_wait() -> String {
    let revisions = source(REVISIONS_SH);
    let wait = between(&revisions, "& PEER=$!\n", ". testing/mcp-conformance/");
    format!("PEER=$peer R=\"$PWD\" peer_port=1\n{wait}\necho ready\n")
}

#[test]
fn the_revisions_peer_is_not_ready_when_it_has_exited() {
    let dir = scratch("revisions-peer-exited");
    fs::write(dir.join("peer.log"), "port in use\n").expect("peer log");
    let ready = |peer: &str| {
        let body = format!("{PEER_STUBS}{peer}{}", revisions_peer_wait());
        let out = bash(&body, &dir).output().expect("the wait runs");
        text(&out.stdout)
    };
    assert_eq!(ready(LIVE_PEER), "ready\n");
    let exited = ready(EXITED_PEER);
    assert!(exited.starts_with("FAIL: "), "{exited}");
}

#[test]
fn the_wait_for_a_revisions_peer_that_never_answers_ends() {
    let dir = scratch("revisions-peer-silent");
    fs::write(dir.join("peer.log"), "").expect("peer log");
    // Each pause advances the shell's clock by a minute and a half; an hour of them is no deadline.
    let silent = r#"curl() { return 7; }
pauses=0
sleep() {
  SECONDS=$((SECONDS + 90)) pauses=$((pauses + 1))
  [ "$pauses" -lt 40 ] || { echo endless; exit 7; }
}
"#;
    let body = format!("{PEER_STUBS}{LIVE_PEER}{silent}{}", revisions_peer_wait());
    let out = bash(&body, &dir).output().expect("the wait runs");
    let stdout = text(&out.stdout);
    assert!(stdout.starts_with("FAIL: "), "{stdout}");
}

/// mcp-revisions.sh over two revisions, the kit listing a scenario only for the revision `listed`.
fn revisions_run(name: &str, listed: &str) -> Output {
    let dir = scratch(name);
    let revisions = source(REVISIONS_SH);
    let at = revisions
        .find("printf 'revision\\tleg\\tselector")
        .expect("the summary header");
    let stubs = r#"set -euo pipefail
say() { printf '%s\n' "$*"; }
die() { echo "FAIL: $*" >&2; exit 1; }
node() { :; }
mcp_harness() {
  case "$2" in
    list-server) : > "$7"; if [ "$4" = "$LISTED" ]; then echo ping > "$6"; else : > "$6"; fi ;;
    summarize-server) printf '1\t1\t1\t0\t0\t0\n' ;;
  esac
}
R="$PWD" REVISIONS="2026-07-28 2025-11-25" peer_port=1 SUBJECT_URL=http://localhost:2/mcp
"#;
    bash(&format!("{stubs}{}", &revisions[at..]), &dir)
        .env("LISTED", listed)
        .env("MCP_OFFICIAL_CLI", dir.join("kit/dist/index.js"))
        .output()
        .expect("the revisions run")
}

#[test]
fn a_revisions_run_with_no_scenario_in_any_revision_is_red() {
    let some = revisions_run("revisions-some", "2026-07-28");
    assert!(some.status.success(), "{}", text(&some.stderr));
    let none = revisions_run("revisions-none", "-");
    assert!(
        !none.status.success(),
        "nothing was judged, and the run says: {}",
        text(&none.stdout)
    );
}

#[test]
fn a_port_range_gives_the_second_seam_peer_a_port_of_its_own() {
    let boot = source("testing/mcp-conformance/mcp-subject/boot.sh");
    let ports = between(&boot, "subject_free_ports() {", "\n}\n");
    let right = between(
        &boot,
        "    local right_port",
        "    export MCP_SEAM_RIGHT_CONTROL",
    );
    let body = format!(
        "set -euo pipefail\nsubject_free_ports() {{{ports}\n}}\nright() {{\n    local right_port{right}\n  echo \"$right_port\"\n}}\nright\n"
    );
    let out = bash(&body, &root())
        .env("MCP_SUBJECT_PORT_BASE", "20100")
        .output()
        .expect("the port choice runs");
    let right_port: u16 = text(&out.stdout).trim().parse().expect("a port");
    // The base to base + 3 are the boot's own four; base + 4 and base + 5 the reference upstream and its front.
    assert!(
        !(20100..=20105).contains(&right_port),
        "the second seam peer was given {right_port}, a port this boot already uses"
    );
}

#[test]
fn the_output_hook_depends_on_the_sdk_its_source_uses() {
    let manifest = source("testing/mcp-conformance/mcp-subject/output-hook/Cargo.toml");
    assert!(!manifest.contains("busbar-plugin-abi"), "{manifest}");
    assert!(
        manifest.contains("busbar-plugin-sdk = { path = \"../../../crates/busbar-plugin-sdk\""),
        "{manifest}"
    );
}
