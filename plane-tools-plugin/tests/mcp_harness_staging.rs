// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Focused regressions for the confined MCP harness and its candidate composition (was
//! `testing/conformance/test_mcp_staging.py`): the subject build (`mcp-subject/build.sh`), the
//! composition of busbar's default distribution with this plane (`mcp-subject/compose.sh`) and the
//! writable harness copy beside the evidence (`testing/conformance/mcp-workdir.sh`). The scripts run
//! as the conformance suite runs them (bash, with a stand-in `cargo` on PATH).
#![cfg(unix)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const SOURCE: &str = "https://github.com/GetBusbar/busbar-plane-mcp";

/// Records its arguments (one per line) and `CARGO_PROFILE_DEV_DEBUG`, writes progress to stderr and,
/// when asked, the artifact and its compiler-artifact message, then exits as asked.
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

/// A fresh scratch directory, canonical so the scripts' `pwd` spells it the same way.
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

/// The MIN-3 distribution as busbar's dist/default carries it: the candidate under its own alias.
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

/// An older distribution: the candidate's package name, and a separate declares row.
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
    for (case, first_usage) in [
        ("http-failure", "return 22"),
        ("missing-spend", r#"printf '{"id":"k1","requests":0}\n'"#),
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
            stdout.contains("FAIL\t"),
            "case {case}: expected FAIL verdict line, got stdout={stdout:?} stderr={stderr:?}"
        );
    }
}

#[test]
fn mcp_sh_runs_wire_baseline_in_gate_mode_when_pin_or_partial_capture_inputs_exist() {
    let mcp = fs::read_to_string(script("testing/conformance/mcp.sh")).expect("read mcp.sh");
    assert!(
        mcp.contains("original.pin.json")
            && mcp.contains("MCP_WIRE_CANDIDATE:-")
            && mcp.contains("MCP_WIRE_ORIGINAL_EVIDENCE:-")
            && mcp.contains("MCP_WIRE_CANDIDATE_EVIDENCE:-"),
        "gate-mode wire-baseline check must arm whenever original.pin.json or any MCP_WIRE_* input is present"
    );
}
