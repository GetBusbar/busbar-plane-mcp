#!/usr/bin/env bash
# THE SUBJECT'S COMPOSITION: which busbar package the `mcp` suite builds, with this checkout's plane in it.
#
#   compose.sh <busbar checkout> <this plane's crate dir> <stage dir>
#
# Prints the manifest path of the package to build (`cargo build --manifest-path <it>
# --bin busbar`). The staged manifest carries the candidate patch so nested Cargo
# metadata queries resolve the same graph as the outer build.
#
# The package is busbar's default distribution (dist/default): the root crate (crates/busbar) is core
# with no plugin linked, so it serves no MCP. The checkout is copied to <stage> and is never written.
# The MIN-3 distribution imports the candidate under its own busbar-plane-mcp alias.
# Older distributions use the candidate's package name and a separate declares row.
# Busbar's code, its other rows and its initial lockfile are the pin's.
set -euo pipefail
checkout="${1:?busbar checkout}"; plane="${2:?plane crate dir}"; stage="${3:?stage dir}"
plane="$(cd "$plane" && pwd)"
rm -rf "$stage"; mkdir -p "$stage"
tar -C "$checkout" --exclude=./target --exclude=./dist/default/target --exclude=./.git -cf - . | tar -C "$stage" -xf -
if grep -Eq '^plane-mcp-door[[:space:]]*=[[:space:]]*"min3-images"' "$stage/dist/default/Cargo.toml"; then
  if command -v node >/dev/null 2>&1; then
    node "$(dirname "$0")/compose-native.mjs" "$stage/dist/default" "$plane"
  else
    "${PYTHON:-python3}" -I - "$stage/dist/default" "$plane" "$(dirname "$0")/output-hook" >&2 <<'PY'
import json, os, re, shutil, sys

dist, plane, hook_src = sys.argv[1:4]
manifest = os.path.join(dist, "Cargo.toml")
text = open(manifest).read()
sections = re.split(r"(?m)(?=^\[)", text)

def section(name):
    header = f"[{name}]\n"
    for i, part in enumerate(sections):
        if part.startswith(header):
            return i
    sys.exit(f"missing [{name}] in {manifest}")

def add(name, row):
    i = section(name)
    sections[i] = sections[i].replace("\n", f"\n{row}\n", 1)

deps = section("workspace.dependencies")
candidate = re.compile(r"^(busbar-plane-(?:mcp|tools))\s*=\s*\{[^\n]+$", re.M)
m = candidate.search(sections[deps])
if not m:
    sys.exit("missing native MCP dependency")
alias = m.group(1)
sections[deps] = candidate.sub(
    lambda _: f'{alias} = {{ package = "busbar-plane-tools", path = {json.dumps(plane)} }}',
    sections[deps],
    count=1,
)
entry = section("package.metadata.busbar.linked-entry")
entry_row = re.compile(r"^plane-mcp-door\s*=.*$", re.M)
if not entry_row.search(sections[entry]):
    sys.exit("missing MCP entry")
sections[entry] = entry_row.sub(
    lambda _: f'plane-mcp-door = "{alias.replace("-", "_")}"',
    sections[entry],
    count=1,
)
shutil.copytree(hook_src, os.path.join(dist, "output-hook"), dirs_exist_ok=True)
add("dependencies", 'mcp-output-witness = { path = "output-hook" }')
for name in ("always-on", "linked", "linked-name"):
    add(f"package.metadata.busbar.{name}", 'mcp-output-witness = "mcp-output-witness"')
add("package.metadata.busbar.linked-axes", 'mcp-output-witness = "min3-images"')
open(manifest, "w").write("".join(sections))
PY
  fi
  printf '%s\n' "$stage/dist/default/Cargo.toml"
  exit 0
fi
"${PYTHON:-python3}" -I - "$stage/dist/default/Cargo.toml" "$plane" >&2 <<'PY'
import json, os, re, sys
manifest, plane = sys.argv[1:3]
text = open(manifest).read()
lib = open(os.path.join(plane, "src", "lib.rs")).read()
plane_cargo = open(os.path.join(plane, "Cargo.toml")).read()

def section_body(doc, table):
    sec = re.search(r"^\[" + re.escape(table) + r"\]\s*$(.*?)(?=^\[|\Z)", doc, re.M | re.S)
    return sec.group(1) if sec else None

def extract_str(body, key):
    if not body:
        return None
    m = re.search(r'^' + re.escape(key) + r'[ \t]*=[ \t]*(?:"([^"]*)"|\'([^\']*)\')', body, re.M)
    return (m.group(1) if m.group(1) is not None else m.group(2)) if m else None

pkg_body = section_body(plane_cargo, "package")
package = extract_str(pkg_body, "name")
if not package:
    sys.exit(f"compose: {plane}/Cargo.toml has no [package] name")

linked_body = section_body(text, "package.metadata.busbar.linked")
dependency = extract_str(linked_body, "plane-mcp-door") or package

ws_body = section_body(text, "workspace.dependencies")
source = None
if ws_body:
    dep_m = re.search(r'^' + re.escape(dependency) + r'[ \t]*=[ \t]*(\{[^\n]*\})', ws_body, re.M)
    if dep_m:
        git_m = re.search(r'\bgit[ \t]*=[ \t]*(?:"([^"]*)"|\'([^\']*)\')', dep_m.group(1))
        if git_m:
            source = git_m.group(1) if git_m.group(1) is not None else git_m.group(2)
if not source:
    sys.exit(f"compose: the staged distribution names no git source for {dependency}")

if re.search(r'^\[patch\.(?:"' + re.escape(source) + r'"|\'' + re.escape(source) + r'\')\]', text, re.M):
    sys.exit(f"compose: the staged distribution already patches {source}")

def set_row(table, key, value):
    global text
    sec = re.search(r"^\[" + re.escape(table) + r"\]\s*$(.*?)(?=^\[|\Z)", text, re.M | re.S)
    if not sec:
        sys.exit(f"compose: {manifest} has no [{table}]")
    body = sec.group(1)
    row = re.compile(r'^' + re.escape(key) + r'[ \t]*=[^\n]*$', re.M)
    if not row.search(body):
        sys.exit(f"compose: [{table}] has no `{key}` row")
    new = row.sub(lambda _: f"{key} = {value}", body, count=1)
    text = text[: sec.start(1)] + new + text[sec.end(1):]
    print(f"compose: [{table}] {key} = {value}")

if not re.search(r"^pub mod plane_door\b", lib, re.M):
    set_row("package.metadata.busbar.linked-entry", "plane-mcp-door",
            json.dumps(dependency.replace("-", "_")))
if section_body(text, "package.metadata.busbar.linked-declares") is not None and not re.search(r"^pub (const|static) DECLARES\b", lib, re.M):
    declares = os.path.join(plane, "declares.json")
    if not os.path.isfile(declares):
        sys.exit(f"compose: {declares} is missing")
    if any(c in declares for c in '"\\#\n'):
        sys.exit(f"compose: {declares}: a path busbar's row reader cannot carry")
    # A TOML multi-line basic string: busbar's row reader (linked_gen.rs, not a TOML parser) trims
    # the quotes and emits the rest as the row's Rust expression, `include_str!("<path>")`.
    set_row("package.metadata.busbar.linked-declares", "plane-mcp-door",
            '"""include_str!("' + declares + '")"""')
if dependency != package:
    # A source patch alone cannot satisfy a dependency asking Cargo for another package.
    set_row("workspace.dependencies", dependency,
            f'{{ package = {json.dumps(package)}, path = {json.dumps(plane)} }}')
else:
    text += (f'\n[patch.{json.dumps(source)}]\n'
             f'{package} = {{ path = {json.dumps(plane)} }}\n')
    print(f"compose: patched {source} {package} to {plane}")
open(manifest, "w").write(text)
PY
printf '%s\n' "$stage/dist/default/Cargo.toml"
