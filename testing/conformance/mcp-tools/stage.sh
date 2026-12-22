#!/usr/bin/env bash
# Controller-only public-tool preparation. Never execute inside the candidate.
#
# Usage: stage.sh --work <scratch> --output <bundle>
# Run with Node 22.x (any 22 line) on PATH. --output must be outside the
# candidate checkout, and --work outside it or under its target/. Network access
# downloads only the locked public SDK/npm/PyPI inputs. The output is a Linux x86_64/Python 3.12 bundle,
# independent of builder platform.
set -euo pipefail

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
REPO=$(cd "$HERE/../../.." && pwd -P)
LOCK="$HERE/sources.lock.json"

die() { echo "stage.sh: $*" >&2; exit 1; }

sha() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1
  else shasum -a 256 "$1" | cut -d' ' -f1; fi
}

# Absolute path, resolving symlinks in the existing prefix (path may not exist).
# A `..` in the missing part is refused: it would name a directory other than the one checked.
abspath() {
  local p=$1 rest=""
  case "$p" in /*) ;; *) p="$PWD/$p" ;; esac
  while [ ! -e "$p" ]; do
    case "$(basename "$p")" in ..) die "path may not contain .. below a missing directory" ;; esac
    rest="/$(basename "$p")$rest"; p=$(dirname "$p")
  done
  echo "$(cd "$p" && pwd -P)$rest"
}

# fetch <lock-key-json-path> <destination>
fetch() {
  local uri want dest=$2
  uri=$(jq -r "$1.uri" "$LOCK"); want=$(jq -r "$1.sha256" "$LOCK")
  if [ ! -e "$dest" ]; then
    curl -fsSL --proto '=https' -o "$dest.part" "$uri"
    mv "$dest.part" "$dest"
  fi
  [ "$(sha "$dest")" = "$want" ] || die "public source checksum mismatch: $(basename "$dest")"
  provenance+=("$(jq -c "$1 | {uri, sha256}" "$LOCK")")
}

# Normalise modes: executable files 0755, other files 0644, directories 0755.
normalise_modes() {
  find "$1" -type d -exec chmod 755 {} +
  find "$1" -type f -perm -u+x -exec chmod 755 {} +
  find "$1" -type f ! -perm -u+x -exec chmod 644 {} +
}

WORK_ARG="" OUTPUT_ARG=""
while [ $# -gt 0 ]; do
  case "$1" in
    --work) WORK_ARG=${2:?--work needs a value}; shift 2 ;;
    --output) OUTPUT_ARG=${2:?--output needs a value}; shift 2 ;;
    *) die "usage: stage.sh --work <scratch> --output <bundle>" ;;
  esac
done
[ -n "$WORK_ARG" ] && [ -n "$OUTPUT_ARG" ] || die "usage: stage.sh --work <scratch> --output <bundle>"
work=$(abspath "$WORK_ARG"); output=$(abspath "$OUTPUT_ARG")
for p in "$work" "$output"; do
  case "$p/" in
    "$REPO"/target/*) [ "$p" = "$work" ] || die "public tool staging must be outside the candidate checkout" ;;
    "$REPO"/*) die "public tool staging must be outside the candidate checkout" ;;
  esac
done
[ ! -e "$output" ] || die "output already exists; use a new output directory"
case "$(node --version)" in v22.*) ;; *) die "stage with Node 22.x" ;; esac

mkdir -p "$work"
provenance=()
fetch .conformance "$work/conformance.tar.gz"
# The report names this archive; pnpm installs the kit by the lockfile's integrity. Both must be one package.
integrity=$(node -e 'const { createHash } = require("node:crypto");
console.log("sha512-" + createHash("sha512").update(require("node:fs").readFileSync(process.argv[1])).digest("base64"));' \
  "$work/conformance.tar.gz")
locked=$(awk '/^  .@modelcontextprotocol\/conformance@/ { hit = 1; next }
  hit { if (match($0, /sha512-[A-Za-z0-9+\/=]+/)) print substr($0, RSTART, RLENGTH); exit }' "$HERE/pnpm-lock.yaml")
[ "$integrity" = "$locked" ] || die "the conformance kit archive is not the package pnpm-lock.yaml installs"
for name in pnpm sdk; do
  archive="$work/$name.tar.gz"
  fetch ".$name" "$archive"
  dest="$work/$name"
  [ ! -e "$dest" ] || find "$dest" -delete
  mkdir "$dest"
  # Both upstream archives have one top-level directory. Reject links, absolute
  # paths and traversal before extracting with that directory stripped.
  while IFS= read -r line; do
    case "${line:0:1}" in -|d) ;; *) die "unsupported public archive entry" ;; esac
  done < <(tar -tvzf "$archive")
  while IFS= read -r name_entry; do
    case "$name_entry" in /*|..|../*|*/..|*/../*) die "unsupported public archive entry" ;; esac
  done < <(tar -tzf "$archive")
  tar -xzf "$archive" -C "$dest" --strip-components=1 --no-same-owner
  normalise_modes "$dest"
done

pnpm=(node "$work/pnpm/bin/pnpm.cjs")
[ "$("${pnpm[@]}" --version)" = "10.26.1" ] || die "incorrect pinned pnpm"
# A reused scratch directory is not trusted: no link planted there is written through, and no package an
# earlier run left in the store is installed.
rm -f "$work/empty.npmrc" "$work/empty-global.npmrc"
rm -rf "$work/store"
: > "$work/empty.npmrc"; : > "$work/empty-global.npmrc"
# No user npm credentials/configuration are read by this public-only build.
export CI=true COREPACK_ENABLE_NETWORK=0
export NPM_CONFIG_USERCONFIG="$work/empty.npmrc" NPM_CONFIG_GLOBALCONFIG="$work/empty-global.npmrc"
install=(install --frozen-lockfile --ignore-scripts --store-dir "$work/store")
(cd "$work/sdk" && "${pnpm[@]}" "${install[@]}")
(cd "$work/sdk" && "${pnpm[@]}" --filter "@modelcontextprotocol/test-conformance..." run build)

mkdir -p "$output"
build=$(cat <<'JS'
const path = require('node:path');
const root = process.argv[1];
const tsx = require.resolve('tsx', {paths:[root]});
const esbuild = require(require.resolve('esbuild', {paths:[tsx]}));
esbuild.buildSync({entryPoints:[path.join(root,'test/conformance/src/everythingServer.ts')],
  outfile:process.argv[2], bundle:true, platform:'node', target:'node22', format:'cjs'});
JS
)
node -e "$build" "$work/sdk" "$output/everythingServer.cjs"
# The SDK's own reference client, the kit's client-mode control (the kit's `sdk` runner runs the same
# file). It ends in a top-level await, so it is bundled as an ES module; its CommonJS dependencies
# get a require of their own.
client=$(cat <<'JS'
const path = require('node:path');
const root = process.argv[1];
const tsx = require.resolve('tsx', {paths:[root]});
const esbuild = require(require.resolve('esbuild', {paths:[tsx]}));
esbuild.buildSync({entryPoints:[path.join(root,'test/conformance/src/everythingClient.ts')],
  outfile:process.argv[2], bundle:true, platform:'node', target:'node22', format:'esm',
  banner:{js:"import { createRequire as __busbarCreateRequire } from 'node:module'; const require = __busbarCreateRequire(import.meta.url);"}});
JS
)
node -e "$client" "$work/sdk" "$output/everythingClient.mjs"

suite="$work/official-suite"
[ ! -e "$suite" ] || find "$suite" -delete
mkdir "$suite"
cp "$HERE/package.json" "$HERE/pnpm-lock.yaml" "$suite/"
(cd "$suite" && "${pnpm[@]}" "${install[@]}" --node-linker=hoisted)
# Hoisted npm packages contain no workspace links. Dereference npm bin links
# only while copying; the resulting controller input contains regular files.
cp -RL "$suite" "$output/official-suite"
kit_version=$(jq -er .version "$output/official-suite/node_modules/@modelcontextprotocol/conformance/package.json")

site="$output/python/site-packages"
mkdir -p "$site" "$work/wheels"
count=$(jq '.python_wheels | length' "$LOCK")
for ((i = 0; i < count; i++)); do
  filename=$(jq -r ".python_wheels[$i].filename" "$LOCK")
  wheel="$work/wheels/$filename"
  fetch ".python_wheels[$i]" "$wheel"
  while IFS= read -r entry; do
    case "$entry" in /*|..|../*|*/..|*/../*) die "unsupported wheel entry" ;; esac
    case "/$entry/" in */*.data/*) die "wheel requires an unsupported installation relocation" ;; esac
  done < <(unzip -Z1 "$wheel")
  # Read whole before it is searched: a listing cut short, or one that failed, must not read as link-free.
  listing=$(unzip -Z "$wheel") || die "cannot list $wheel"
  if grep -q '^l' <<<"$listing"; then die "unsupported wheel entry"; fi
  unzip -q -o "$wheel" -d "$site"
done
normalise_modes "$site"
find "$site" -type f -exec chmod 644 {} +

mkdir "$output/python/bin"
# The closure's interpreter entry: the gate's pinned interpreter run directly on the unpacked
# site-packages (no pip, no venv install, no launcher script of ours).
cat > "$output/python/bin/python" <<'LAUNCH'
#!/bin/sh
# As -I, except that PYTHONPATH names the frozen closure: no PYTHON* setting from the caller, no user
# site (-s), no bytecode (-B), and no current directory on the path outside script mode (-P). The mode is
# the first of -c, -m, - or a script name, behind any other options and the values they take.
py="${CONFORMANCE_PYTHON:?the gate supplies the pinned interpreter}"
case "$("$py" -V 2>&1)" in "Python 3.12."*) ;; *) echo "frozen MCP control requires Python 3.12" >&2; exit 1 ;; esac
[ "${1:-}" = -I ] && shift
[ "$#" -gt 0 ] || { echo "frozen control launcher requires a script, -c, -m, or -" >&2; exit 1; }
for name in $(env | sed -n 's/^\(PYTHON[A-Za-z0-9_]*\)=.*/\1/p'); do unset "$name"; done
PYTHONPATH="$(cd "$(dirname "$0")/../site-packages" && pwd -P)" || exit 1
export PYTHONPATH
isolate=-P skip=
for arg in "$@"; do
  if [ -n "$skip" ]; then skip=; continue; fi
  case "$arg" in
    --check-hash-based-pycs|-W|-X) skip=1 ;;
    --*|-W*|-X*) ;;
    -|-*c*|-*m*) break ;;
    -*W|-*X) skip=1 ;;
    -*) ;;
    *) isolate=; break ;;
  esac
done
exec "$py" -s -B $isolate "$@"
LAUNCH
chmod 755 "$output/python/bin/python"

jq -n --slurpfile l "$LOCK" --arg conformance "$kit_version" '$l[0] as $k | {schema: $k.schema, platform: $k.platform,
  python: $k.python, node: $k.node, pnpm: $k.pnpm.version, sdk: $k.sdk.revision,
  conformance: $conformance, mcp: "2.2.0"}' > "$output/identity.json"
cp "$LOCK" "$output/sources.lock.json"
cp "$work/sdk/pnpm-lock.yaml" "$output/sdk-pnpm-lock.yaml"
cp "$work/sdk/LICENSE" "$output/sdk-LICENSE"

[ -z "$(find "$output" ! -type f ! -type d -print -quit)" ] \
  || die "bundle contains a non-regular or multiply linked file"
[ -z "$(find "$output" -type f -links +1 -print -quit)" ] \
  || die "bundle contains a non-regular or multiply linked file"
normalise_modes "$output"
rows="$work/files.tsv"; : > "$rows"
while IFS= read -r f; do
  exe=false; [ -x "$f" ] && exe=true
  printf '%s\t%s\t%s\n' "${f#"$output"/}" "$(sha "$f")" "$exe" >> "$rows"
done < <(find "$output" -type f | LC_ALL=C sort)

manifest="$output.manifest.json"
{ printf '%s\n' "${provenance[@]}" | jq -s '.' > "$work/provenance.json"; }
jq -nS --arg path "$output" --slurpfile prov "$work/provenance.json" --rawfile rows "$rows" '
  {schema: "busbar.native-conformance-inputs/1", bundles: {"mcp-tools": {
    path: $path, provenance: $prov[0],
    files: ($rows | split("\n") | map(select(length > 0) | split("\t")
      | {key: .[0], value: {sha256: .[1], executable: (.[2] == "true")}}) | from_entries)}}}' > "$manifest"
echo "$manifest"
