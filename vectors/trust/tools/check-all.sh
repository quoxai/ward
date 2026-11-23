#!/bin/sh
# Runs every trust vector check, on any host with node and npm:
#   1. installs tools/xcheck with `npm ci` (lockfile pinned) if a pinned module is missing
#   2. capture-legacy.mjs --check   (legacy vectors, from the vendored sources in tools/legacy-src)
#   3. build-p1-vectors.mjs --check (canon/jcs, keyset, envelope, with the xcheck cross-checks)
#   4. build-chain-vectors.mjs --check (canon/ward-canon-1 and chain, run through the vendored ward-sdk)
#   5. Go verifier tests (verifiers/go, make test) ONLY if `go` is on PATH; otherwise prints
#      "go: SKIPPED (no toolchain on this host)". A skip is never reported as a pass.
# Exits non-zero if any check that ran failed. Every check runs even after an earlier failure.
# Usage (from anywhere): sh vectors/trust/tools/check-all.sh
set -u

TOOLS=$(cd "$(dirname "$0")" && pwd)
REPO_ROOT=$(cd "$TOOLS/../../.." && pwd)
XCHECK="$TOOLS/xcheck"
cd "$REPO_ROOT" || exit 2

failed=""
note() { printf '%s\n' "$*"; }

need_ci=""
for m in canonicalize cbor-x cborg typescript; do
  [ -f "$XCHECK/node_modules/$m/package.json" ] || need_ci=1
done
if [ -n "$need_ci" ]; then
  note "xcheck: installing pinned modules (npm ci --prefix vectors/trust/tools/xcheck)"
  if ! npm ci --prefix "$XCHECK" --no-audit --no-fund; then
    note "xcheck: FAILED (npm ci)"
    exit 1
  fi
else
  note "xcheck: modules present"
fi

note "== legacy: node vectors/trust/tools/capture-legacy.mjs --check"
if node "$TOOLS/capture-legacy.mjs" --check; then
  note "legacy: PASS"
else
  note "legacy: FAIL"; failed="$failed legacy"
fi

note "== p1: node vectors/trust/tools/build-p1-vectors.mjs --check"
if node "$TOOLS/build-p1-vectors.mjs" --check; then
  note "p1: PASS"
else
  note "p1: FAIL"; failed="$failed p1"
fi

note "== chain: node vectors/trust/tools/build-chain-vectors.mjs --check"
if node "$TOOLS/build-chain-vectors.mjs" --check; then
  note "chain: PASS"
else
  note "chain: FAIL"; failed="$failed chain"
fi

if command -v go >/dev/null 2>&1; then
  note "== go: make test in verifiers/go ($(go version))"
  if (cd "$REPO_ROOT/verifiers/go" && make test); then
    note "go: PASS"
  else
    note "go: FAIL"; failed="$failed go"
  fi
else
  note "go: SKIPPED (no toolchain on this host)"
fi

if [ -n "$failed" ]; then
  note "check-all: FAILED:$failed"
  exit 1
fi
note "check-all: OK (every check that ran passed; see any SKIPPED line above)"
