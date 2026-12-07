#!/usr/bin/env bash
# Local cross-language matrix: every implementation seals fresh envelopes, then every
# implementation opens all of them. Builds run one after another (no parallel installs).
#   interop/run.sh [dir]
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DIR="${1:-$(mktemp -d)}"
mkdir -p "$DIR"
DIR="$(cd "$DIR" && pwd)"
PY="${PYTHON:-$ROOT/python/.venv/bin/python}"

(cd "$ROOT/ts" && npm run -s build)
(cd "$ROOT/rust" && cargo build -q --example interop)
(cd "$ROOT/java" && mvn -q -DskipTests test-compile dependency:build-classpath -Dmdep.outputFile=target/cp.txt -Dmdep.includeScope=test)
JCP="$ROOT/java/target/classes:$ROOT/java/target/test-classes:$(cat "$ROOT/java/target/cp.txt")"

seal_open() {
  local verb="$1"
  (cd "$ROOT/ts" && node scripts/interop.mjs "$verb" "$DIR")
  (cd "$ROOT/rust" && cargo run -q --example interop -- "$verb" "$DIR")
  (cd "$ROOT/python" && "$PY" tests/interop.py "$verb" "$DIR")
  (cd "$ROOT/java" && java -cp "$JCP" io.github.mithril_lang.pqc.Interop "$verb" "$DIR")
}
seal_open seal
seal_open open
echo "interop matrix OK ($DIR)"
