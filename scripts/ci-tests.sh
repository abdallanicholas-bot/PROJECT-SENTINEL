#!/usr/bin/env bash
# Runs every Rust test and repeats what failed as a note on the run, which can be read without signing in.
set -o pipefail
log="${RUNNER_TEMP:-/tmp}/tests.log"
cargo test --workspace --no-fail-fast 2>&1 | tee "$log"
code=$?
note() { sed -e 's/%/%25/g' | awk -v ORS='%0A' 1; }
echo "::notice title=Tests::$(grep -E '^test result|Running' "$log" | note)"
if [ $code -ne 0 ]; then
  echo "::error title=Failed::$(grep -E -A14 "^error|panicked at|^failures:" "$log" | head -c 30000 | note)"
fi
exit $code
