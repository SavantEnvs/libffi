#!/usr/bin/env bash
#
# mayhem/test.sh — RUN libffi's own testsuite programs (every testsuite/ program that
# upstream `make check` runs on x86-64: libffi.call, closures, complex, vector, go, threads
# and bhaible per DGTEST, listed in mayhem/upstream_tests.list), which mayhem/build.sh
# compiled against a normal-flags libffi into build_test/tests/. Each program checks
# results with CHECK()/abort() on a wrong value; a test passes only if it
# exits 0 AND prints the completion marker that mayhem/test_marker.c emits from atexit,
# so a program neutered before main() runs counts as failed. Emits a CTRF report.
set -uo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${SRC:=/mayhem}"
cd "$SRC"

emit_ctrf() {
  local tool="$1" passed="$2" failed="$3" skipped="${4:-0}" pending="${5:-0}" other="${6:-0}"
  local tests=$(( passed + failed + skipped + pending + other ))
  cat > "${CTRF_REPORT:-$SRC/ctrf-report.json}" <<JSON
{
  "results": {
    "tool": { "name": "$tool" },
    "summary": {
      "tests": $tests,
      "passed": $passed,
      "failed": $failed,
      "pending": $pending,
      "skipped": $skipped,
      "other": $other
    }
  }
}
JSON
  printf 'CTRF {"results":{"tool":{"name":"%s"},"summary":{"tests":%d,"passed":%d,"failed":%d,"pending":%d,"skipped":%d,"other":%d}}}\n' \
    "$tool" "$tests" "$passed" "$failed" "$pending" "$skipped" "$other"
  [ "$failed" -eq 0 ]
}

dir="$SRC/build_test/tests"
if [ ! -s "$dir/list" ]; then
  echo "build_test/tests/list missing — run mayhem/build.sh first" >&2
  emit_ctrf "libffi-testsuite" 0 1
  exit 1
fi

passed=0; failed=0
work="$(mktemp -d "${TMPDIR:-/tmp}/libffi-test.XXXXXX")"
while read -r name; do
  [ -n "$name" ] || continue
  if [ ! -x "$dir/$name" ]; then
    echo "FAIL $name (not built)"; failed=$((failed + 1)); continue
  fi
  out="$( cd "$work" && timeout 60 "$dir/$name" 2>&1 )"; rc=$?
  if [ "$rc" -eq 0 ] && printf '%s\n' "$out" | grep -qx 'LIBFFI_TEST_COMPLETED'; then
    passed=$((passed + 1))
  else
    echo "FAIL $name (exit $rc)"; printf '%s\n' "$out" | tail -5
    failed=$((failed + 1))
  fi
done < "$dir/list"
rm -rf "$work"
echo "libffi testsuite: $passed passed, $failed failed"
emit_ctrf "libffi-testsuite" "$passed" "$failed"
