#!/usr/bin/env bash
#
# mayhem/build.sh — build libffi (sanitized + SanCov) and its fuzz harnesses, plus
# a normal-flags libffi and the upstream testsuite programs that mayhem/test.sh runs.
# Runs in /mayhem as `mayhem`; re-runnable and offline (autotools come from the base).
set -euo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
: "${SRC:=/mayhem}"
export SANITIZER_FLAGS DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

cd "$SRC"

# Upstream's git tree has no configure; generate it (outputs are gitignored upstream).
{ [ -x configure ] && [ -f Makefile.in ] && [ -f install-sh ] && [ -f compile ]; } || ./autogen.sh

# Coverage instrumentation for the library itself, when the fuzzing engine is libFuzzer.
SANCOV_FLAGS=""
case "$LIB_FUZZING_ENGINE" in *-fsanitize=fuzzer*) SANCOV_FLAGS="-fsanitize=fuzzer-no-link" ;; esac

CONF_ARGS=(--disable-shared --enable-static --disable-docs --disable-multi-os-directory)

# 1) Sanitized libffi, out of tree in build_fuzz/ (build_*/ is gitignored upstream).
#    --enable-debug defines FFI_DEBUG, so libffi's own FFI_ASSERT/FFI_ASSERT_VALID_TYPE
#    invariant checks stay live (they abort) in the fuzzed code. The oracle build below
#    keeps the normal configuration.
mkdir -p build_fuzz
( cd build_fuzz
  [ -f config.status ] || ../configure "${CONF_ARGS[@]}" --enable-debug CC="$CC" \
      CFLAGS="-O1 $SANITIZER_FLAGS $SANCOV_FLAGS $DEBUG_FLAGS" \
      CCASFLAGS="$DEBUG_FLAGS"
  make -j"$MAYHEM_JOBS" libffi.la )
FUZZ_INC="-I$SRC/build_fuzz/include"
FUZZ_LIB="$SRC/build_fuzz/.libs/libffi.a"

# 2) Harnesses: libFuzzer binary + standalone reproducer each.
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$SRC/mayhem/lsan_off.c" -o "$SRC/build_fuzz/lsan_off.o"
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$SRC/build_fuzz/standalone_main.o"
for h in ffi_call_fuzz ffi_closure_fuzz ffi_var_fuzz ffi_win64_fuzz ffi_raw_fuzz \
         ffi_struct_offsets_fuzz ffi_go_closure_fuzz; do
  $CC $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE $FUZZ_INC \
      "$SRC/mayhem/harnesses/$h.c" "$SRC/build_fuzz/lsan_off.o" "$FUZZ_LIB" -lm -o "$SRC/$h"
  $CC $SANITIZER_FLAGS $DEBUG_FLAGS $FUZZ_INC \
      "$SRC/mayhem/harnesses/$h.c" "$SRC/build_fuzz/standalone_main.o" "$SRC/build_fuzz/lsan_off.o" \
      "$FUZZ_LIB" -lm -o "$SRC/$h-standalone"
done

# 3) Normal-flags libffi + the upstream testsuite programs that `make check` runs on
#    x86-64 (libffi.call, closures incl. the C++ unwindtests, complex, vector, go,
#    threads, and bhaible's test-call/test-callback once per -DDGTEST=N as bhaible.exp
#    does), listed in mayhem/upstream_tests.list as "<source> [extra cflags]".
#    Built in build_test/ for mayhem/test.sh. Each is linked with mayhem/test_marker.c.
mkdir -p build_test/tests
( cd build_test
  [ -f config.status ] || env -u CFLAGS -u LDFLAGS ../configure "${CONF_ARGS[@]}" CC="$CC" \
      CFLAGS="-O2 -g $COVERAGE_FLAGS" LDFLAGS="$COVERAGE_FLAGS"
  make -j"$MAYHEM_JOBS" libffi.la )
$CC -O2 -c "$SRC/mayhem/test_marker.c" -o "$SRC/build_test/test_marker.o"
: > "$SRC/build_test/tests/list"
while read -r t extra; do
  [ -n "$t" ] || continue
  name="$(basename "$(dirname "$t")")__$(basename "${t%.*}")"
  case "$extra" in -DDGTEST=*) name="${name}_${extra#-DDGTEST=}" ;; esac
  case "$t" in *.cc) cc="$CXX" ;; *) cc="$CC" ;; esac
  $cc -O2 -g $COVERAGE_FLAGS -w $extra -I"$SRC/build_test/include" -I"$SRC/build_test" -I"$SRC/include" \
      -I"$SRC/$(dirname "$t")" "$SRC/$t" "$SRC/build_test/test_marker.o" \
      "$SRC/build_test/.libs/libffi.a" -lm -lpthread $COVERAGE_FLAGS -o "$SRC/build_test/tests/$name"
  echo "$name" >> "$SRC/build_test/tests/list"
done < "$SRC/mayhem/upstream_tests.list"
echo "built $(wc -l < "$SRC/build_test/tests/list") testsuite programs"
