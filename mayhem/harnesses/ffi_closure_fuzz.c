/* ffi_closure_alloc + ffi_prep_closure_loc invoked through ffi_call (round
 * trip): closures.c / tramp.c allocator, ffi64.c ffi_closure_unix64_inner and
 * the unix64.S closure entry, plus the call path. The handler checks every
 * argument it receives against what the caller passed and returns an
 * input-chosen value that the caller checks in turn. */
#include "ffi_fuzz_common.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  fz_t fz;
  fz_sig_t s;
  fz_init(&fz, data, size);
  fz_decode_sig(&fz, &s, FZ_T_LONGDOUBLE | FZ_T_COMPLEX | FZ_T_INT128);
  if (ffi_prep_cif(&s.cif, FFI_DEFAULT_ABI, s.nargs, s.rtype, s.atypes) == FFI_OK &&
      fz_fill_args(&fz, &s))
    fz_closure_roundtrip(&fz, &s);
  fz_free_all(&fz);
  return 0;
}
