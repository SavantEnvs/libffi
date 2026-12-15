/* ffi_prep_cif + ffi_call (FFI_UNIX64 / default ABI) with an input-built type
 * tree: prep_cif.c initialize_aggregate/ffi_prep_cif_core, x86/ffi64.c
 * classify_argument/ffi_prep_cif_machdep/ffi_call_int, unix64.S. Each argument
 * is a heap object of exactly type->size so ASan flags any over-read. */
#include "ffi_fuzz_common.h"

static void fz_noop(void) {}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  fz_t fz;
  fz_sig_t s;
  fz_init(&fz, data, size);
  fz_decode_sig(&fz, &s, FZ_T_LONGDOUBLE | FZ_T_COMPLEX | FZ_T_INT128);
  if (ffi_prep_cif(&s.cif, FFI_DEFAULT_ABI, s.nargs, s.rtype, s.atypes) == FFI_OK &&
      fz_fill_args(&fz, &s)) {
    uint8_t *rv = fz_rvalue(&fz, &s);
    if (rv) ffi_call(&s.cif, FFI_FN(fz_noop), rv, s.avalues);
  }
  fz_free_all(&fz);
  return 0;
}
