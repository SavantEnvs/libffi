/* ffi_prep_cif_var (fixed/variadic split, promotion checks -> FFI_BAD_ARGTYPE)
 * then a closure round trip on the variadic cif: prep_cif.c ffi_prep_cif_var,
 * ffi64.c ffi_prep_cif_machdep_var and the variadic SSE-count path. */
#include "ffi_fuzz_common.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  fz_t fz;
  fz_sig_t s;
  fz_init(&fz, data, size);
  unsigned nfixed = fz_u8(&fz);
  fz_decode_sig(&fz, &s, FZ_T_LONGDOUBLE | FZ_T_COMPLEX | FZ_T_INT128);
  /* libffi's contract: a variadic cif has at least one fixed argument
   * (FFI_ASSERT((!isvariadic) || (nfixedargs >= 1)), src/prep_cif.c). */
  if (s.nargs == 0) {
    fz_free_all(&fz);
    return -1;
  }
  nfixed = 1 + nfixed % s.nargs;
  if (ffi_prep_cif_var(&s.cif, FFI_DEFAULT_ABI, nfixed, s.nargs, s.rtype, s.atypes) == FFI_OK &&
      fz_fill_args(&fz, &s))
    fz_closure_roundtrip(&fz, &s);
  fz_free_all(&fz);
  return 0;
}
