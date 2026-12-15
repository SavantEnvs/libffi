/* Go closures: ffi_prep_go_closure + ffi_call_go (x86/ffi64.c and the
 * unix64.S ffi_go_closure_unix64 static-chain entry). The go closure's
 * trampoline is called with the closure in the static-chain register; the
 * handler checks its arguments and the caller checks the return value. */
#include "ffi_fuzz_common.h"

#if FFI_GO_CLOSURES
static fz_sig_t *g_sig; /* reset per input */
static void fz_go_handler(ffi_cif *cif, void *ret, void **args, void *closure) {
  (void)cif;
  (void)closure;
  fz_check_args(g_sig, args);
  fz_write_ret(g_sig, ret);
  g_sig->checked = 1;
}
#endif

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  fz_t fz;
  fz_sig_t s;
  fz_init(&fz, data, size);
  fz_decode_sig(&fz, &s, FZ_T_LONGDOUBLE | FZ_T_COMPLEX | FZ_T_INT128);
#if FFI_GO_CLOSURES
  if (ffi_prep_cif(&s.cif, FFI_DEFAULT_ABI, s.nargs, s.rtype, s.atypes) == FFI_OK &&
      fz_fill_args(&fz, &s)) {
    ffi_go_closure gc;
    if (ffi_prep_go_closure(&gc, &s.cif, fz_go_handler) == FFI_OK) {
      uint8_t *rv = fz_rvalue(&fz, &s);
      if (rv) {
        g_sig = &s;
        s.checked = 0;
        ffi_call_go(&s.cif, FFI_FN(gc.tramp), rv, s.avalues, &gc);
        fz_check_ret(&s, rv);
        g_sig = NULL;
      }
    }
  }
#endif
  fz_free_all(&fz);
  return 0;
}
