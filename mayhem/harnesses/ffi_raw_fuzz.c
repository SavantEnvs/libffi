/* Raw API: ffi_raw_size / ffi_ptrarray_to_raw / ffi_raw_to_ptrarray /
 * ffi_raw_call / ffi_prep_raw_closure_loc (src/raw_api.c). Arguments are
 * packed into an ffi_raw array, unpacked again and compared, then a raw
 * closure is called through ffi_raw_call and checks what it receives. */
#include "ffi_fuzz_common.h"

#if !FFI_NO_RAW_API
static void fz_raw_handler(ffi_cif *cif, void *ret, ffi_raw *raw, void *user) {
  fz_sig_t *s = user;
  void *args[FZ_MAX_ARGS + 1];
  ffi_raw_to_ptrarray(cif, raw, args);
  fz_check_args(s, args);
  fz_write_ret(s, ret);
  s->checked = 1;
}
#endif

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  fz_t fz;
  fz_sig_t s;
  fz_init(&fz, data, size);
  fz_decode_sig(&fz, &s, FZ_T_LONGDOUBLE | FZ_T_COMPLEX | FZ_T_INT128);
#if !FFI_NO_RAW_API
  if (ffi_prep_cif(&s.cif, FFI_DEFAULT_ABI, s.nargs, s.rtype, s.atypes) == FFI_OK &&
      fz_fill_args(&fz, &s)) {
    size_t rsz = ffi_raw_size(&s.cif);
    ffi_raw *raw = fz_alloc(&fz, rsz);
    if (raw) {
      void *back[FZ_MAX_ARGS + 1];
      ffi_ptrarray_to_raw(&s.cif, s.avalues, raw);
      ffi_raw_to_ptrarray(&s.cif, raw, back);
      fz_check_args(&s, back);
      void *code = NULL;
      ffi_raw_closure *cl = ffi_closure_alloc(sizeof(ffi_raw_closure), &code);
      if (cl) {
        if (ffi_prep_raw_closure_loc(cl, &s.cif, fz_raw_handler, &s, code) == FFI_OK) {
          uint8_t *rv = fz_rvalue(&fz, &s);
          if (rv) {
            s.checked = 0;
            ffi_raw_call(&s.cif, FFI_FN(code), rv, raw);
            fz_check_ret(&s, rv);
          }
        }
        ffi_closure_free(cl);
      }
    }
  }
#endif
  fz_free_all(&fz);
  return 0;
}
