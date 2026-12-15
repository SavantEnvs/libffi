/* FFI_WIN64 (= FFI_EFI64) and FFI_GNUW64 on x86-64 Linux: x86/ffiw64.c
 * ffi_prep_cif_machdep_efi64 / ffi_call_efi64 / ffi_closure_win64_inner and
 * win64.S. A closure prepared on the same cif is called through ffi_call, so
 * both directions are checked. Long double and complex are left out: their
 * Win64 layouts differ from the SysV C types the checker compares with. */
#include "ffi_fuzz_common.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  fz_t fz;
  fz_sig_t s;
  fz_init(&fz, data, size);
#if defined(__x86_64__) && !defined(_WIN32)
  ffi_abi abi = (fz_u8(&fz) & 1) ? FFI_GNUW64 : FFI_WIN64;
#else
  ffi_abi abi = FFI_DEFAULT_ABI;
#endif
  fz_decode_sig(&fz, &s, FZ_T_INT128);
  if (ffi_prep_cif(&s.cif, abi, s.nargs, s.rtype, s.atypes) == FFI_OK &&
      fz_fill_args(&fz, &s))
    fz_closure_roundtrip(&fz, &s);
  fz_free_all(&fz);
  return 0;
}
