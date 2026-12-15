/* ffi_get_struct_offsets with an input-chosen ABI (prep_cif.c
 * initialize_aggregate: size/alignment/offset arithmetic for nested
 * aggregates, ABI validation). Offsets are written to a heap array of exactly
 * nfields entries; the result must be monotonic and inside the struct. */
#include "ffi_fuzz_common.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  fz_t fz;
  fz_init(&fz, data, size);
  ffi_abi abi = (ffi_abi)(fz_u8(&fz) % (FFI_LAST_ABI + 1));
  unsigned nf = 1 + fz_u8(&fz) % 64;
  ffi_type st;
  ffi_type **el = fz_alloc(&fz, sizeof(ffi_type *) * (nf + 1));
  size_t *offs = fz_alloc(&fz, sizeof(size_t) * nf);
  if (el && offs) {
    for (unsigned i = 0; i < nf; i++)
      el[i] = fz_type(&fz, 1, FZ_T_LONGDOUBLE | FZ_T_COMPLEX | FZ_T_INT128);
    el[nf] = NULL;
    st.size = 0;
    st.alignment = 0;
    st.type = FFI_TYPE_STRUCT;
    st.elements = el;
    if (ffi_get_struct_offsets(abi, &st, offs) == FFI_OK) {
      for (unsigned i = 0; i < nf; i++) {
        if (offs[i] + el[i]->size > st.size) fz_fail("offset past end", i);
        if (i && offs[i] < offs[i - 1] + el[i - 1]->size) fz_fail("overlapping offset", i);
        if (el[i]->alignment && offs[i] % el[i]->alignment) fz_fail("misaligned offset", i);
      }
      ffi_cif cif;
      ffi_type *args[1] = {&st};
      (void)ffi_prep_cif(&cif, abi, 1, &st, args);
    }
  }
  fz_free_all(&fz);
  return 0;
}
