/* Shared structure-aware decoder for the libffi fuzz harnesses.
 *
 * libffi has no byte parser: untrusted input reaches it as API-level data that
 * language runtimes (Python ctypes, Ruby FFI, JNA, ...) build from user code:
 * ffi_type trees (nested structs, complex, long double, int128), ABI choice,
 * fixed/variadic argument counts and argument bytes. These helpers decode the
 * fuzzer's bytes into exactly that: a valid ffi_type tree per libffi's
 * contract (doc/libffi.texi "Structures": size=0, alignment=0, NULL-terminated
 * non-empty elements; built-in ffi_type_* are never modified) plus values.
 *
 * Each harness includes this header and drives one public API family. Every
 * allocation is per-input and freed at the end of the input; nothing persists
 * across iterations.
 */
#ifndef FFI_FUZZ_COMMON_H
#define FFI_FUZZ_COMMON_H

#include <ffi.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>

#define FZ_MAX_ARGS 16
#define FZ_MAX_DEPTH 4
#define FZ_MAX_FIELDS 8
#define FZ_MAX_ALLOCS 1024

typedef struct {
  const uint8_t *data;
  size_t size;
  size_t pos;
  void *allocs[FZ_MAX_ALLOCS];
  int nallocs;
} fz_t;

static inline void fz_init(fz_t *fz, const uint8_t *data, size_t size) {
  fz->data = data;
  fz->size = size;
  fz->pos = 0;
  fz->nallocs = 0;
}

static inline uint8_t fz_u8(fz_t *fz) {
  if (fz->pos >= fz->size) return 0;
  return fz->data[fz->pos++];
}

static inline uint64_t fz_bytes(fz_t *fz, int n) {
  uint64_t v = 0;
  for (int i = 0; i < n; i++) v |= (uint64_t)fz_u8(fz) << (8 * i);
  return v;
}

static inline void *fz_alloc(fz_t *fz, size_t n) {
  if (fz->nallocs >= FZ_MAX_ALLOCS) return NULL;
  void *p = calloc(1, n ? n : 1);
  if (p) fz->allocs[fz->nallocs++] = p;
  return p;
}

static inline void fz_free_all(fz_t *fz) {
  for (int i = 0; i < fz->nallocs; i++) free(fz->allocs[i]);
  fz->nallocs = 0;
}

/* Type-set flags: which scalar kinds a harness may emit. */
#define FZ_T_LONGDOUBLE 1u /* long double, complex long double */
#define FZ_T_COMPLEX 2u    /* complex float/double(/long double) */
#define FZ_T_INT128 4u     /* (u)int128 */

static ffi_type *fz_scalar(fz_t *fz, unsigned flags) {
  ffi_type *base[] = {
      &ffi_type_uint8,  &ffi_type_sint8,  &ffi_type_uint16, &ffi_type_sint16,
      &ffi_type_uint32, &ffi_type_sint32, &ffi_type_uint64, &ffi_type_sint64,
      &ffi_type_float,  &ffi_type_double, &ffi_type_pointer,
  };
  ffi_type *extra[8];
  int nextra = 0;
  if (flags & FZ_T_LONGDOUBLE) extra[nextra++] = &ffi_type_longdouble;
#ifdef FFI_TARGET_HAS_COMPLEX_TYPE
  if (flags & FZ_T_COMPLEX) {
    extra[nextra++] = &ffi_type_complex_float;
    extra[nextra++] = &ffi_type_complex_double;
    if (flags & FZ_T_LONGDOUBLE) extra[nextra++] = &ffi_type_complex_longdouble;
  }
#endif
#ifdef FFI_TARGET_HAS_INT128
  if (flags & FZ_T_INT128) {
    extra[nextra++] = &ffi_type_uint128;
    extra[nextra++] = &ffi_type_sint128;
  }
#endif
  int nbase = (int)(sizeof(base) / sizeof(base[0]));
  int k = fz_u8(fz) % (nbase + nextra);
  return k < nbase ? base[k] : extra[k - nbase];
}

/* Decode one type: a scalar, or (selector bit) a fresh struct of 1..8 fields
 * nested at most FZ_MAX_DEPTH deep. */
static ffi_type *fz_type(fz_t *fz, int depth, unsigned flags) {
  uint8_t sel = fz_u8(fz);
  if (depth < FZ_MAX_DEPTH && (sel & 3) == 3) {
    int nf = 1 + (fz_u8(fz) % FZ_MAX_FIELDS);
    ffi_type *st = fz_alloc(fz, sizeof(ffi_type));
    ffi_type **el = fz_alloc(fz, sizeof(ffi_type *) * (nf + 1));
    if (!st || !el) return &ffi_type_sint32;
    for (int i = 0; i < nf; i++) el[i] = fz_type(fz, depth + 1, flags);
    el[nf] = NULL;
    st->size = 0;
    st->alignment = 0;
    st->type = FFI_TYPE_STRUCT;
    st->elements = el;
    return st;
  }
  return fz_scalar(fz, flags);
}

static inline size_t fz_align(size_t off, size_t a) {
  return a ? (off + a - 1) / a * a : off;
}

/* Fill a value of a prepared type with input-derived, well-formed contents.
 * Floating values come from small integers so they are finite and survive
 * register round trips bit-exactly; padding stays zero. */
static void fz_fill(fz_t *fz, ffi_type *t, uint8_t *p) {
  switch (t->type) {
  case FFI_TYPE_STRUCT: {
    size_t off = 0;
    for (ffi_type **e = t->elements; *e; e++) {
      off = fz_align(off, (*e)->alignment);
      fz_fill(fz, *e, p + off);
      off += (*e)->size;
    }
    return;
  }
  case FFI_TYPE_FLOAT: {
    float f = (float)(int16_t)fz_bytes(fz, 2);
    memcpy(p, &f, sizeof f);
    return;
  }
  case FFI_TYPE_DOUBLE: {
    double d = (double)(int32_t)fz_bytes(fz, 4) / 8.0;
    memcpy(p, &d, sizeof d);
    return;
  }
#if FFI_TYPE_LONGDOUBLE != FFI_TYPE_DOUBLE
  case FFI_TYPE_LONGDOUBLE: {
    long double d = (long double)(int32_t)fz_bytes(fz, 4) / 4.0L;
    memcpy(p, &d, t->size < sizeof d ? t->size : sizeof d);
    return;
  }
#endif
#ifdef FFI_TARGET_HAS_COMPLEX_TYPE
  case FFI_TYPE_COMPLEX: {
    ffi_type *el = t->elements[0];
    fz_fill(fz, el, p);
    fz_fill(fz, el, p + el->size);
    return;
  }
#endif
  default:
    for (size_t i = 0; i < t->size; i++) p[i] = fz_u8(fz);
    return;
  }
}

/* Compare two values of a prepared type, ignoring struct padding and the
 * unused bytes of an x87 long double. Returns 1 when equal. */
static int fz_equal(ffi_type *t, const uint8_t *a, const uint8_t *b) {
  switch (t->type) {
  case FFI_TYPE_STRUCT: {
    size_t off = 0;
    for (ffi_type **e = t->elements; *e; e++) {
      off = fz_align(off, (*e)->alignment);
      if (!fz_equal(*e, a + off, b + off)) return 0;
      off += (*e)->size;
    }
    return 1;
  }
#if FFI_TYPE_LONGDOUBLE != FFI_TYPE_DOUBLE
  case FFI_TYPE_LONGDOUBLE: {
    long double x, y;
    memcpy(&x, a, sizeof x);
    memcpy(&y, b, sizeof y);
    return x == y;
  }
#endif
#ifdef FFI_TARGET_HAS_COMPLEX_TYPE
  case FFI_TYPE_COMPLEX: {
    ffi_type *el = t->elements[0];
    return fz_equal(el, a, b) && fz_equal(el, a + el->size, b + el->size);
  }
#endif
  default:
    return memcmp(a, b, t->size) == 0;
  }
}

static inline int fz_is_small_int(ffi_type *t) {
  switch (t->type) {
  case FFI_TYPE_UINT8: case FFI_TYPE_SINT8: case FFI_TYPE_UINT16:
  case FFI_TYPE_SINT16: case FFI_TYPE_UINT32: case FFI_TYPE_SINT32:
  case FFI_TYPE_INT:
    return 1;
  default:
    return 0;
  }
}

/* A decoded signature with argument and expected-return values. */
typedef struct {
  ffi_cif cif;
  ffi_type *rtype;
  ffi_type *atypes[FZ_MAX_ARGS + 1];
  void *avalues[FZ_MAX_ARGS + 1];
  unsigned nargs;
  unsigned nfixed;
  uint8_t *expect_ret; /* closure handler writes this */
  int checked;         /* set by the closure handler */
} fz_sig_t;

/* Decode return type + argument types. */
static void fz_decode_sig(fz_t *fz, fz_sig_t *s, unsigned flags) {
  memset(s, 0, sizeof *s);
  s->nargs = fz_u8(fz) % (FZ_MAX_ARGS + 1);
  s->rtype = (fz_u8(fz) % 5 == 0) ? &ffi_type_void : fz_type(fz, 0, flags);
  for (unsigned i = 0; i < s->nargs; i++) s->atypes[i] = fz_type(fz, 0, flags);
  s->atypes[s->nargs] = NULL;
}

/* After a successful prep: allocate each argument at exactly type->size on the
 * heap (so ASan sees any over-read by libffi) and fill it. */
static int fz_fill_args(fz_t *fz, fz_sig_t *s) {
  for (unsigned i = 0; i < s->nargs; i++) {
    ffi_type *t = s->cif.arg_types[i];
    uint8_t *v = fz_alloc(fz, t->size);
    if (!v) return 0;
    fz_fill(fz, t, v);
    s->avalues[i] = v;
  }
  size_t rs = s->rtype->size;
  s->expect_ret = fz_alloc(fz, rs < sizeof(ffi_arg) ? sizeof(ffi_arg) : rs);
  if (!s->expect_ret) return 0;
  if (s->rtype->type != FFI_TYPE_VOID) fz_fill(fz, s->rtype, s->expect_ret);
  return 1;
}

/* Allocate a return buffer per libffi's contract: at least sizeof(ffi_arg). */
static uint8_t *fz_rvalue(fz_t *fz, fz_sig_t *s) {
  size_t rs = s->rtype->size;
  return fz_alloc(fz, rs < sizeof(ffi_arg) ? sizeof(ffi_arg) : rs);
}

static void fz_fail(const char *what, unsigned idx) {
  fprintf(stderr, "libffi round-trip mismatch: %s %u\n", what, idx);
  abort();
}

/* Closure handler: the arguments libffi hands us must equal what the caller
 * passed; then return the input-chosen value. */
static void fz_check_args(fz_sig_t *s, void **args) {
  for (unsigned i = 0; i < s->nargs; i++)
    if (!fz_equal(s->cif.arg_types[i], args[i], s->avalues[i]))
      fz_fail("argument", i);
}

static void fz_write_ret(fz_sig_t *s, void *ret) {
  ffi_type *t = s->rtype;
  if (t->type == FFI_TYPE_VOID) return;
  if (fz_is_small_int(t)) {
    /* Integral returns narrower than ffi_arg are widened (libffi docs). */
    ffi_arg v = 0;
    switch (t->type) {
    case FFI_TYPE_SINT8: v = (ffi_sarg)(int8_t)s->expect_ret[0]; break;
    case FFI_TYPE_SINT16: { int16_t x; memcpy(&x, s->expect_ret, 2); v = (ffi_sarg)x; break; }
    case FFI_TYPE_SINT32: case FFI_TYPE_INT: { int32_t x; memcpy(&x, s->expect_ret, 4); v = (ffi_sarg)x; break; }
    default: memcpy(&v, s->expect_ret, t->size); break;
    }
    memcpy(ret, &v, sizeof v);
    return;
  }
  memcpy(ret, s->expect_ret, t->size);
}

static void fz_closure_handler(ffi_cif *cif, void *ret, void **args, void *user) {
  fz_sig_t *s = user;
  (void)cif;
  fz_check_args(s, args);
  fz_write_ret(s, ret);
  s->checked = 1;
}

static void fz_check_ret(fz_sig_t *s, const uint8_t *rv) {
  if (!s->checked) fz_fail("handler not reached", 0);
  if (s->rtype->type != FFI_TYPE_VOID && !fz_equal(s->rtype, rv, s->expect_ret))
    fz_fail("return value", 0);
}

/* ffi_closure_alloc + ffi_prep_closure_loc, then ffi_call through the
 * trampoline; checks both directions. Returns 0 if closures are unavailable. */
static int fz_closure_roundtrip(fz_t *fz, fz_sig_t *s) {
  void *code = NULL;
  ffi_closure *cl = ffi_closure_alloc(sizeof(ffi_closure), &code);
  if (!cl) return 0;
  if (ffi_prep_closure_loc(cl, &s->cif, fz_closure_handler, s, code) == FFI_OK) {
    uint8_t *rv = fz_rvalue(fz, s);
    if (rv) {
      s->checked = 0;
      ffi_call(&s->cif, FFI_FN(code), rv, s->avalues);
      fz_check_ret(s, rv);
    }
  }
  ffi_closure_free(cl);
  return 1;
}

#endif
