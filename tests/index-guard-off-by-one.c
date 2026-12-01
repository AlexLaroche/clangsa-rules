// raptor.IndexGuardOffByOne: a condition that rejects an index with `>`
// against a length and then, in the same condition, reads the element at that
// index (`i > len || p[i] ...`, `i <= len && p[i] ...`). The guard lets
// i == len through, so p[len] is read one element past the end (CWE-193 ->
// CWE-125). Modelled on GLib CVE-2026-58010 (gvs_tuple_is_normal: `offset >
// value.size || value.data[offset] != '\0'`, fixed to `>=`).
#include <stddef.h>
#include <string.h>

typedef struct {
  const unsigned char *data;
  size_t size;
} Serialised;

// glib/gvariant-serialiser.c gvs_tuple_is_normal(), vulnerable
int tuple_padding_vulnerable(Serialised value, size_t offset, size_t alignment) {
  while (offset & alignment) {
    // ruleid: raptor-index-guard-off-by-one
    if (offset > value.size || value.data[offset] != '\0')
      return 0;
    offset++;
  }
  return 1;
}

// the fix
int tuple_padding_fixed(Serialised value, size_t offset, size_t alignment) {
  while (offset & alignment) {
    // ok: raptor-index-guard-off-by-one
    if (offset >= value.size || value.data[offset] != '\0')
      return 0;
    offset++;
  }
  return 1;
}

// the same mistake with the length on the left and through a pointer
int reversed(const char *buf, size_t len, size_t i) {
  // ruleid: raptor-index-guard-off-by-one
  return len < i || buf[i] == 'x';
}

// `<=` ... `&&` is the positive form of the same check
int positive_form(const int *v, int n, int i) {
  // ruleid: raptor-index-guard-off-by-one
  if (i <= n && v[i] > 0)
    return 1;
  // ok: raptor-index-guard-off-by-one
  if (i < n && v[i] > 0)
    return 1;
  return 0;
}

// *(p + i) is the same read
int pointer_arith(const char *p, unsigned len, unsigned i) {
  // ruleid: raptor-index-guard-off-by-one
  return i > len || *(p + i) == 0;
}

// the length already has the last valid index: len - 1
int minus_one(const char *p, size_t len, size_t i) {
  // ok: raptor-index-guard-off-by-one
  return i > len - 1 || p[i] == 0;
}

// a constant bound below the array's size is right
int const_bound_ok(int i) {
  static const int table[10] = {0};
  // ok: raptor-index-guard-off-by-one
  return i > 9 || table[i] == 0;
}

// ...but a bound equal to the size is not
int const_bound_bad(int i) {
  static const int table[10] = {0};
  // ruleid: raptor-index-guard-off-by-one
  return i > 10 || table[i] == 0;
}

// a constant bound with a pointer: the size is unknown
int const_bound_pointer(const int *p, int i) {
  // ok: raptor-index-guard-off-by-one
  return i > 15 || p[i] == 0;
}

// a C string has its terminator at s[strlen(s)]
int string_terminator(const char *s, size_t i) {
  size_t len = strlen(s);
  // ok: raptor-index-guard-off-by-one
  if (i > len || s[i] == '\0')
    return 0;
  // ok: raptor-index-guard-off-by-one
  return i > strlen(s) || s[i] == '/';
}

// the index read is not the one compared
int other_index(const char *p, size_t len, size_t i, size_t j) {
  // ok: raptor-index-guard-off-by-one
  return i > len || p[j] == 0;
}

// a read before the guard is not guarded by it
int read_first(const char *p, size_t len, size_t i) {
  // ok: raptor-index-guard-off-by-one
  return p[i] == 0 || i > len;
}

// p[i - 1]: the last element read is p[len - 1]
int previous(const char *p, size_t len, size_t i) {
  // ok: raptor-index-guard-off-by-one
  return i > len || p[i - 1] == 0;
}
