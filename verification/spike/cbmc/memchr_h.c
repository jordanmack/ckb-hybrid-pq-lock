/* SPIKE: glue/riscv_libc.c memchr returns the first match or NULL, reads only s[0..n). */
#include <stddef.h>
#include <assert.h>
#include "riscv_libc.c"
size_t nondet_size(void); unsigned char nondet_uc(void); int nondet_int(void);
int main(void) {
  unsigned char b[8]; for (int i = 0; i < 8; i++) b[i] = nondet_uc();
  size_t n = nondet_size(); __CPROVER_assume(n <= 8);
  int c = nondet_int();
  unsigned char *r = memchr(b, c, n);
  if (r) { size_t k = (size_t)(r - b); assert(k < n && b[k] == (unsigned char)c); for (size_t j = 0; j < k; j++) assert(b[j] != (unsigned char)c); }
  else { for (size_t j = 0; j < n; j++) assert(b[j] != (unsigned char)c); }
  return 0;
}
