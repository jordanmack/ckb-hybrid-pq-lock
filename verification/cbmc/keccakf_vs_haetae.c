/* Native differential test (not a proof): the real 24-round keccakf equals
 * HAETAE's independent Keccak-f[1600] (haetae/src/fips202.c) on the zero state
 * and on 100,000 pseudo-random states. Exits 1 on the first difference. */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
void keccakf_real(uint64_t st[25]);
void haetae_perm(uint64_t st[25]);
int main(void) {
  uint64_t x = 0x9E3779B97F4A7C15ULL;
  for (int t = 0; t < 100000; t++) {
    uint64_t a[25], b[25];
    for (int i = 0; i < 25; i++) {
      if (t == 0) { a[i] = 0; } else { x ^= x << 13; x ^= x >> 7; x ^= x << 17; a[i] = x; }
      b[i] = a[i];
    }
    keccakf_real(a); haetae_perm(b);
    if (memcmp(a, b, sizeof a)) { printf("mismatch at test %d\n", t); return 1; }
  }
  printf("VERIFICATION SUCCESSFUL (differential test, 100000 states)\n");
  return 0;
}
