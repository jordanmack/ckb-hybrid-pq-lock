/* SPIKE: real shake*_ call sequence (prim_shake_model.c, generated) vs a plain FIPS 202 sponge.
 * Fixed lengths A, B, OUT and RATE are set per QR-UOV call site by run.sh; data is symbolic. */
#include "prim_shake_model.c"
#include <assert.h>
uint8_t nondet_u8(void);
static void spec_shake(size_t rate, const uint8_t *m, size_t mlen, uint8_t *out, size_t olen) {
  uint64_t s[25] = {0}; uint8_t blk[168]; size_t off = 0;
  for (;;) {
    size_t take = mlen - off < rate ? mlen - off : rate;
    memset(blk, 0, rate); memcpy(blk, m + off, take);
    if (take < rate) { blk[take] ^= 0x1F; blk[rate - 1] ^= 0x80; }
    for (size_t i = 0; i < rate; i++) s[i / 8] ^= (uint64_t)blk[i] << (8 * (i % 8));
    keccakf(s); off += take;
    if (take < rate) break;
  }
  size_t o = 0;
  for (;;) {
    for (size_t i = 0; i < rate && o < olen; i++) out[o++] = (uint8_t)(s[i / 8] >> (8 * (i % 8)));
    if (o == olen) break;
    keccakf(s);
  }
}
int main(void) {
  uint8_t m[A + B], o1[OUT], o2[OUT];
  for (size_t i = 0; i < A + B; i++) m[i] = nondet_u8();
  SHAKE_T st; SHAKE_INIT(&st);
  SHAKE_UPD(&st, m, A); SHAKE_UPD(&st, m + A, B);
  SHAKE_FIN(&st, o1, OUT);
  spec_shake(RATE, m, A + B, o2, OUT);
  for (size_t i = 0; i < OUT; i++) assert(o1[i] == o2[i]);
  (void)keccakf_real;
  return 0;
}
