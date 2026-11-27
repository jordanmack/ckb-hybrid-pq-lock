/* SPIKE: qruov_glue.c verify wrapper with library calls replaced by contract stubs. */
#include <stdint.h>
#include <stddef.h>
#include <assert.h>
#include <string.h>
#include "qruov.h"
#include "qrop.h"
int nondet_int(void); uint8_t nondet_u8(void);
static int q_called, l_ok, q_ret; static const uint8_t *g_pk3, *g_m; static size_t g_mlen;
void qruov_init(void) {}
/* Contract: load_fq_checked writes dst[0..n) with values < q and reads src[0..BITS2BYTE(7n)). */
int load_fq_checked(uint8_t *dst, const uint8_t *src, size_t n) {
  volatile uint8_t last = src[BITS2BYTE(QRUOV_q_LOG * n) - 1]; (void)last;
  for (size_t i = 0; i < n; i++) { uint8_t v = nondet_u8(); __CPROVER_assume(v < QRUOV_q); dst[i] = v; }
  l_ok = nondet_int() != 0; return l_ok;
}
int qruov_verify(const SEED_PK seed_pk, const uint8_t pk_p3[P3_SERIALIZED_LEN], const uint8_t msg[], size_t msg_len, const SALT sig_r, const SIG_S sig_s) {
  q_called = 1; g_pk3 = pk_p3; g_m = msg; g_mlen = msg_len;
  volatile uint8_t a = seed_pk[SEED_PK_LEN - 1], b = pk_p3[P3_SERIALIZED_LEN - 1], c = msg[msg_len - 1], d = sig_r[SALT_LEN - 1], e = sig_s[SIG_S_COEFF_LEN - 1];
  (void)a; (void)b; (void)c; (void)d; (void)e;
  q_ret = nondet_int(); return q_ret;
}
/* Not on the verify path; stubs to link. */
void prepare_seed_pk_from_seed(SEED_PK s, const SEED_SK k) { (void)s; (void)k; }
void qruov_keygen(const SEED_PK a, const SEED_SK b, uint8_t c[P3_SERIALIZED_LEN]) { (void)a; (void)b; (void)c; }
int qruov_sign(const SEED_PK a, const SEED_SK b, const uint8_t *y, const uint8_t *r, const uint8_t *s, const uint8_t *m, size_t ml, SALT o, SIG_S p) { (void)a;(void)b;(void)y;(void)r;(void)s;(void)m;(void)ml;(void)o;(void)p; return 0; }
#include "qruov_glue.c"
int main(void) {
  static uint8_t pk[QRUOV_PK_LEN]; uint8_t sig[QRUOV_SIG_LEN], m[32];
  size_t siglen = (size_t)nondet_int();
  __CPROVER_assume(siglen <= QRUOV_SIG_LEN);
  m[0] = nondet_u8();
  int r = agility_qruov_verify(sig, siglen, m, 32, pk);
  if (siglen != QRUOV_SIG_LEN) assert(r != 0 && !q_called);
  if (r == 0) assert(siglen == QRUOV_SIG_LEN && l_ok && q_called && g_pk3 == pk + SEED_PK_LEN && g_m == m && g_mlen == 32 && q_ret != 0);
  assert(agility_qruov_pk_len() == 24256 && agility_qruov_sig_len() == 200);
  return 0;
}
