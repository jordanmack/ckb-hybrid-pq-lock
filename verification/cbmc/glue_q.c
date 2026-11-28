/* qruov_glue.c verify wrapper, with library calls replaced by contract stubs.
 * Proves: for any siglen, the glue rejects a wrong length without calling the
 * library; it reads only sig[0..200) and pk[0..24256); it splits pk and sig at the
 * documented offsets; and it returns 0 only when load_fq_checked accepted the
 * packed s and qruov_verify returned nonzero. */
#include <stdint.h>
#include <stddef.h>
#include <assert.h>
#include <string.h>
#include "qruov.h"
#include "qrop.h"
int nondet_int(void); uint8_t nondet_u8(void); size_t nondet_size(void);
static int q_called, l_called, l_ok, q_ret;
static const uint8_t *g_seed, *g_pk3, *g_m, *g_src; static size_t g_mlen, g_n;
static uint8_t g_r[SALT_LEN];
static const uint8_t *g_sig;
void qruov_init(void) {}
/* Contract (audit C5): reads src[0..BITS2BYTE(7n)); on success writes dst[0..n) with values < q. */
int load_fq_checked(uint8_t *dst, const uint8_t *src, size_t n) {
  l_called++; g_src = src; g_n = n;
  { volatile uint8_t x = src[BITS2BYTE(QRUOV_q_LOG * n) - 1]; (void)x; }
  for (size_t i = 0; i < n; i++) { uint8_t v = nondet_u8(); __CPROVER_assume(v < QRUOV_q); dst[i] = v; }
  l_ok = nondet_int() != 0;
  return l_ok;
}
/* Contract (audit C6, C7, C12): reads the documented ranges; returns 0 or nonzero. */
int qruov_verify(const SEED_PK seed_pk, const uint8_t pk_p3[P3_SERIALIZED_LEN], const uint8_t msg[],
                 size_t msg_len, const SALT sig_r, const SIG_S sig_s) {
  q_called++; g_seed = seed_pk; g_pk3 = pk_p3; g_m = msg; g_mlen = msg_len;
  for (int i = 0; i < SALT_LEN; i++) g_r[i] = sig_r[i];
  { volatile uint8_t a = seed_pk[SEED_PK_LEN - 1], b = pk_p3[P3_SERIALIZED_LEN - 1], c = msg[msg_len - 1],
    e = sig_s[SIG_S_COEFF_LEN - 1]; (void)a; (void)b; (void)c; (void)e; }
  for (size_t i = 0; i < SIG_S_COEFF_LEN; i++) assert(sig_s[i] < QRUOV_q);
  q_ret = nondet_int();
  return q_ret;
}
/* Not on the verify path; present so the glue file links. */
void prepare_seed_pk_from_seed(SEED_PK s, const SEED_SK k) { (void)s; (void)k; }
void qruov_keygen(const SEED_PK a, const SEED_SK b, uint8_t c[P3_SERIALIZED_LEN]) { (void)a; (void)b; (void)c; }
int qruov_sign(const SEED_PK a, const SEED_SK b, const uint8_t *y, const uint8_t *r, const uint8_t *s,
               const uint8_t *m, size_t ml, SALT o, SIG_S p) { (void)a;(void)b;(void)y;(void)r;(void)s;(void)m;(void)ml;(void)o;(void)p; return 0; }
#include "qruov_glue.c"
int main(void) {
  static uint8_t pk[QRUOV_PK_LEN];
  uint8_t sig[QRUOV_SIG_LEN], m[32];
  for (int i = 0; i < SALT_LEN; i++) sig[i] = nondet_u8();
  m[31] = nondet_u8();
  size_t siglen = nondet_size();
  g_sig = sig;
  /* Rust only calls with siglen 200, but the glue must be safe for any value: the
   * buffer is QRUOV_SIG_LEN bytes, so any siglen != 200 must be rejected unread. */
  int r = agility_qruov_verify(sig, siglen, m, 32, pk);
  if (siglen != QRUOV_SIG_LEN) {
    assert(r != 0 && !l_called && !q_called);
  } else {
    assert(l_called == 1 && g_src == sig + SALT_LEN && g_n == SIG_S_COEFF_LEN);
    assert(BITS2BYTE(QRUOV_q_LOG * SIG_S_COEFF_LEN) + SALT_LEN == QRUOV_SIG_LEN);
    if (!l_ok) assert(r != 0 && !q_called);
    else {
      assert(q_called == 1 && g_seed == pk && g_pk3 == pk + SEED_PK_LEN && g_m == m && g_mlen == 32);
      assert(SEED_PK_LEN + P3_SERIALIZED_LEN == QRUOV_PK_LEN);
      for (int i = 0; i < SALT_LEN; i++) assert(g_r[i] == sig[i]);
      assert((r == 0) == (q_ret != 0));
    }
  }
  assert(agility_qruov_pk_len() == 24256 && agility_qruov_sig_len() == 200);
  return 0;
}
