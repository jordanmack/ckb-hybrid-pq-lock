/* SPIKE: haetae_glue.c verify wrapper with the library replaced by a contract stub. */
#include <stdint.h>
#include <stddef.h>
#include <assert.h>
#include <string.h>
#include "api.h"
#include "params.h"
int nondet_int(void); size_t nondet_size(void); uint8_t nondet_u8(void);
static int called; static const uint8_t *g_sig, *g_m, *g_pk; static size_t g_siglen, g_mlen;
/* Contract stub for crypto_sign_verify: reads only the documented ranges; returns any value. */
int crypto_sign_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen,
                       const uint8_t *ctx, size_t ctxlen, const uint8_t *vk) {
  called = 1; g_sig = sig; g_siglen = siglen; g_m = m; g_mlen = mlen; g_pk = vk;
  assert(ctxlen <= 255);
  if (ctxlen) { volatile uint8_t c = ctx[ctxlen - 1]; (void)c; }
  volatile uint8_t a = sig[siglen - 1], b = m[mlen - 1], d = vk[HAETAE_CRYPTO_PUBLICKEYBYTES - 1]; (void)a; (void)b; (void)d;
  return nondet_int();
}
int crypto_sign_keypair_internal(uint8_t *pk, uint8_t *sk, const uint8_t *seed) { (void)pk; (void)sk; (void)seed; return 0; }
int crypto_sign_signature_internal(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *pre, size_t prelen, const uint8_t *rnd, const uint8_t *sk) { (void)sig; (void)siglen; (void)m; (void)mlen; (void)pre; (void)prelen; (void)rnd; (void)sk; return 0; }
#include "haetae_glue.c"
int main(void) {
  uint8_t sig[HAETAE_CRYPTO_BYTES], m[32], pk[HAETAE_CRYPTO_PUBLICKEYBYTES];
  sig[0] = nondet_u8(); m[0] = nondet_u8(); pk[0] = nondet_u8();
  int r = agility_haetae_verify(sig, sizeof sig, m, 32, NULL, 0, pk);
  assert(called && g_sig == sig && g_siglen == sizeof sig && g_m == m && g_mlen == 32 && g_pk == pk);
  (void)r;
  assert(agility_haetae_pk_len() == 2080 && agility_haetae_sig_len() == 2948);
  return 0;
}
