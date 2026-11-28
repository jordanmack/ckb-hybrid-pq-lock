/* haetae_glue.c verify wrapper, with crypto_sign_verify replaced by a contract stub.
 * Proves: agility_haetae_verify passes its buffers and lengths through unchanged,
 * returns the library's answer unchanged (so Rust's `== 0` means "library said 0"),
 * and the glue itself does no out-of-bounds access. The stub checks that every
 * buffer it is allowed to read is readable. Inputs are exactly what Rust passes:
 * pk 2080 bytes, sig 2948 bytes, a 32-byte message, ctx of length 0 or more. */
#include <stdint.h>
#include <stddef.h>
#include <assert.h>
#include <string.h>
#include "api.h"
#include "params.h"
int nondet_int(void); size_t nondet_size(void); uint8_t nondet_u8(void);
static int called, lib_ret;
static const uint8_t *g_sig, *g_m, *g_ctx, *g_pk; static size_t g_siglen, g_mlen, g_ctxlen;
int crypto_sign_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen,
                       const uint8_t *ctx, size_t ctxlen, const uint8_t *vk) {
  called++; g_sig = sig; g_siglen = siglen; g_m = m; g_mlen = mlen; g_ctx = ctx; g_ctxlen = ctxlen; g_pk = vk;
  /* Contract (audit C1): reads only sig[0..siglen), m[0..mlen), ctx[0..ctxlen), vk[0..2080). */
  for (size_t i = 0; i < siglen; i += 97) { volatile uint8_t x = sig[i]; (void)x; }
  { volatile uint8_t x = sig[siglen - 1]; (void)x; }
  { volatile uint8_t x = m[mlen - 1]; (void)x; }
  if (ctxlen) { volatile uint8_t x = ctx[ctxlen - 1]; (void)x; }
  { volatile uint8_t x = vk[HAETAE_CRYPTO_PUBLICKEYBYTES - 1]; (void)x; }
  lib_ret = nondet_int();
  return lib_ret;
}
/* Not on the verify path; present so the glue file links. */
int crypto_sign_keypair_internal(uint8_t *pk, uint8_t *sk, const uint8_t *seed) { (void)pk; (void)sk; (void)seed; return 0; }
int crypto_sign_signature_internal(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *pre, size_t prelen, const uint8_t *rnd, const uint8_t *sk) { (void)sig; (void)siglen; (void)m; (void)mlen; (void)pre; (void)prelen; (void)rnd; (void)sk; return 0; }
#include "haetae_glue.c"
int main(void) {
  uint8_t sig[HAETAE_CRYPTO_BYTES], m[32], pk[HAETAE_CRYPTO_PUBLICKEYBYTES], ctx[255];
  for (size_t i = 0; i < sizeof sig; i += 97) sig[i] = nondet_u8();
  m[31] = nondet_u8(); pk[0] = nondet_u8();
  size_t ctxlen = nondet_size();
  __CPROVER_assume(ctxlen <= 255);
  /* Rust passes a dangling non-null pointer for an empty context; model it as a pointer one past ctx. */
  const uint8_t *ctxp = ctxlen ? ctx : ctx + 255;
  int r = agility_haetae_verify(sig, sizeof sig, m, 32, ctxp, ctxlen, pk);
  assert(called == 1 && r == lib_ret);
  assert(g_sig == sig && g_siglen == sizeof sig && g_m == m && g_mlen == 32);
  assert(g_ctx == ctxp && g_ctxlen == ctxlen && g_pk == pk);
  assert(agility_haetae_pk_len() == 2080 && agility_haetae_sig_len() == 2948);
  return 0;
}
