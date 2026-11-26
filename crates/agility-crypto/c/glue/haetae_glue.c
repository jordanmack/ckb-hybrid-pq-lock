/* HAETAE-5 wrapper with explicit seeds and an explicit context string.
 * The lock passes the empty context; the KAT test uses the KAT context. */
#include <string.h>
#include "api.h"
#include "agility.h"

/* The vendored sign.c calls randombytes() only in the unseeded API, which
 * ignores its return value. Trap so that a call can never sign with a fixed
 * seed; this crate only uses the seeded *_internal functions. */
int randombytes(uint8_t *out, size_t outlen) {
    (void)out;
    (void)outlen;
    __builtin_trap();
}

int agility_haetae_keypair(uint8_t *pk, uint8_t *sk, const uint8_t seed[32]) {
    uint8_t s[HAETAE_SEEDBYTES];
    memcpy(s, seed, HAETAE_SEEDBYTES);
    return crypto_sign_keypair_internal(pk, sk, s);
}

/* pre = ctxlen || ctx, as in upstream crypto_sign_signature/crypto_sign_verify. */
int agility_haetae_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen,
                        const uint8_t *ctx, size_t ctxlen, const uint8_t rnd[32],
                        const uint8_t *sk) {
    uint8_t pre[256];
    if (ctxlen > 255) return -1;
    pre[0] = (uint8_t)ctxlen;
    if (ctxlen > 0) memcpy(pre + 1, ctx, ctxlen);
    return crypto_sign_signature_internal(sig, siglen, m, mlen, pre, 1 + ctxlen, rnd, sk);
}

int agility_haetae_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen,
                          const uint8_t *ctx, size_t ctxlen, const uint8_t *pk) {
    return crypto_sign_verify(sig, siglen, m, mlen, ctx, ctxlen, pk);
}

size_t agility_haetae_pk_len(void) { return CRYPTO_PUBLICKEYBYTES; }
size_t agility_haetae_sk_len(void) { return CRYPTO_SECRETKEYBYTES; }
size_t agility_haetae_sig_len(void) { return CRYPTO_BYTES; }
