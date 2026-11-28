/* Seeded entry points for HAETAE-5 and QR-UOV 1q127L3 (SHAKE).
 * All randomness is passed in explicitly, so no RNG is linked. */
#ifndef HPQ_H
#define HPQ_H
#include <stddef.h>
#include <stdint.h>

int hpq_haetae_keypair(uint8_t *pk, uint8_t *sk, const uint8_t seed[32]);
int hpq_haetae_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen,
                        const uint8_t *ctx, size_t ctxlen, const uint8_t rnd[32],
                        const uint8_t *sk);
int hpq_haetae_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen,
                          const uint8_t *ctx, size_t ctxlen, const uint8_t *pk);

int hpq_qruov_keypair(uint8_t *pk, uint8_t *sk, const uint8_t seed_sk[32]);
int hpq_qruov_sign(uint8_t *sig, const uint8_t *m, size_t mlen, const uint8_t *sk,
                       const uint8_t seed_y[32], const uint8_t seed_r[32],
                       const uint8_t seed_sol[32]);
int hpq_qruov_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen,
                         const uint8_t *pk);
size_t hpq_haetae_pk_len(void);
size_t hpq_haetae_sk_len(void);
size_t hpq_haetae_sig_len(void);
size_t hpq_qruov_pk_len(void);
size_t hpq_qruov_sk_len(void);
size_t hpq_qruov_sig_len(void);
#endif
