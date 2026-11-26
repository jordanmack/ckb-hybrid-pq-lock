/* QR-UOV 1q127L3 wrapper with the same byte formats as the upstream sign.c
 * (pk = seed_pk || P3, sk = seed_sk, sig = salt || packed s). */
#include <string.h>
#include "qruov.h"
#include "qrop.h"
#include "agility.h"

int agility_qruov_keypair(uint8_t *pk, uint8_t *sk, const uint8_t seed_sk[32]) {
    SEED_PK seed_pk;
    prepare_seed_pk_from_seed(seed_pk, seed_sk);
    qruov_init();
    memcpy(pk, seed_pk, SEED_PK_LEN);
    qruov_keygen(seed_pk, seed_sk, pk + SEED_PK_LEN);
    memcpy(sk, seed_sk, SEED_SK_LEN);
    return 0;
}

int agility_qruov_sign(uint8_t *sig, const uint8_t *m, size_t mlen, const uint8_t *sk,
                       const uint8_t seed_y[32], const uint8_t seed_r[32],
                       const uint8_t seed_sol[32]) {
    SEED_PK seed_pk;
    SALT sig_r;
    SIG_S sig_s;
    prepare_seed_pk_from_seed(seed_pk, sk);
    qruov_init();
    if (qruov_sign(seed_pk, sk, seed_y, seed_r, seed_sol, m, mlen, sig_r, sig_s) != 0) return -1;
    memcpy(sig, sig_r, SALT_LEN);
    store_fq(sig + SALT_LEN, sig_s, SIG_S_COEFF_LEN);
    return 0;
}

int agility_qruov_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen,
                         const uint8_t *pk) {
    SALT sig_r;
    SIG_S sig_s;
    if (siglen != QRUOV_SIG_LEN) return -1;
    memcpy(sig_r, sig, SALT_LEN);
    if (!load_fq_checked(sig_s, sig + SALT_LEN, SIG_S_COEFF_LEN)) return -1;
    qruov_init();
    if (!qruov_verify(pk, pk + SEED_PK_LEN, m, mlen, sig_r, sig_s)) return -1;
    return 0;
}

size_t agility_qruov_pk_len(void) { return QRUOV_PK_LEN; }
size_t agility_qruov_sk_len(void) { return QRUOV_SK_LEN; }
size_t agility_qruov_sig_len(void) { return QRUOV_SIG_LEN; }
