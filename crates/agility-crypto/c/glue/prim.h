/* Replaces the upstream OpenSSL-based prim.h of QR-UOV.
 * SHAKE is provided by glue/prim_shake.c on top of a private Keccak copy.
 * Only the SHAKE PRG build (PRG_IS_AES=0) is supported. */
#ifndef PRIM_H
#define PRIM_H
#include <stddef.h>
#include <stdint.h>

#if PRG_IS_AES
#error "agility-crypto supports only the QR-UOV SHAKE PRG (PRG_IS_AES=0)"
#endif


/* HAETAE's fips202.c exports shake128_init/shake256_init with other signatures.
 * Rename the QR-UOV SHAKE API so both libraries can link into one binary. */
#define shake256_init agility_q_shake256_init
#define shake256_reset agility_q_shake256_reset
#define shake256_update agility_q_shake256_update
#define shake256_digestfinal agility_q_shake256_digestfinal
#define shake256_squeeze agility_q_shake256_squeeze
#define shake256_free agility_q_shake256_free
#define shake128_init agility_q_shake128_init
#define shake128_update agility_q_shake128_update
#define shake128_digestfinal agility_q_shake128_digestfinal
#define shake128_free agility_q_shake128_free

typedef struct {
    uint64_t s[25];
    size_t pos;
    size_t rate;
    int squeezing;
} agility_keccak;

typedef struct shake256 { agility_keccak k; } shake256;
typedef struct shake128 { agility_keccak k; } shake128;

void shake256_init(shake256 *ctx);
void shake256_reset(shake256 *ctx);
void shake256_update(shake256 *ctx, const uint8_t *data, size_t size);
void shake256_digestfinal(shake256 *ctx, uint8_t *dst, size_t size);
void shake256_squeeze(shake256 *ctx, uint8_t *dst, size_t size);
void shake256_free(shake256 *ctx);

void shake128_init(shake128 *ctx);
void shake128_update(shake128 *ctx, const uint8_t *data, size_t size);
void shake128_digestfinal(shake128 *ctx, uint8_t *dst, size_t size);
void shake128_free(shake128 *ctx);
#endif
