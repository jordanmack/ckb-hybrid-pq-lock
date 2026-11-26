/* Portable SHAKE128/SHAKE256 for QR-UOV, replacing OpenSSL EVP.
 * Keccak-f[1600] is unrolled (generated); little-endian target assumed. */
#include <string.h>
#include "prim.h"

#if !defined(__BYTE_ORDER__) || __BYTE_ORDER__ != __ORDER_LITTLE_ENDIAN__
#error "prim_shake.c assumes a little-endian target"
#endif

#define ROTL(x, y) (((x) << (y)) | ((x) >> (64 - (y))))

static const uint64_t RC[24] = {
    0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL, 0x8000000080008000ULL,
    0x000000000000808bULL, 0x0000000080000001ULL, 0x8000000080008081ULL, 0x8000000000008009ULL,
    0x000000000000008aULL, 0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
    0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL, 0x8000000000008003ULL,
    0x8000000000008002ULL, 0x8000000000000080ULL, 0x000000000000800aULL, 0x800000008000000aULL,
    0x8000000080008081ULL, 0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL};

static void keccakf(uint64_t st[25]) {
  uint64_t A00 = st[0], A01 = st[1], A02 = st[2], A03 = st[3], A04 = st[4], A10 = st[5], A11 = st[6], A12 = st[7], A13 = st[8], A14 = st[9], A20 = st[10], A21 = st[11], A22 = st[12], A23 = st[13], A24 = st[14], A30 = st[15], A31 = st[16], A32 = st[17], A33 = st[18], A34 = st[19], A40 = st[20], A41 = st[21], A42 = st[22], A43 = st[23], A44 = st[24];
  uint64_t C0, C1, C2, C3, C4, D0, D1, D2, D3, D4;
  uint64_t B00, B01, B02, B03, B04, B10, B11, B12, B13, B14, B20, B21, B22, B23, B24, B30, B31, B32, B33, B34, B40, B41, B42, B43, B44;
  for (int r = 0; r < 24; r++) {
    C0 = A00 ^ A10 ^ A20 ^ A30 ^ A40;
    C1 = A01 ^ A11 ^ A21 ^ A31 ^ A41;
    C2 = A02 ^ A12 ^ A22 ^ A32 ^ A42;
    C3 = A03 ^ A13 ^ A23 ^ A33 ^ A43;
    C4 = A04 ^ A14 ^ A24 ^ A34 ^ A44;
    D0 = C4 ^ ROTL(C1, 1);
    D1 = C0 ^ ROTL(C2, 1);
    D2 = C1 ^ ROTL(C3, 1);
    D3 = C2 ^ ROTL(C4, 1);
    D4 = C3 ^ ROTL(C0, 1);
    B00 = (A00 ^ D0);
    B20 = ROTL((A01 ^ D1), 1);
    B40 = ROTL((A02 ^ D2), 62);
    B10 = ROTL((A03 ^ D3), 28);
    B30 = ROTL((A04 ^ D4), 27);
    B31 = ROTL((A10 ^ D0), 36);
    B01 = ROTL((A11 ^ D1), 44);
    B21 = ROTL((A12 ^ D2), 6);
    B41 = ROTL((A13 ^ D3), 55);
    B11 = ROTL((A14 ^ D4), 20);
    B12 = ROTL((A20 ^ D0), 3);
    B32 = ROTL((A21 ^ D1), 10);
    B02 = ROTL((A22 ^ D2), 43);
    B22 = ROTL((A23 ^ D3), 25);
    B42 = ROTL((A24 ^ D4), 39);
    B43 = ROTL((A30 ^ D0), 41);
    B13 = ROTL((A31 ^ D1), 45);
    B33 = ROTL((A32 ^ D2), 15);
    B03 = ROTL((A33 ^ D3), 21);
    B23 = ROTL((A34 ^ D4), 8);
    B24 = ROTL((A40 ^ D0), 18);
    B44 = ROTL((A41 ^ D1), 2);
    B14 = ROTL((A42 ^ D2), 61);
    B34 = ROTL((A43 ^ D3), 56);
    B04 = ROTL((A44 ^ D4), 14);
    A00 = B00 ^ ((~B01) & B02);
    A01 = B01 ^ ((~B02) & B03);
    A02 = B02 ^ ((~B03) & B04);
    A03 = B03 ^ ((~B04) & B00);
    A04 = B04 ^ ((~B00) & B01);
    A10 = B10 ^ ((~B11) & B12);
    A11 = B11 ^ ((~B12) & B13);
    A12 = B12 ^ ((~B13) & B14);
    A13 = B13 ^ ((~B14) & B10);
    A14 = B14 ^ ((~B10) & B11);
    A20 = B20 ^ ((~B21) & B22);
    A21 = B21 ^ ((~B22) & B23);
    A22 = B22 ^ ((~B23) & B24);
    A23 = B23 ^ ((~B24) & B20);
    A24 = B24 ^ ((~B20) & B21);
    A30 = B30 ^ ((~B31) & B32);
    A31 = B31 ^ ((~B32) & B33);
    A32 = B32 ^ ((~B33) & B34);
    A33 = B33 ^ ((~B34) & B30);
    A34 = B34 ^ ((~B30) & B31);
    A40 = B40 ^ ((~B41) & B42);
    A41 = B41 ^ ((~B42) & B43);
    A42 = B42 ^ ((~B43) & B44);
    A43 = B43 ^ ((~B44) & B40);
    A44 = B44 ^ ((~B40) & B41);
    A00 ^= RC[r];
  }
  st[0] = A00; st[1] = A01; st[2] = A02; st[3] = A03; st[4] = A04;
  st[5] = A10; st[6] = A11; st[7] = A12; st[8] = A13; st[9] = A14;
  st[10] = A20; st[11] = A21; st[12] = A22; st[13] = A23; st[14] = A24;
  st[15] = A30; st[16] = A31; st[17] = A32; st[18] = A33; st[19] = A34;
  st[20] = A40; st[21] = A41; st[22] = A42; st[23] = A43; st[24] = A44;
}

static inline void xor_byte(uint64_t *s, size_t i, uint8_t b) { s[i >> 3] ^= (uint64_t)b << (8 * (i & 7)); }
static inline uint8_t get_byte(const uint64_t *s, size_t i) { return (uint8_t)(s[i >> 3] >> (8 * (i & 7))); }

static void x_init(agility_keccak *k, size_t rate) {
    memset(k->s, 0, sizeof k->s);
    k->pos = 0;
    k->rate = rate;
    k->squeezing = 0;
}

static void x_absorb(agility_keccak *k, const uint8_t *d, size_t n) {
    for (size_t i = 0; i < n; i++) {
        xor_byte(k->s, k->pos++, d[i]);
        if (k->pos == k->rate) { keccakf(k->s); k->pos = 0; }
    }
}

static void x_squeeze(agility_keccak *k, uint8_t *out, size_t n) {
    if (!k->squeezing) {
        xor_byte(k->s, k->pos, 0x1F);
        xor_byte(k->s, k->rate - 1, 0x80);
        keccakf(k->s);
        k->pos = 0;
        k->squeezing = 1;
    }
    while (n > 0) {
        if (k->pos == k->rate) { keccakf(k->s); k->pos = 0; }
        if (k->pos == 0 && n >= k->rate) {
            memcpy(out, k->s, k->rate);
            out += k->rate;
            n -= k->rate;
            k->pos = k->rate;
            continue;
        }
        *out++ = get_byte(k->s, k->pos++);
        n--;
    }
}

void shake256_init(shake256 *c) { x_init(&c->k, 136); }
void shake256_reset(shake256 *c) { x_init(&c->k, 136); }
void shake256_update(shake256 *c, const uint8_t *d, size_t n) { x_absorb(&c->k, d, n); }
void shake256_digestfinal(shake256 *c, uint8_t *o, size_t n) { x_squeeze(&c->k, o, n); }
void shake256_squeeze(shake256 *c, uint8_t *o, size_t n) { x_squeeze(&c->k, o, n); }
void shake256_free(shake256 *c) { memset(c, 0, sizeof *c); }

void shake128_init(shake128 *c) { x_init(&c->k, 168); }
void shake128_update(shake128 *c, const uint8_t *d, size_t n) { x_absorb(&c->k, d, n); }
void shake128_digestfinal(shake128 *c, uint8_t *o, size_t n) { x_squeeze(&c->k, o, n); }
void shake128_free(shake128 *c) { memset(c, 0, sizeof *c); }
