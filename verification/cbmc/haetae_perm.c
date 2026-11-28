/* Exposes HAETAE's static Keccak-f[1600] for the differential test. */
#include "fips202.c"
void haetae_perm(uint64_t st[25]) { KeccakF1600_StatePermute(st); }
