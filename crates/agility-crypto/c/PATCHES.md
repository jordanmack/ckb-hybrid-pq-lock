# Vendored C code and local changes

## HAETAE 1.1.2 (MIT, see `haetae/LICENSE`)

- Source: `HAETAE.zip` from https://github.com/CryptoLabInc/HAETAE (repo pushed 2026-02-05), `reference_implementation/`.
- Not vendored: `src/randombytes.c`, `benchmark/`, `test/`, CMake files.
- Changes (compiler warnings only; KAT tests confirm identical output):
  - `src/sign.c`, `crypto_sign_verify`: removed the unused local `size_t i;`.
  - `src/polyvec.c`: removed the unused static function `minmaxmask`.
  - `src/sampler.c`, `sample_gauss`: removed the unused counter `cnt`.

## QR-UOV Round 3 (0BSD, see `qruov/LICENSE`)

- Source: https://github.com/qruov/round3 at commit `bd284d2dc7af0482c398fb29dd7dc4eb821e107c`, `src/` and `src/opt/`.
- Not vendored: the NIST files `PQCgenKAT_sign.c`, `rng.c`, `rng.h`, `api.h`; the OpenSSL-based `prim.c` and `prim.h`; `sign.c` (needs the NIST RNG); `ref/` and `avx2/`.
- No changes to vendored files.

## Glue (this project)

- `glue/prim.h`, `glue/prim_shake.c`: portable SHAKE128/256 in place of OpenSSL EVP. Symbols are renamed (`agility_q_*`) so they do not clash with HAETAE's `fips202.c`.
- `glue/qruov_glue.c`: seeded key generation and signing with the same byte formats as upstream `sign.c`.
- `glue/haetae_glue.c`: seeded wrappers and a failing `randombytes` stub (only the unseeded upstream API calls it).
- `glue/libc/`: minimal freestanding headers (`string.h`, `stdlib.h`, `stdio.h`, `inttypes.h`) for the RISC-V build; `glue/riscv_libc.c` provides `memchr`.
