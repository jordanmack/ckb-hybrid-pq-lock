# ADR 0001: Hybrid post-quantum signature for ckb-hybrid-pq-lock

- Status: Accepted
- Date: 2026-11-25

## Decision

The lock requires two valid signatures over the same signing message (AND logic):

1. **HAETAE-5** (module lattice, KpqC winner, NIST level 5).
2. **QR-UOV level 1, parameter set `1q127L3`, SHAKE public-seed expansion** (multivariate, NIST on-ramp Round 3).

The lock fails if either signature is invalid.

## Goals

- Post-quantum security.
- Algorithms that no other blockchain uses (none found in searches on 2026-11-25).
- No known vulnerabilities as of 2026-11-25.
- Fit CKB's default transaction pool limit (`max_tx_verify_cycles`, 70M cycles).

## Why a hybrid

The two schemes rest on unrelated hard problems (lattices and multivariate quadratic equations). An attacker must break both. QR-UOV is the lower-level half; its job is to protect against a break of lattice math.

## Measured cost on CKB-VM (ckb-debugger 1.1.2, signature verify only)

| Scheme | Cycles | Public key | Signature |
|---|---|---|---|
| HAETAE-5 | 2.50M | 2,080 B | 2,948 B |
| QR-UOV 1q127L3 (SHAKE) | 27.3M | 24,256 B | 200 B |
| Total | about 30M | 26,336 B | 3,148 B |

The lock args hold a hash of both public keys. The witness carries both full public keys and both signatures.

## Sources for implementation

- HAETAE: C reference at https://github.com/CryptoLabInc/HAETAE (v1.1.2 measured; confirm v1.2.0 verify is unchanged).
- QR-UOV: Round 3 code at https://github.com/qruov/round3 (`opt` implementation, `PRG_IS_AES=0`). It needs SHAKE in place of OpenSSL.
- Signing message: follow `secp256k1_blake160_sighash_all` from `nervosnetwork/ckb-system-scripts` (blake2b, `ckb-default-hash` personalization).

## Rejected options

- QR-UOV level 3 and level 5: 82M to 2,074M cycles, over the 70M limit.
- FAEST: 308M cycles or more.
- SQIsign: 339M cycles, and Quillon Graph uses it.
- AIMer v3: earlier versions were broken several times.
- jq255e as the second scheme: classical only.
