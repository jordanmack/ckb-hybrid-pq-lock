# Lock code review, 2026-11-26

- Reviewer: independent subagent (security code review), run before the testnet deploy.
- Scope: `contracts/ckb-agility-lock`, `crates/agility-lock-core`, `crates/agility-crypto` (Rust, C glue, build), and the tests.
- Method: read the code and compare it with `secp256k1_blake160_sighash_all.c`; run the test suite; run extra negative cases against the built binary.

## Verdict

No way was found to unlock the lock without both a valid HAETAE-5 signature and a valid QR-UOV signature. The signing message matches `secp256k1_blake160_sighash_all` in every case checked. FFI lengths are checked before every C call.

## Findings and actions

| ID | Severity | Finding | Action |
|---|---|---|---|
| F1 | High | The recorded testnet deployment (`deployment/scripts.json`, tx `0x91e7…df9e:0`) is the template sample contract, which always returns 0. Any cell locked with its code hash can be spent by anyone. | Fixed by the deploy step: that cell is spent (its CKB reclaimed), the hybrid lock is deployed with Type ID, and the old records are replaced by `deployment/hybrid-lock.json`. No funds were ever locked with the sample code hash. |
| F2 | Low | The `randombytes` stub returned an error, but upstream callers ignore it, so an unseeded call would sign with a fixed seed. | Fixed: the stub now traps (`__builtin_trap`). |
| F3 | Low | Cycle headroom: 2 hybrid groups use 65.4M of the 70M default limit. 3 groups cannot fit. Large extra witnesses push 2 groups over. | Documented in `README.md` (limits). Added test `two_groups_with_large_extra_witness_exceed_cycle_limit`. |
| F4 | Low | Missing negative tests (input_type/output_type changes, zero signatures, non-WitnessArgs witness, missing lock field, 33-byte args); tests could run against a stale `build/`. | Fixed: added tests for each case and `built_lock_binary_is_fresh`. |
| F5 | Info | KAT vectors ran only natively, not on the RISC-V build. The binary needs the B extension, so `hash_type` `data` (VM v0) cannot run it. | Fixed: added the test-only `kat-verifier` contract and tests that verify both official KAT vectors inside CKB-VM. Documented the hash type limit in `README.md`. |
| F6 | Info | A comment said the empty context matches the HAETAE KAT; the KAT uses a 20-byte context. | Fixed the comment. |
| F7 | Info | Seeds and secret keys are not wiped on drop; the key file stores seeds in plain text. | Accepted for this demo: key files are written with mode 600 and are testnet only. Not fixed. |
