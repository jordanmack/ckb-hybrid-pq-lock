# Formal verification report

Status: bounded proofs complete (2026-11-28). No bug was found in the lock logic.

## Claim

For the deployed lock (code hash `0x2635ea5e…7e0f`), these are machine-checked:

> The lock exits with 0 only if all of these hold:
> - The first group witness is valid `WitnessArgs` with a lock field of exactly 29,484 bytes.
> - The two public keys in that field hash to the 32-byte args.
> - HAETAE-5 and QR-UOV **both** accept their signatures over the same 32-byte message.
>
> The message is fed with exactly the witnesses that `secp256k1_blake160_sighash_all` uses, in the same order and format, with the lock field read as zeros.

The proofs are **bounded**. They hold for the sizes and counts listed in [Bounds](#bounds), and they assume the [trusted base](#trusted-base). They cover our own code only.

## How to check

```
make verify          # all proofs and the model cross-check (about 13 minutes, up to 4 GB per proof)
make verify-mutants  # 23 deliberate bugs; each must be caught (about 18 minutes)
```

Each proof runs alone in a `systemd-run --user` unit with `MemoryMax=16G` and no swap, at `ionice -c3 nice -n19`. Kani 0.68.0 (with CBMC 6.11.0) is installed with `cargo install --locked kani-verifier` and `cargo kani setup`.

## Results

Record run of `make verify` (`docs/formal-verification/timing/proofs.log`):

| Proof | What it proves | Peak RAM | Time |
|---|---|---:|---:|
| `verify_lock_exact_decision` | `verify_lock` returns Ok exactly when args are 32 bytes, the lock is 29,484 bytes, the hash of the two key slices equals args, and both verifiers return true. Each verifier gets its exact slice and the same message. Errors come in the order of exit codes 20, 22, 23, 24, 25. | 237 MB | 7 s |
| `error_codes_distinct_and_nonzero` | The six lock exit codes are different from each other and from 0, 10, and 11. | 52 MB | 1 s |
| `small_witness_any_bytes` | `lock_range` on every witness of 0 to 40 bytes: no panic, always an error. | 318 MB | 8 s |
| `full_size_lock_only` | `lock_range` on witnesses of exactly 20 + 29,484 bytes with any header: on success, the range is in bounds, 29,484 bytes long, and at the offsets in the header. The error kind matches the molecule result. | 3.6 GB | 89 s |
| `full_size_with_tail` | The same for lengths up to 8 bytes longer (input_type and output_type fields, or junk). | 3.6 GB | 90 s |
| `near_size_witness_too_short_rejected` | Witnesses 1 to 8 bytes too short for a lock are rejected. | 3.4 GB | 71 s |
| `add_witness_format` | A witness is hashed as `length (u64 LE) || bytes`. | 205 MB | 5 s |
| `zeroed_witness_equals_zeroed_copy` | Hashing a witness with a zeroed range feeds the same bytes as hashing a copy with that range set to zero (witness up to 8 bytes, any range). | 3.2 GB | 138 s |
| `zeroed_witness_real_size` | For a real-size lock, the zero loop feeds exactly 29,484 zero bytes, in chunks of at most 256, between the prefix and the suffix. | 767 MB | 19 s |
| `entry_accepts_only_with_exact_sighash` | `program_entry` exits 0 only if no syscall failed, the first witness parsed, and `verify_lock` accepted. The hash is fed the first group witness (lock zeroed), the other group witnesses in group order, then every input witness from the input count on. | 4.0 GB | 91 s |
| `entry_exit_codes` | Syscall failures give exit code 10, a missing first witness 11, and a bad witness 21. No other codes are possible. | 2.3 GB | 59 s |
| `entry_passes_args_unchanged` | Wrong-length args reach `verify_lock` unchanged and give exit code 20. | 1.8 GB | 49 s |
| `keccak_round_equals_fips202` | One round of our Keccak equals the FIPS 202 round function, for every state and every round number. | 29 MB | 13 s |
| `keccakf_loop_wrapper_1_round`, `_2_rounds` | The real `keccakf` loop wrapper equals applying that round function in order (see note 1). | 57 MB | 36 s |
| `round_constants_equal_fips202` | All 24 round constants equal FIPS 202 Algorithm 5. | 323 MB | 7 s |
| `sponge_shake256_mu_16+32_to_64` | Our SHAKE256 equals the FIPS 202 sponge for the QR-UOV message hash (16 + 32 bytes in, 64 out). | 22 MB | 1 s |
| `sponge_shake256_hash_64+16_to_82` | The same for the QR-UOV salt hash, including state reuse after `shake256_reset`. | 34 MB | 1 s |
| `sponge_shake128_pi1_16+2_to_4267` | Our SHAKE128 equals the FIPS 202 sponge for the QR-UOV public key stream (4,267 bytes out). | 2.4 GB | 83 s |
| `sponge_shake128_pi2_16+2_to_2916` | The same for the 2,916-byte stream. | 1.1 GB | 21 s |
| `haetae_glue_verify_contract` | The HAETAE wrapper passes its buffers through unchanged, returns the library answer unchanged, and does no out-of-bounds access. | 22 MB | under 1 s |
| `qruov_glue_verify_contract` | The QR-UOV wrapper rejects a wrong signature length without reading. It splits the key and signature at the documented offsets, and returns 0 only when the packed `s` decoded and `qruov_verify` returned true. | 22 MB | under 1 s |
| `riscv_memchr_correct` | Our `memchr` returns the first match or NULL and reads only `s[0..n)`. | 7 MB | under 1 s |

There are also two native tests, which are not proofs:

- `keccakf_24_rounds_vs_haetae_keccak`: our 24-round `keccakf` equals HAETAE's separate Keccak-f[1600] on 100,000 states.
- `tests/molecule_model.rs`: the molecule model equals the real molecule check on about 240,000 inputs. These are every input of up to 3 bytes, a grid of 4-byte inputs, 20,000 valid witnesses, and 200,000 changed witnesses.

Every Kani proof also proves at least one `cover` property, for example "accept is reachable". So no proof passes only because its assumptions rule out every case.

Note 1. A full 24-round symbolic proof of `keccakf` timed out after 20 minutes. Instead, the 24-round claim combines four checks:

- The round proof covers the loop body for every round number.
- The wrapper proofs cover the state load, the loop, and the state store, for 1 and 2 rounds.
- `gen.py` checks that the only loop in `keccakf` is `for (int r = 0; r < 24; r++)`.
- The native test compares the full function with an independent implementation.

## Mutation checks

`make verify-mutants` copies the repository to `/tmp` and puts one bug into the copy. It then requires the matching proof to fail on a real check; a build error, out-of-memory kill, or timeout does not count. The real source is never edited. All 23 mutants were caught:

| Area | Bugs added (each caught) |
|---|---|
| `verify_lock` | QR-UOV check skipped; OR instead of AND; key hash check skipped; only the HAETAE key hashed; signature slice moved by 1 byte; two exit codes the same |
| `lock_range` | lock length checked with `<` instead of `!=`; range moved by 4 bytes |
| `SighashAll` | wrong length prefix; suffix after the lock dropped; zero chunks of wrong size |
| `program_entry` | extra input witnesses not hashed; other group witnesses not hashed; extra witnesses start one late; witness syscall error treated as end; missing first witness accepted |
| C glue | QR-UOV result inverted; QR-UOV `s` decode check skipped; HAETAE context length dropped |
| SHAKE, `memchr` | one rotation constant; one round constant; padding byte `0x1F` changed to `0x06`; `memchr` reads 1 byte too far |

## Bounds

| Item | Bound in the proofs | Why it is enough |
|---|---|---|
| Hybrid signing groups per transaction | 1 or 2 | Each group uses about 32.7M cycles and the block limit is 70M, so a third group cannot run. |
| Inputs | up to 4 | The loops treat each index the same way; the proof covers 0, 1, and many extra witnesses. |
| Witnesses | up to 6 | Same reason. |
| Group input positions | any 2 of the inputs, in order | Covers a group at the start, in the middle, and at the end. |
| First witness length | 0 to 40 bytes, and 29,496 to 29,512 bytes | Lengths 41 to 29,495 are not proved (see Limits). |
| Args length | 0 to 64 bytes in `verify_lock`; 20 and 32 bytes through `program_entry` | `program_entry` only passes args through; `verify_lock` checks the length. |
| Zeroed-witness equality | witnesses up to 8 bytes, any zeroed range; plus the exact real size | The real-size proof covers the chunk loop at 29,484 bytes. |
| SHAKE | the exact call shapes on the QR-UOV verify path | `gen.py` reads them from the QR-UOV source and fails if the calls change. |

## Trusted base

The proofs assume each item below. Each one is either upstream code or a model, so a mistake in it is not caught.

| # | Assumption | Evidence |
|---|---|---|
| T1 | HAETAE `crypto_sign_verify` reads only `sig[0..2948)`, `pk[0..2080)`, the message, and the context, has no reachable undefined behavior, and returns 0 only when all checks pass | Code audit with line references, and about 25,000 fuzz calls under AddressSanitizer and UndefinedBehaviorSanitizer (clang 21 and gcc 15), with no reports |
| T2 | QR-UOV `load_fq_checked` and `qruov_verify` read only the documented ranges and return as documented | The same audit and about 16,000 fuzz calls, with no reports |
| T3 | Neither library keeps mutable global state | Audit: `qruov_init` is empty, and the rANS tables are never written |
| T4 | `models::witness_args_verify` gives the same answer as molecule's `WitnessArgsReader::verify(_, false)` | It follows the generated code step by step, and `tests/molecule_model.rs` checks it on about 240,000 inputs |
| T5 | blake2b-ref is a correct BLAKE2b and is a function of its input | Widely used; the proofs check only the bytes fed to it |
| T6 | The ckb-std syscall wrappers return the transaction data that the node gives | Upstream code |
| T7 | rustc and clang 21 compile the code correctly for RV64 | Not checked |
| T8 | The CKB node and CKB-VM run the binary as specified | Not checked |

A QR-UOV signature does not bind every byte of its public key. Some 1-byte changes to the P3 part still verify, about 1 in 100 random tries. This is normal for UOV schemes. The lock is safe because args hold the hash of both whole public keys, which `verify_lock_exact_decision` proves is checked. No proof claims "accept implies this exact QR-UOV key".

## Limits

- **Unproved witness lengths:** the first witness lengths from 41 to 29,495 bytes are not proved. A 29,484-byte lock field cannot fit in those lengths, so the lock should reject them, but no proof shows that it rejects them without a panic. The proofs ran out of memory at those sizes.
- **Proof models:** in the `program_entry` proofs, `lock_range` and `verify_lock` are replaced by models of the contracts that the other proofs establish. This is compositional reasoning; the proofs do not run these functions together in one proof.
- **Keccak:** the 24-round claim combines several checks (see note 1). It is not one proof.
- **Scope:** the HAETAE and QR-UOV math, the signer, the CLI, and the keygen and sign paths are out of scope.
- **Upgrade risk:** the code cell uses Type ID, so the deployer key can replace the lock code. This is known and accepted for this demo.

## Changes to the lock

The proofs found no bug, so the lock logic did not change. Later the project was renamed. The rename changed only the source paths stored in the binary, so the code cell was upgraded with Type ID (same code hash), all testnet examples were replayed (`docs/testnet-examples.md`), and `make verify` and `make verify-mutants` were run again on the renamed source. `scripts/check_deployment.py` shows that the on-chain binary equals the local build.

## Files

- `verification/kani/src/lib.rs`: the Kani proofs.
- `verification/kani/src/models.rs`: the molecule model.
- `verification/kani/tests/molecule_model.rs`: the model cross-check.
- `verification/cbmc/`: the CBMC harnesses. `gen.py` generates inputs from the real C source.
- `verification/run.sh`: runs every proof under a memory cap.
- `verification/mutants.sh`: the mutation checks.
- `docs/formal-verification/timing.md`: how long the work took (`scripts/fv_timing_report.py` builds it from the logs).
