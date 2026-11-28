# Formal verification plan

Status: done (2026-11-28). The results are in `report.md`. This file keeps the original plan and the spike measurements; paths moved from `verification/spike/` to `verification/`.

## Goal

A public demonstration: machine-checked proofs that **our own code** in the hybrid lock is correct. The HAETAE and QR-UOV libraries, molecule, blake2b, and ckb-std are trusted and described by written contracts.

The core claim to prove:

> The lock returns 0 only if the witness parses as `WitnessArgs` with a lock field of exactly 29,484 bytes, the two public keys in it hash to the 32-byte args, and **both** HAETAE-5 and QR-UOV verify over the sighash-all message. The message is built from exactly the witnesses that `secp256k1_blake160_sighash_all` uses, with the lock field zeroed.

The Type ID upgrade risk (the deployer key can replace the code) is known and out of scope for this demo.

## Scope decision

| In scope (proved) | Tool |
|---|---|
| `verify_lock`: Ok only if args are 32 bytes, the lock is 29,484 bytes, the key hash matches, and both verifiers return true; each verifier gets the right slice and length | Kani |
| `lock_range`: no panic; the returned range is in bounds, 29,484 bytes long, and starts at byte 20 | Kani |
| `SighashAll::add_zeroed_witness`: feeds the hash the same bytes as hashing a copy with the range zeroed | Kani |
| `program_entry` (`main.rs`): success implies both verifiers passed; the hash order is group witnesses 0..g, then input witnesses from `inputs_len` onward | Kani |
| `haetae_glue.c`, `qruov_glue.c` verify wrappers: memory safety; each library call gets the right buffers; 0 is returned only when the library said yes | CBMC |
| `prim_shake.c` (our SHAKE): each Keccak round equals the FIPS 202 round; round constants equal FIPS 202 Algorithm 5; the sponge equals FIPS 202 for every call shape on the QR-UOV verify path | CBMC |
| `riscv_libc.c` `memchr`: correct and in bounds | CBMC |

Out of scope: the library math, compiled-binary equivalence, CKB-VM itself, the signing and keygen paths, and the CLI.

## Trusted base (contracts)

Each item is an assumption. The proof is only as good as these.

| # | Assumption | Evidence so far |
|---|---|---|
| T1 | `crypto_sign_verify` (HAETAE) reads only `sig[0..2948)`, `pk[0..2080)`, `m`, `ctx`, returns 0 only when all checks pass, and has no attacker-reachable undefined behavior | Code audit with file:line evidence; about 25,000 sanitizer-checked fuzz calls (ASan + UBSan, clang 21 and gcc 15), no reports |
| T2 | `qruov_verify` and `load_fq_checked` read only the documented ranges; P3 chunks cover exactly `pk[16..24256)`; return values as documented | Same audit and about 16,000 fuzz calls, no reports |
| T3 | Neither library keeps mutable global state | Audit: `qruov_init` is empty; rANS tables are never written |
| T4 | molecule's `WitnessArgsReader::verify` accepts exactly the inputs that our model in `lock_range_model` accepts | Not yet checked (see work item W2) |
| T5 | blake2b-ref is a correct BLAKE2b and behaves as a function | Widely used; not checked here |
| T6 | ckb-std syscall wrappers return the transaction data the node provides | Upstream; not checked here |
| T7 | The compiler (rustc, clang 21) translates the code correctly for RV64 | Not checked |

Audit note: a QR-UOV signature does not bind every byte of P3. Some one-byte P3 changes still verify (about 1 in 100 random tries). This is normal for UOV, and the lock is safe because args bind the hash of both whole public keys. So no contract may claim "accept implies this exact QR-UOV public key".

## Spike results

All results come from `verification/spike/run.sh`. Each proof ran alone with a 4 GB cap and no swap.

| Proof | Result | Peak RAM | Time |
|---|---|---|---|
| kani `verify_lock_core::ok_implies_both_signatures` | pass | 575 MB | 12 s |
| kani `verify_lock_full::verify_lock_full_size` | pass | 182 MB | 4 s |
| kani `lock_range_model::lock_range_full_size_symbolic_header` | pass | 2.4 GB | 43 s |
| kani `zeroed_witness::zeroed_equals_plain_on_zeroed_copy` | pass | 2.2 GB | 78 s |
| kani `program_entry_model::entry_success_implies_both_and_sighash_order` | pass | 1.4 GB | 37 s |
| cbmc `keccak_round_equals_fips202` | pass | 29 MB | 13 s |
| cbmc `round_constants_equal_fips202` | pass | 323 MB | 7 s |
| cbmc sponge, 4 QR-UOV call shapes (largest: SHAKE128, 4,267 bytes out) | pass | up to 2.4 GB | up to 85 s |
| cbmc `haetae_glue_verify_contract` | pass | 7 MB | under 1 s |
| cbmc `qruov_glue_verify_contract` | pass | 18 MB | under 1 s |
| cbmc `riscv_memchr_correct` | pass | 7 MB | under 1 s |

Mutation checks (each must fail, and each did):

- One wrong Keccak rotation constant fails the round proof.
- A wrong SHAKE padding byte fails the sponge proof.
- An inverted QR-UOV result in the glue fails the glue proof.
- A copy of `main.rs` that skips hashing the extra witnesses fails the `program_entry` proof.

## Memory findings

The first spike ran CBMC without a cap. It reached 27.9 GB and was killed by the kernel. The measurements show:

- **Too large for any cap tried (up to 20 GB):** molecule's real `WitnessArgsReader::verify` with any symbolic header byte, even on an 8-byte witness. It is also too large with an all-concrete witness of 1 KB or more. Its error values build `String`s, and its offset check builds a `Vec`.
- **Too large at 3 GB:** real blake2b inside Kani, even for a 32-byte input.
- **Works:** the same `WitnessArgs` logic written without strings fits in 2.8 GB at full size. So the plan replaces molecule and blake2b with models (T4, T5) and proves our code against those models.
- Symbolic lengths in the SHAKE sponge do not fit in 3 GB. The QR-UOV verify path uses fixed lengths only, so the proofs fix each call shape and keep the data symbolic.

Rules for every proof run:

1. Run each proof alone in a `systemd-run --user` unit with `MemoryMax=4G` and `MemorySwapMax=0`, at `ionice -c3 nice -n19`. `run.sh` does this.
2. No proof may need more than 4 GB. A proof that needs more must be split or modeled.
3. Do not run proofs in parallel.

## Code changes needed

None for the lock found so far. Kani stubs the real `program_entry` through the existing `library` feature, and the syscalls through `#[kani::stub]`. So no refactor and no redeploy are planned.

If a proof finds a bug that needs a lock change:

1. Fix it, rebuild, and run `make build test`.
2. Upgrade the code cell with Type ID (`agility build-deploy --upgrade`). The code hash stays the same, so the addresses stay the same.
3. Replay all previous testnet examples on the new code: 2 each of basic, several inputs from one address, two hybrid addresses, and mixed with secp256k1, plus the 4 rejected dry-runs. Record them in `docs/testnet-examples.json` and `.md`, then run `scripts/check_examples.py`.

## Implementation work items

| ID | Work | Estimate |
|---|---|---|
| W1 | Move the spike to `verification/kani` and `verification/cbmc`. Add `make verify` (runs `run.sh`). Keep each proof under 4 GB. | 1 day |
| W2 | Check T4 with a native differential test: the molecule model against the real `WitnessArgsReader::verify` on many random and edge-case witnesses. | 1 day |
| W3 | Replace the `MaybeUninit::zeroed` hasher stub with a cleaner seam, or document why it is sound. Add `lock_range` cases for witnesses with `input_type`/`output_type` fields. | 1 to 2 days |
| W4 | Extend the `program_entry` proof: syscall errors (exit codes 10 and 11), args lengths, the first-witness error paths, and an argument that the bounds (2 groups, 3 inputs, 4 witnesses) cover the logic. | 2 days |
| W5 | Glue: also prove the keygen and sign wrappers are memory safe (optional; off the lock path). Check the empty-context pointer issue (Rust passes a dangling non-null pointer with length 0 to `memcpy`). | 1 day |
| W6 | SHAKE: prove one full `keccakf` call equals 24 spec rounds (the round proof covers the loop body). Generate the list of SHAKE call shapes from the QR-UOV source so it cannot drift. | 1 to 2 days |
| W7 | Write `docs/formal-verification/report.md`: the claim, the proof list, the trusted base, the run log, and the mutation checks, for public readers. | 1 day |

Total: about 2 weeks. This replaces the earlier estimate of 2 to 4 weeks, because the spike removed the main unknowns (stubbing works, memory fits, no refactor).

## Tool versions

- Kani 0.68.0 with CBMC 6.11.0, installed with `cargo install --locked kani-verifier` and `cargo kani setup`. Kani uses its own nightly toolchain; the repository's pinned 1.95.0 toolchain does not block it.
- Commands in `verification/spike/run.sh`.
