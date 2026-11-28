# ckb-agility

A demo CKB lock script that needs two post-quantum signatures to unlock: **HAETAE-5** (lattice) AND **QR-UOV 1q127L3** with the SHAKE PRG (multivariate). Testnet only. Not audited.

See `docs/adr/0001-hybrid-pq-signature.md` for why these two schemes were chosen.

## Layout

| Path | What it is |
|---|---|
| `contracts/ckb-agility-lock` | The on-chain lock (RISC-V, ckb-std). |
| `contracts/kat-verifier` | Test-only program that runs the official KAT vectors in CKB-VM. Never deploy it. |
| `crates/agility-crypto` | Rust bindings over the official HAETAE and QR-UOV C code (`c/`, see `c/PATCHES.md`). |
| `crates/agility-lock-core` | Shared lock logic: signing message, witness layout, args hash, verify, and the off-chain signer. |
| `crates/agility-cli` | The `agility` command-line tool for testnet. |
| `tests` | ckb-testtool tests that run the built lock binary. |
| `deployment/hybrid-lock.json` | The testnet deployment record used by the CLI. |
| `verification` | Bounded formal proofs (Kani and CBMC). Run `make verify` and `make verify-mutants`; each proof runs alone under a memory cap. Results: `docs/formal-verification/report.md`. |
| `docs/` | ADR, review, testnet examples, timing, formal verification plan. |

## Lock format

- **Lock args:** `blake2b_256(haetae_pk || qruov_pk)` with the `ckb-default-hash` personalization (32 bytes).
- **Witness:** the first witness of the script group is a `WitnessArgs` whose `lock` is `haetae_pk (2,080) || qruov_pk (24,256) || haetae_sig (2,948) || qruov_sig (200)`, 29,484 bytes in total.
- **Message:** the same algorithm as `secp256k1_blake160_sighash_all`. The lock field is zero-filled to 29,484 bytes while hashing. HAETAE signs with the empty context string.
- **Exit codes:** 0 ok; 10 syscall; 11 no witness; 20 args length; 21 witness encoding; 22 lock length; 23 public key hash; 24 HAETAE signature; 25 QR-UOV signature.

## Limits

- **Cycles:** one hybrid group costs about 32.7M cycles. The default node limit (`max_tx_verify_cycles`) is 70M per transaction. So use at most **2 hybrid groups per transaction**, with only small witnesses beyond the inputs. Two groups cost about 65.4M.
- **Hash type:** the binary uses the RISC-V B extension. Reference it with `hash_type` `type` (as deployed), `data1`, or `data2`. Never use `data`: CKB-VM version 0 cannot run it, so cells locked that way could never be spent.
- **Size:** each hybrid group adds about 29.5 KB of witness.
- **Keys:** key files hold the two 32-byte seeds in plain text (mode 600). Testnet use only.

## Build and test

Every command runs at low priority. `scripts/timed` adds `ionice -c3 nice -n19` and logs the build time to `docs/timing/compile.log`. `scripts/timing_report.py` writes `docs/build-timing.md` from that log.

```sh
scripts/timed "make build test clippy" make build test clippy
```

## CLI

```sh
cargo build -p agility-cli --release
A=target/release/agility
$A keygen --out ~/.config/ckb-agility/alice.hybrid
$A address --key ~/.config/ckb-agility/alice.hybrid
$A balance <address>
$A build-transfer --from hybrid:<key> --to <address>:<CKB> --out /tmp/tx.json
$A sign --tx /tmp/tx.json --key hybrid:<key>
$A dry-run --tx /tmp/tx.json      # node checks it, nothing is broadcast
$A send --tx /tmp/tx.json --wait
```

*This project was bootstrapped with [ckb-script-templates].*

[ckb-script-templates]: https://github.com/nervosnetwork/ckb-script-templates
