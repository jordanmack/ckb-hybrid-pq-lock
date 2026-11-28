# ckb-hybrid-pq-lock

A CKB lock script that stays safe if quantum computers break today's signatures.

To spend a cell, you must give two post-quantum signatures, and both must be valid:

- **HAETAE-5** (lattice based, NIST level 5)
- **QR-UOV 1q127L3** (multivariate, SHAKE)

These two schemes rest on unrelated math, so an attacker must break both.

**Status:** demo on CKB testnet. Not audited. Do not use it with real funds.

## Proof it works

- [Testnet examples](docs/testnet-examples.md): 8 live transactions and 4 rejected attempts.
- [Formal verification](docs/formal-verification/report.md): bounded machine-checked proofs of the lock logic.
- [Why these two schemes](docs/adr/0001-hybrid-pq-signature.md).

## Quick start

```sh
make build test     # build the lock and run the tests
make verify         # run the formal proofs (about 13 minutes)
```

The witness format, limits, layout, and CLI are in [docs/lock.md](docs/lock.md).

*Bootstrapped with [ckb-script-templates](https://github.com/nervosnetwork/ckb-script-templates).*
