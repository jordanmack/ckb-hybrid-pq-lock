# Deployment records

- `hybrid-lock.json`: the live testnet deployment of `ckb-agility-lock` (Type ID, upgradable). The CLI reads it.
  - Check it against the local build: `scripts/check_deployment.py`.
  - Upgrade: `agility build-deploy --upgrade <tx_hash>:<index> ...` spends the current code cell and keeps the same Type ID, so the code hash and all addresses stay the same.
- The earlier offckb records (`scripts.json`, `testnet/ckb-agility-lock/`) described the template sample contract at `0x91e7…df9e:0`. That cell was spent by the hybrid lock deploy tx, so the records were removed (see git history and `docs/reviews/2026-11-26-lock-review.md`, finding F1).
