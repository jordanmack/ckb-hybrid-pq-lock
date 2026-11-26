# Testnet examples

All transactions are on the public CKB testnet and were built, signed, dry-run, and sent with the `agility` CLI. The data behind this page is `docs/testnet-examples.json`; `scripts/check_examples.py` checks every entry against the chain.

- Hybrid lock code hash: `0x2635ea5ec15a33de1d3d1166295997005c922c2339604563c1f53f02974b7e0f` (hash type `type`, Type ID).
- Code cell: `0x8ace5598c3db2a59b0e3a831b28f545e20549c26b36414e278b46cd53b5a211d:0`.
- Test keys: Alice, Bob, Carol, and Dave are hybrid keys made with `agility keygen`. The deployer is a secp256k1 key.

## Basic send and receive

| Tx | What it shows |
|---|---|
| [`0x566b9adc…ebba8d`](https://testnet.explorer.nervos.org/transaction/0x566b9adc9db439fa2e5d537602edf5d037709bf8c2c0fa0a4d6901bf56ebba8d) | Alice (hybrid, 1 input) pays 500 CKB to Carol; change back to Alice. |
| [`0xe9820479…5b5951`](https://testnet.explorer.nervos.org/transaction/0xe9820479547277b4b2c7a4a880141d0c80c9b8e5194420c84c54cdaf0b5b5951) | Carol spends the cell she received from Alice: 200 CKB back to Alice. |

## Several inputs from one hybrid address

| Tx | What it shows |
|---|---|
| [`0x81597bd4…0ffcca`](https://testnet.explorer.nervos.org/transaction/0x81597bd4ab0e70edd01818aa4eb15c1cd02268443be7852bea6f958f300ffcca) | Alice spends 3 of her cells in one tx with one signature pair (witnesses 1 and 2 empty); 2,500 CKB to Dave. |
| [`0x1b417dcb…8dbd1f`](https://testnet.explorer.nervos.org/transaction/0x1b417dcb8ba297d816fdf8fb29611ee2882d79fd07a312c54f1fe95b6c8dbd1f) | Dave spends 3 of his cells with one signature pair; 3,000 CKB to Bob. |

## Two hybrid addresses in one transaction

| Tx | What it shows |
|---|---|
| [`0xa1486b2b…1d1bb9`](https://testnet.explorer.nervos.org/transaction/0xa1486b2bbb9f908219f3c5fd06a7b876fb9e719fda741e6565d4cf5b521d1bb9) | Bob and Carol each sign their own input group; 1,500 CKB to Alice (about 59 KB, 65.4M cycles). |
| [`0xc9788d7c…58c8b4`](https://testnet.explorer.nervos.org/transaction/0xc9788d7c57087c4d383122346833150f6224f9bcae288f7cba9fd2bf0458c8b4) | Alice and Dave each sign their own input group; 1,000 CKB to Carol. |

## Hybrid inputs mixed with secp256k1 inputs

| Tx | What it shows |
|---|---|
| [`0x85b47c2d…5c1b0e`](https://testnet.explorer.nervos.org/transaction/0x85b47c2d981113250c788ffc693bc497b1a84e439cbe26134c8b5312725c1b0e) | Bob (hybrid, input 0) and the deployer (secp256k1, input 1) pay 1,200 CKB to Dave. |
| [`0x2dbf0ddf…2731b3`](https://testnet.explorer.nervos.org/transaction/0x2dbf0ddf7c1b806602356543a537b14e44ff15b414f658f0abca9da9ed2731b3) | Deployer (secp256k1, input 0) and Carol (hybrid, input 1) pay 800 CKB to Alice: the hybrid group is not first. |

## Rejected attempts (dry-run only)

The node cannot accept these, so they were checked with `agility dry-run` (the node's `test_tx_pool_accept` RPC, which never broadcasts). Each came from a valid signed transaction changed by `agility tamper`.

- Base: `0xc5a92e42ba3ab5077a1297a7d302edec8f158b52771401298645b6dee09cda84`. Valid signed Alice -> Bob 300 CKB; dry-run ACCEPTED (32,722,390 cycles) and never sent. The tampered copies come from it.

### haetae-sig

One bit of the HAETAE-5 signature flipped. Lock exit 24 (HAETAE signature).

- Tx hash: `0xc5a92e42ba3ab5077a1297a7d302edec8f158b52771401298645b6dee09cda84`
- Node error:

```text
jsonrpc error: `Server error: TransactionFailedToVerify: Verification failed Script(TransactionScriptError { source: Inputs[0].Lock, cause: ValidationFailure: see error code 24 on page https://nervosnetwork.github.io/ckb-script-error-codes/by-type-hash/2635ea5ec15a33de1d3d1166295997005c922c2339604563c1f53f02974b7e0f.html#24 })`
```

### qruov-sig

One bit of the QR-UOV signature flipped; HAETAE is still valid. Lock exit 25 (QR-UOV signature): proves the AND.

- Tx hash: `0xc5a92e42ba3ab5077a1297a7d302edec8f158b52771401298645b6dee09cda84`
- Node error:

```text
jsonrpc error: `Server error: TransactionFailedToVerify: Verification failed Script(TransactionScriptError { source: Inputs[0].Lock, cause: ValidationFailure: see error code 25 on page https://nervosnetwork.github.io/ckb-script-error-codes/by-type-hash/2635ea5ec15a33de1d3d1166295997005c922c2339604563c1f53f02974b7e0f.html#25 })`
```

### pubkey

One bit of the HAETAE public key flipped: keys no longer hash to the lock args. Lock exit 23.

- Tx hash: `0xc5a92e42ba3ab5077a1297a7d302edec8f158b52771401298645b6dee09cda84`
- Node error:

```text
jsonrpc error: `Server error: TransactionFailedToVerify: Verification failed Script(TransactionScriptError { source: Inputs[0].Lock, cause: ValidationFailure: see error code 23 on page https://nervosnetwork.github.io/ckb-script-error-codes/by-type-hash/2635ea5ec15a33de1d3d1166295997005c922c2339604563c1f53f02974b7e0f.html#23 })`
```

### output-capacity

Output 0 lowered by 1 CKB after signing: the tx hash changes, so the message changes. Lock exit 24.

- Tx hash: `0xc3e027ad055496c85a810298a5e962fcacfb465f153685a8469daa2b3cf5eb70`
- Node error:

```text
jsonrpc error: `Server error: TransactionFailedToVerify: Verification failed Script(TransactionScriptError { source: Inputs[0].Lock, cause: ValidationFailure: see error code 24 on page https://nervosnetwork.github.io/ckb-script-error-codes/by-type-hash/2635ea5ec15a33de1d3d1166295997005c922c2339604563c1f53f02974b7e0f.html#24 })`
```

### Wrong key

agility sign refuses to sign Alice's input with Bob's key: "no key given for input group lock ckt1…c7m". The lock-level wrong-key case is covered by the tests signature_from_other_key_fails and wrong_args_fail (exit 23).

## Setup transactions

| Tx | What it does |
|---|---|
| [`0x8ace5598…5a211d`](https://testnet.explorer.nervos.org/transaction/0x8ace5598c3db2a59b0e3a831b28f545e20549c26b36414e278b46cd53b5a211d) | Deploys the lock with a Type ID; spends the old sample contract cell 0x91e7…df9e:0 and reclaims its 21,501 CKB. |
| [`0x59de8f37…5b08dd`](https://testnet.explorer.nervos.org/transaction/0x59de8f375ebb3d468d1eff0299135608db8d35df9da11e25dfd6b53e355b08dd) | secp256k1 deployer pays 3 cells to Alice and 1 to Bob (hybrid addresses can receive from any lock). |
| [`0xde924cc7…4cd244`](https://testnet.explorer.nervos.org/transaction/0xde924cc7d6f9ebc34d1e6bebfaf8337d8ac64c3b147fff6a962df24da94cd244) | secp256k1 deployer pays 2 cells to Dave, 1 to Carol, 1 to Bob. |
