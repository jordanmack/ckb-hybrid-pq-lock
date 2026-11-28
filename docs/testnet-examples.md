# Testnet examples

All transactions are on the public CKB testnet and were built, signed, dry-run, and sent with the `hpq` CLI. The data behind this page is `docs/testnet-examples.json`; `scripts/check_examples.py` checks every entry against the chain.

- Hybrid lock code hash: `0x2635ea5ec15a33de1d3d1166295997005c922c2339604563c1f53f02974b7e0f` (hash type `type`, Type ID).
- Code cell: `0xc7357524e226f4e2376b72c6accc19fd35c279022bb71021036b5051c5553c7d:0` (Type ID upgrade of the first code cell `0x8ace5598…5a211d:0`).
- Test keys: Alice, Bob, Carol, and Dave are hybrid keys made with `hpq keygen`. The deployer is a secp256k1 key.

## Basic send and receive

| Tx | What it shows |
|---|---|
| [`0x00e4e42b…138092`](https://testnet.explorer.nervos.org/transaction/0x00e4e42bca2773fe366b1c5b95b754e070b7d7fee28fb1fd69bc2c7f40138092) | Alice (hybrid, 1 input) pays 500 CKB to Carol; change back to Alice. |
| [`0x3222a0fc…590186`](https://testnet.explorer.nervos.org/transaction/0x3222a0fcc729415eb22f680e2e55497ba8f9d17795eef63efc7d51b6bc590186) | Carol spends the cell she received from Alice: 200 CKB back to Alice. |

## Several inputs from one hybrid address

| Tx | What it shows |
|---|---|
| [`0xcd3f8f0d…00d02d`](https://testnet.explorer.nervos.org/transaction/0xcd3f8f0d897f873ef04773515c57d82ef027db062e9ad75529cb7f4f8700d02d) | Alice spends 3 of her cells in one tx with one signature pair (witnesses 1 and 2 empty); 2,500 CKB to Dave. |
| [`0x41cb983a…ab96bf`](https://testnet.explorer.nervos.org/transaction/0x41cb983a7bc8b77ab9912dbb46237a0920cf2ab13e190d8ef1186392f9ab96bf) | Dave spends 3 of his cells with one signature pair; 3,000 CKB to Bob. |

## Two hybrid addresses in one transaction

| Tx | What it shows |
|---|---|
| [`0xc640e35a…0185c0`](https://testnet.explorer.nervos.org/transaction/0xc640e35a8cd9474ce3324a0acbcb72e86ec1ccd22570ba4c6f8371df500185c0) | Bob and Carol each sign their own input group; 1,500 CKB to Alice (about 59 KB, 65.4M cycles). |
| [`0x9d3111d0…967208`](https://testnet.explorer.nervos.org/transaction/0x9d3111d0bb3386e6d4e330182003018ab9edd5319928e8b7a81cf44dbd967208) | Alice and Dave each sign their own input group; 1,000 CKB to Carol. |

## Hybrid inputs mixed with secp256k1 inputs

| Tx | What it shows |
|---|---|
| [`0x32585f33…d4de3c`](https://testnet.explorer.nervos.org/transaction/0x32585f33e3d7c5b4b6069e47be3d9a32002e67c83f082aacaa57977ffdd4de3c) | Bob (hybrid, input 0) and the deployer (secp256k1, input 1) pay 1,200 CKB to Dave. |
| [`0x5fe8fd96…a72d93`](https://testnet.explorer.nervos.org/transaction/0x5fe8fd964587033af1aa14afcbef7f177af5903722d694a088ef89ac70a72d93) | Deployer (secp256k1, input 0) and Carol (hybrid, input 1) pay 800 CKB to Alice: the hybrid group is not first. |

## Rejected attempts (dry-run only)

The node cannot accept these, so they were checked with `hpq dry-run` (the node's `test_tx_pool_accept` RPC, which never broadcasts). Each came from a valid signed transaction changed by `hpq tamper`.

- Base: `0xd67307aaab27fd1f7013f914cf42fe755baaac72d15968e3f5118958739eca9c`. Valid signed Alice -> Bob 300 CKB; dry-run ACCEPTED (32,722,362 cycles) and never sent. The tampered copies come from it.

### haetae-sig

One bit of the HAETAE-5 signature flipped. Lock exit 24 (HAETAE signature).

- Tx hash: `0xd67307aaab27fd1f7013f914cf42fe755baaac72d15968e3f5118958739eca9c`
- Node error:

```text
jsonrpc error: `Server error: TransactionFailedToVerify: Verification failed Script(TransactionScriptError { source: Inputs[0].Lock, cause: ValidationFailure: see error code 24 on page https://nervosnetwork.github.io/ckb-script-error-codes/by-type-hash/2635ea5ec15a33de1d3d1166295997005c922c2339604563c1f53f02974b7e0f.html#24 })`
```

### qruov-sig

One bit of the QR-UOV signature flipped; HAETAE is still valid. Lock exit 25 (QR-UOV signature): proves the AND.

- Tx hash: `0xd67307aaab27fd1f7013f914cf42fe755baaac72d15968e3f5118958739eca9c`
- Node error:

```text
jsonrpc error: `Server error: TransactionFailedToVerify: Verification failed Script(TransactionScriptError { source: Inputs[0].Lock, cause: ValidationFailure: see error code 25 on page https://nervosnetwork.github.io/ckb-script-error-codes/by-type-hash/2635ea5ec15a33de1d3d1166295997005c922c2339604563c1f53f02974b7e0f.html#25 })`
```

### pubkey

One bit of the HAETAE public key flipped: keys no longer hash to the lock args. Lock exit 23.

- Tx hash: `0xd67307aaab27fd1f7013f914cf42fe755baaac72d15968e3f5118958739eca9c`
- Node error:

```text
jsonrpc error: `Server error: TransactionFailedToVerify: Verification failed Script(TransactionScriptError { source: Inputs[0].Lock, cause: ValidationFailure: see error code 23 on page https://nervosnetwork.github.io/ckb-script-error-codes/by-type-hash/2635ea5ec15a33de1d3d1166295997005c922c2339604563c1f53f02974b7e0f.html#23 })`
```

### output-capacity

Output 0 lowered by 1 CKB after signing: the tx hash changes, so the message changes. Lock exit 24.

- Tx hash: `0xb2851f3d5984b264e3d05808acc47ad0e21f1078d666ccb1b0c749690596c453`
- Node error:

```text
jsonrpc error: `Server error: TransactionFailedToVerify: Verification failed Script(TransactionScriptError { source: Inputs[0].Lock, cause: ValidationFailure: see error code 24 on page https://nervosnetwork.github.io/ckb-script-error-codes/by-type-hash/2635ea5ec15a33de1d3d1166295997005c922c2339604563c1f53f02974b7e0f.html#24 })`
```

### Wrong key

hpq sign refuses to sign Alice's input with Bob's key: "no key given for input group lock ckt1…c7m". The lock-level wrong-key case is covered by the tests signature_from_other_key_fails and wrong_args_fail (exit 23).

## Setup transactions

| Tx | What it does |
|---|---|
| [`0x8ace5598…5a211d`](https://testnet.explorer.nervos.org/transaction/0x8ace5598c3db2a59b0e3a831b28f545e20549c26b36414e278b46cd53b5a211d) | Deploys the lock with a Type ID; spends the old sample contract cell 0x91e7…df9e:0 and reclaims its 21,501 CKB. |
| [`0x59de8f37…5b08dd`](https://testnet.explorer.nervos.org/transaction/0x59de8f375ebb3d468d1eff0299135608db8d35df9da11e25dfd6b53e355b08dd) | secp256k1 deployer pays 3 cells to Alice and 1 to Bob (hybrid addresses can receive from any lock). |
| [`0xde924cc7…4cd244`](https://testnet.explorer.nervos.org/transaction/0xde924cc7d6f9ebc34d1e6bebfaf8337d8ac64c3b147fff6a962df24da94cd244) | secp256k1 deployer pays 2 cells to Dave, 1 to Carol, 1 to Bob. |
| [`0xc7357524…553c7d`](https://testnet.explorer.nervos.org/transaction/0xc7357524e226f4e2376b72c6accc19fd35c279022bb71021036b5051c5553c7d) | Type ID upgrade to the renamed build (same lock logic; only the source paths stored in the binary changed). Code hash and addresses stay the same. |
| [`0x82eca845…500abc`](https://testnet.explorer.nervos.org/transaction/0x82eca8457b979eabf28d8a571f9dcd58c1019eb53be979a2383965f73e500abc) | secp256k1 deployer pays 2 cells to Dave. |
| [`0xb149f71c…4d3e61`](https://testnet.explorer.nervos.org/transaction/0xb149f71c8efd785dec823c1a895d4e96ef10de8d5e72ef5b3cc971ead74d3e61) | Bob (hybrid) pays 1,000 CKB to the deployer, so the deployer has a plain cell for the second mixed example. |
