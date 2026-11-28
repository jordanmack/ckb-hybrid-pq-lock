#!/usr/bin/env python3
"""Check every example in docs/testnet-examples.json against testnet.

For each committed example: the tx is committed, and its inputs match the
claimed type (hybrid lock by code hash, secp256k1 sighash by code hash).
For each rejected example: the logged node error is present.

Usage: scripts/check_examples.py [RPC_URL]
"""
import json
import sys
import urllib.request

RPC = sys.argv[1] if len(sys.argv) > 1 else "https://testnet.ckb.dev/"
SECP = "0x9bd7e06f3ecf4be0f2fcd2188b23f1b9fcc88e5d4b65a8637b17723bbda3cce8"


def call(method, params):
    req = urllib.request.Request(
        RPC,
        data=json.dumps({"id": 1, "jsonrpc": "2.0", "method": method, "params": params}).encode(),
        headers={"content-type": "application/json", "user-agent": "ckb-hybrid-pq-lock-check/1"},
    )
    reply = json.load(urllib.request.urlopen(req, timeout=60))
    if "error" in reply:
        raise SystemExit(f"{method}: {reply['error']}")
    return reply["result"]


def input_locks(tx):
    locks = []
    for i in tx["inputs"]:
        op = i["previous_output"]
        prev = call("get_transaction", [op["tx_hash"]])["transaction"]
        locks.append(prev["outputs"][int(op["index"], 16)]["lock"])
    return locks


def main():
    hybrid = json.load(open("deployment/hybrid-lock.json"))["code_hash"]
    doc = json.load(open("docs/testnet-examples.json"))
    ok = True
    per_type = {}
    for ex in doc["committed"]:
        r = call("get_transaction", [ex["tx_hash"]])
        status = r["tx_status"]["status"]
        locks = input_locks(r["transaction"])
        kinds = ["hybrid" if l["code_hash"] == hybrid and l["hash_type"] == "type"
                 else "secp256k1" if l["code_hash"] == SECP else "other" for l in locks]
        hybrid_args = {l["args"] for l in locks if l["code_hash"] == hybrid}
        t = ex["type"]
        if t == "basic":
            good = kinds == ["hybrid"]
        elif t == "several-inputs-one-address":
            good = len(kinds) >= 2 and set(kinds) == {"hybrid"} and len(hybrid_args) == 1
        elif t == "two-hybrid-addresses":
            good = set(kinds) == {"hybrid"} and len(hybrid_args) >= 2
        elif t == "mixed-with-secp256k1":
            good = "hybrid" in kinds and "secp256k1" in kinds
        else:
            good = False
        cycles = int(r["cycles"], 16) if r.get("cycles") else None
        passed = status == "committed" and good
        ok &= passed
        if passed:
            per_type[t] = per_type.get(t, 0) + 1
        print(f"[{'PASS' if passed else 'FAIL'}] {t}: {ex['tx_hash']} status={status} "
              f"block={int(r['tx_status']['block_number'], 16) if r['tx_status']['block_number'] else None} "
              f"cycles={cycles} inputs={kinds} distinct_hybrid_addresses={len(hybrid_args)}")
    for t in ["basic", "several-inputs-one-address", "two-hybrid-addresses", "mixed-with-secp256k1"]:
        n = per_type.get(t, 0)
        print(f"[{'PASS' if n >= 2 else 'FAIL'}] {t}: {n} committed examples (need 2)")
        ok &= n >= 2
    rejected = doc["rejected"]
    for ex in rejected:
        good = "TransactionFailedToVerify" in ex["node_error"]
        ok &= good
        print(f"[{'PASS' if good else 'FAIL'}] rejected dry-run ({ex['what']}): {ex['node_error'][:140]}...")
        # The rejected tx must not be on chain.
        r = call("get_transaction", [ex["tx_hash"]])
        on_chain = r is not None and r["tx_status"]["status"] == "committed"
        print(f"[{'PASS' if not on_chain else 'FAIL'}]   not on chain: {ex['tx_hash']}")
        ok &= not on_chain
    print(f"[{'PASS' if len(rejected) >= 2 else 'FAIL'}] {len(rejected)} rejected dry-runs logged (need 2)")
    ok &= len(rejected) >= 2
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
