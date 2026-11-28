#!/usr/bin/env python3
"""Check the testnet deployment of the hybrid lock against the local build.

Usage: scripts/check_deployment.py [RPC_URL]
Exits non-zero if any check fails.
"""
import json
import sys
import urllib.request

RPC = sys.argv[1] if len(sys.argv) > 1 else "https://testnet.ckb.dev/"
OLD_SAMPLE = ("0x91e756807a5abff68704adffd95e3f08fdab5b9d0ffb0c5e9cf42a3640a1df9e", "0x0")
# The first deploy tx; it spent OLD_SAMPLE. Later Type ID upgrades spend the previous code cell.
FIRST_DEPLOY = "0x8ace5598c3db2a59b0e3a831b28f545e20549c26b36414e278b46cd53b5a211d"
TYPE_ID = "0x00000000000000000000000000000000000000000000000000545950455f4944"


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


def main():
    ok = True

    def check(label, cond):
        nonlocal ok
        print(f"[{'PASS' if cond else 'FAIL'}] {label}")
        ok &= bool(cond)

    dep = json.load(open("deployment/hybrid-lock.json"))
    print("deployment record:", json.dumps(dep))
    tx = call("get_transaction", [dep["tx_hash"]])
    status = tx["tx_status"]
    print("deploy tx:", dep["tx_hash"], status["status"], "block", int(status["block_number"] or "0x0", 16))
    check("deploy tx is committed", status["status"] == "committed")

    cell = call("get_live_cell", [{"tx_hash": dep["tx_hash"], "index": hex(dep["index"])}, True])
    check("code cell is live", cell["status"] == "live")
    out = cell["cell"]["output"]
    data = bytes.fromhex(cell["cell"]["data"]["content"][2:])
    local = open("build/release/ckb-hybrid-pq-lock", "rb").read()
    print("code cell type script:", json.dumps(out["type"]))
    check("code cell type script is Type ID", out["type"]["code_hash"] == TYPE_ID and out["type"]["hash_type"] == "type")
    check("Type ID args match the record", out["type"]["args"] == dep["type_id_args"])
    print(f"on-chain data: {len(data)} bytes; local build/release/ckb-hybrid-pq-lock: {len(local)} bytes")
    check("on-chain code equals the local binary byte for byte", data == local)
    check("node data hash equals the record", cell["cell"]["data"]["hash"] == dep["data_hash"])

    old = call("get_live_cell", [{"tx_hash": OLD_SAMPLE[0], "index": OLD_SAMPLE[1]}, False])
    print("old sample cell", ":".join(OLD_SAMPLE), "status:", old["status"])
    check("old sample cell is no longer live", old["status"] != "live")
    first = call("get_transaction", [FIRST_DEPLOY])["transaction"]
    spent_by = [i["previous_output"] for i in first["inputs"]]
    check(
        "first deploy tx spent the old sample cell (CKB reclaimed)",
        {"tx_hash": OLD_SAMPLE[0], "index": OLD_SAMPLE[1]} in spent_by,
    )
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
