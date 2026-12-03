"""Mine real regtest deploy, bids, clock, close, reorg. Use an isolated disposable node."""

import cbor2
import json
import os
import subprocess
import time
from decimal import Decimal
from bitcoinx import BitcoinRegtest, PrivateKey, hash160
import auction as a
from test_auction import sign


def rpc(method, *args, raw=False):
    values = [str(v) for v in args]
    p = subprocess.run(
        [
            "docker",
            "exec",
            "-i",
            os.environ["EPIC_MINING_CONTAINER"],
            "bitcoin-cli",
            "-datadir=/data",
            "-regtest",
            "-stdin",
            method,
        ],
        input="\n".join(values) + "\n" if values else "",
        capture_output=True,
        text=True,
        check=False,
    )
    if p.returncode:
        raise RuntimeError(method + " " + p.stderr.strip())
    s = p.stdout.strip()
    if raw:
        return s
    try:
        return json.loads(s, parse_float=Decimal)
    except (TypeError, ValueError):
        return s


def mine(n=1):
    return rpc("generate", n)


def submit(tx):
    out = rpc("sendrawtransaction", tx.to_hex(), "true")
    assert out == tx.hex_hash(), out


def run():
    assert rpc("getblockchaininfo")["chain"] == "regtest"
    # Avoid changing an operator's populated wallet/chain.
    assert rpc("getblockcount") <= 4, "requires fresh disposable regtest"
    mine(105)
    keys = [PrivateKey.from_int(n) for n in (71, 72, 73)]
    seller, alice, bob = [hash160(k.public_key.to_bytes()) for k in keys]
    address = keys[0].public_key.to_address(network=BitcoinRegtest).to_string()
    paid = rpc("sendtoaddress", address, "0.02")
    mine()
    funding = a.Tx.from_hex(rpc("getrawtransaction", paid))
    idx = next(
        i
        for i, o in enumerate(funding.outputs)
        if o.script_pubkey.to_bytes() == a.p2pkh(seller)
    )
    deploy = a.Tx(
        1,
        [a.inp(funding, idx)],
        [
            a.output(1, a.op("0") + a.push_int(50) + a.op("2DROP") + a.p2pkh(seller)),
            a.output(950000, a.p2pkh(seller)),
            a.output(400000, a.p2pkh(alice)),
            a.output(400000, a.p2pkh(bob)),
        ],
        0,
    )
    sign(deploy, 0, funding.outputs[idx], keys[0])
    submit(deploy)
    mine()
    H = rpc("getblockcount") + 8
    p = dict(
        profile=a.PROFILE,
        asset=deploy.hex_hash() + "_0",
        amount="50",
        reserve="20000",
        tick="10000",
        closeHeight=H,
        sellerPKH=seller,
        closeFee="200000",
    )
    t = a.Terms.read(p)
    payload = cbor2.dumps({"p": p, "c": a.opoint(a.inp(deploy, 0))}, canonical=True)
    issued = a.Tx(
        1, [a.inp(deploy, 0), a.inp(deploy, 1)], a.genesis_outputs(payload), 0
    )
    for i in (0, 1):
        sign(issued, i, deploy.outputs[i], keys[0])
    submit(issued)
    mine()
    gate = a.maturity(issued, t)
    # A future clock can enter a node's non-final pool without occupying the bid state.
    try:
        submit(gate)
    except RuntimeError as e:
        assert "final" in str(e).lower(), e
    print("Future clock in nonfinal pool", rpc("getrawnonfinalmempool"))
    raises = []
    head = issued
    for i, pkh, bid, change in [(1, alice, 20000, 300000), (2, bob, 30000, 290000)]:
        deposit = a.Tx(
            1, [a.inp(deploy, i + 1)], [a.output(390000, a.funding_script(pkh))], 0
        )
        sign(deposit, 0, deploy.outputs[i + 1], keys[i])
        submit(deposit)
        raised, _ = a.raise_bid(t, head, deposit, bid, pkh, pkh, change, pkh)
        sign(raised, 2, deposit.outputs[0], keys[i])
        submit(raised)
        mine()
        assert rpc("getrawtransaction", raised.hex_hash(), 1)["confirmations"] >= 1
        raises.append(raised)
        head = raised
    at = rpc("getblockcount")
    if at < H - 1:
        mine(H - 1 - at)
    assert rpc("getblockcount") == H - 1
    assert rpc("gettxout", issued.hex_hash(), 3, "false") is not None
    if gate.hex_hash() not in rpc("getrawmempool"):
        try:
            submit(gate)
        except RuntimeError as e:
            assert "already" in str(e).lower(), e
    for _ in range(130):
        if gate.hex_hash() in rpc("getrawmempool"):
            break
        time.sleep(0.5)
    assert gate.hex_hash() in rpc("getrawmempool"), "clock not promoted before mining H"
    mine()
    assert rpc("getblockcount") == H
    assert gate.hex_hash() in rpc("getblock", rpc("getbestblockhash"))["tx"]
    final, _ = a.close(t, issued, raises, gate)
    submit(final)
    tip = mine()[0]
    assert final.hex_hash() in rpc("getblock", tip)["tx"]
    assert rpc("gettxout", final.hex_hash(), 0, "false")["value"] == Decimal(
        "0.00000001"
    )
    assert rpc("gettxout", final.hex_hash(), 1, "false")["value"] == Decimal(
        "0.00030000"
    )
    rpc("invalidateblock", tip)
    assert rpc("gettxout", issued.hex_hash(), 0, "false") is not None
    rpc("reconsiderblock", tip)
    assert rpc("getbestblockhash") == tip
    print(
        "Confirmed two raises alongside the time gate, exact refund and permissionless close; gate block",
        H,
        "award",
        final.hex_hash(),
        "reorg restored",
    )


if __name__ == "__main__":
    run()
