"""Build and execute the complete auction paths using independent BitcoinX Script validation."""

from copy import deepcopy
from pathlib import Path
import cbor2
import json
import os
import subprocess
from bitcoinx import (
    InterpreterError,
    InterpreterLimits,
    MinerPolicy,
    PrivateKey,
    SigHash,
    TxInputContext,
    hash160,
)
import auction as a
from auction import (
    Script,
    Tx,
    TxInput,
    inp,
    output,
    p2pkh,
    funding_script,
    witness,
    opoint,
)

POLICY = MinerPolicy(16_000_000, 128, 128 << 20, 1_000_000, 8)
NATIVE = os.getenv("EPIC_NODE_CONTAINER")


def verify(tx, n, src, expected=True, label="", native=True):
    try:
        ok = TxInputContext(tx, n, src).verify_input(
            InterpreterLimits(POLICY, True, False), True
        )
    except InterpreterError as error:
        if expected:
            print(label, n, type(error).__name__, error)
        ok = False
    assert ok == expected, (label, n, ok, expected)
    if NATIVE and native:
        request = [
            {
                "tx": tx.to_hex(),
                "n": n,
                "txo": {
                    "lock": src.script_pubkey.to_hex(),
                    "value": src.value,
                    "height": 3,
                },
                "reportflags": True,
            }
        ]
        # Read through stdin to support worst-case Script without exec argv limits.
        cmd = [
            "docker",
            "exec",
            "-i",
            NATIVE,
            "bitcoin-cli",
            "-datadir=/data",
            "-regtest",
            "-stdin",
            "verifyscript",
        ]
        response = json.loads(
            subprocess.run(
                cmd,
                input=json.dumps(request) + "\nfalse\n10000\n",
                text=True,
                capture_output=True,
                check=True,
            ).stdout
        )[0]
        assert response["result"] == ("ok" if expected else "error"), (
            label,
            n,
            response,
        )


def sign(tx, i, source, key):
    z = tx.signature_hash(i, source.value, source.script_pubkey, SigHash(0x41))
    tx.inputs[i].script_sig = witness(
        [key.sign(z, hasher=None) + b"\x41", key.public_key.to_bytes()]
    )


def spend_all(tx, sources, label):
    assert sum(s.value for s in sources) >= sum(o.value for o in tx.outputs), label
    for i, s in enumerate(sources):
        verify(tx, i, s, True, label)


def fixture():
    keys = [PrivateKey.from_int(i) for i in (11, 12, 13)]
    seller, alice, bob = [hash160(k.public_key.to_bytes()) for k in keys]
    p = dict(
        profile=a.PROFILE,
        asset="01" * 32 + "_0",
        amount="50",
        reserve="80",
        tick="10",
        closeHeight=100,
        sellerPKH=seller,
        closeFee="1500",
    )
    t = a.Terms.read(p)
    base = Tx(
        1,
        [TxInput(bytes.fromhex("aa" * 32), 0, Script(), a.FINAL)],
        [
            output(1, a.token(t) + p2pkh(seller)),
            output(5000, p2pkh(seller)),
            output(2000, p2pkh(alice)),
            output(2000, p2pkh(bob)),
        ],
        0,
    )
    payload = cbor2.dumps({"p": p, "c": opoint(inp(base, 0))}, canonical=True)
    issuance = Tx(1, [inp(base, 0), inp(base, 1)], a.genesis_outputs(payload), 0)
    sign(issuance, 0, base.outputs[0], keys[0])
    sign(issuance, 1, base.outputs[1], keys[0])
    spend_all(issuance, base.outputs[:2], "issue")
    clock = a.maturity(issuance, t)
    spend_all(clock, [issuance.outputs[3]], "maturity")

    def deposit(who):
        index = who + 1
        k = keys[who]
        tx = Tx(
            1,
            [inp(base, index)],
            [output(1950, funding_script(hash160(k.public_key.to_bytes())))],
            0,
        )
        sign(tx, 0, base.outputs[index], k)
        spend_all(tx, [base.outputs[index]], "fund preparation")
        return tx

    da, db = deposit(1), deposit(2)
    first, fields = a.raise_bid(t, issuance, da, 80, alice, alice, 1800, alice)
    sign(first, 2, da.outputs[0], keys[1])
    spend_all(first, [issuance.outputs[1], issuance.outputs[2], da.outputs[0]], "first")
    second, fields2 = a.raise_bid(t, first, db, 110, bob, bob, 1700, bob)
    sign(second, 2, db.outputs[0], keys[2])
    spend_all(second, [first.outputs[1], first.outputs[2], db.outputs[0]], "raise")
    terminal, cfields = a.close(t, issuance, [first, second], clock)
    close_sources = [
        second.outputs[1],
        second.outputs[2],
        issuance.outputs[0],
        clock.outputs[0],
    ]
    spend_all(terminal, close_sources, "award")
    nosale, _ = a.close(t, issuance, [], clock)
    spend_all(
        nosale,
        [
            issuance.outputs[1],
            issuance.outputs[2],
            issuance.outputs[0],
            clock.outputs[0],
        ],
        "no sale",
    )
    assert second.outputs[0].value == 80 and second.outputs[0].script_pubkey == Script(
        p2pkh(alice)
    )
    assert (
        terminal.outputs[0].script_pubkey == Script(a.token(t) + p2pkh(bob))
        and terminal.outputs[1].value == 110
    )
    # Rebuild honest authenticators after mutations; economic rejects must not depend on stale signatures.
    names = []

    def state_reject(tx, parent, fields, name):
        tx.inputs[0].script_sig = witness(
            [*fields[:-2], a.preimage(tx, 0, parent.outputs[1]), fields[-1]]
        )
        verify(tx, 0, parent.outputs[1], False, name)
        names.append(name)

    for name, i, source in [
        ("short-refund", 0, output(79, p2pkh(alice))),
        ("refund-redirect", 0, output(80, p2pkh(bob))),
        ("no-lot-successor", 1, output(1, p2pkh(bob))),
        ("pot-underfunded", 2, output(110, a.pot_script())),
    ]:
        bad = deepcopy(second)
        bad.outputs[i] = source
        state_reject(bad, first, fields2, name)
    for value, name in [(79, "under-reserve"), (80, "equal-bid"), (101, "off-tick")]:
        tx, fields3 = a.raise_bid(t, first, db, value, bob, bob, 1700, bob)
        state_reject(tx, first, fields3, name)
    bad = deepcopy(second)
    bad.version = 2
    state_reject(bad, first, fields2, "version")
    bad = deepcopy(second)
    bad.inputs[2].prev_hash = bytes(32)
    f = fields2.copy()
    f[0] = b"".join(opoint(x) for x in bad.inputs)
    state_reject(bad, first, f, "unqualified-funding")
    bad = deepcopy(terminal)
    bad.outputs[1].value = 109
    state_reject(bad, second, cfields, "short-seller")
    bad = deepcopy(terminal)
    bad.outputs[0] = output(1, a.token(t) + p2pkh(alice))
    state_reject(bad, second, cfields, "wrong-winner")
    bad = deepcopy(terminal)
    bad.inputs[3].prev_hash = bytes(32)
    f = cfields.copy()
    f[0] = b"".join(opoint(x) for x in bad.inputs)
    state_reject(bad, second, f, "unrelated-clock")
    bad = deepcopy(clock)
    bad.locktime -= 1
    bad.inputs[0].script_sig = a.public_unlock(bad, 0, issuance.outputs[3])
    verify(bad, 0, issuance.outputs[3], False, "early-clock")
    names.append("early-clock")
    bad = deepcopy(clock)
    bad.inputs[0].sequence = a.FINAL
    bad.inputs[0].script_sig = a.public_unlock(bad, 0, issuance.outputs[3])
    verify(bad, 0, issuance.outputs[3], False, "disabled-clock")
    names.append("disabled-clock")
    bad = deepcopy(terminal)
    raws = [first.to_bytes(), second.to_bytes()]
    for name, proof in [
        ("truncated-proof", raws[1:]),
        ("reversed-proof", list(reversed(raws))),
        ("extra-proof", [b"x", *raws]),
        ("altered-proof", [raws[0], raws[1][:-1] + b"Z"]),
    ]:
        bad.inputs[2].script_sig = witness(
            proof
            + [
                b"".join(opoint(x) for x in bad.inputs),
                a.preimage(bad, 2, issuance.outputs[0]),
            ]
        )
        verify(bad, 2, issuance.outputs[0], False, name)
        names.append(name)
    bad = deepcopy(terminal)
    bad.inputs[0].prev_hash = bytes.fromhex("ba" * 32)
    bad.inputs[1].prev_hash = bad.inputs[0].prev_hash
    bad.inputs[2].script_sig = witness(
        raws
        + [
            b"".join(opoint(x) for x in bad.inputs),
            a.preimage(bad, 2, issuance.outputs[0]),
        ]
    )
    verify(bad, 2, issuance.outputs[0], False, "copied-state")
    names.append("copied-state")
    # Genuine ancestry but input zero selects the ordinary refund sibling.
    bad = deepcopy(terminal)
    bad.inputs[0].prev_idx = 0
    bad.inputs[2].script_sig = witness(
        raws
        + [
            b"".join(opoint(x) for x in bad.inputs),
            a.preimage(bad, 2, issuance.outputs[0]),
        ]
    )
    verify(bad, 2, issuance.outputs[0], False, "genuine-head-wrong-slot")
    names.append("genuine-head-wrong-slot")
    # Both substitute inputs are freely spendable and the gate-shaped transaction
    # really spends the counterfeit issuance. The true state's binding must stop it.
    fake_root = Tx(
        1,
        [TxInput(bytes([15]) * 32, 0, Script(), a.FINAL)],
        [output(1, a.op("1")) for _ in range(4)],
        0,
    )
    fake_gate = Tx(1, [inp(fake_root, 3)], [output(1, a.op("1"))], 0)
    bad = deepcopy(terminal)
    bad.inputs[2] = inp(fake_root, 0)
    bad.inputs[3] = inp(fake_gate, 0)
    f = cfields.copy()
    f[0] = b"".join(opoint(x) for x in bad.inputs)
    f[4] = fake_gate.to_bytes()
    bad.inputs[1].script_sig = a.public_unlock(bad, 1, second.outputs[2])
    verify(bad, 1, second.outputs[2], True, "companion-before-root-check")
    verify(bad, 2, fake_root.outputs[0], True, "substitute-marker")
    verify(bad, 3, fake_gate.outputs[0], True, "substitute-gate")
    state_reject(bad, second, f, "substitute-issuance-and-clock")
    # The optional fifth input donates only network fee. It cannot alter payouts.
    donated, _ = a.close(t, issuance, [first, second], clock, donation=(base, 1))
    sign(donated, 4, base.outputs[1], keys[0])
    spend_all(donated, [*close_sources, base.outputs[1]], "optional-close-fee")
    bad = deepcopy(first)
    bad.inputs[0].prev_hash = bytes(32)
    bad.inputs[1].script_sig = a.public_unlock(bad, 1, issuance.outputs[2])
    verify(bad, 1, issuance.outputs[2], False, "pot-theft")
    names.append("pot-theft")
    assert all(len(tx.to_bytes()) < a.MAX_RAISE_BYTES for tx in (first, second))
    print(
        "Verified issuance, clock, deposits, funded bids, refund, award, no sale and",
        len(names),
        "rejections",
    )
    transactions = {
        "issuance": issuance,
        "clock": clock,
        "first": first,
        "second": second,
        "award": terminal,
        "no-sale": nosale,
    }
    expected = json.loads(Path(__file__).with_name("vectors.json").read_text())
    assert {key: tx.hex_hash() for key, tx in transactions.items()} == expected
    return t, issuance, keys, clock


def maximum(t, issuance, keys, clock):
    key = keys[1]
    pkh = hash160(key.public_key.to_bytes())
    # Independently fund 33 distinct deposits; build the entire accepted history.
    base = Tx(
        1,
        [TxInput(bytes([77]) * 32, 0, Script(), a.FINAL)],
        [output(3100, p2pkh(pkh)) for _ in range(a.MAX_BIDS + 1)],
        0,
    )
    heads = []
    head = issuance
    for j in range(a.MAX_BIDS + 1):
        fund = Tx(1, [inp(base, j)], [output(3000, funding_script(pkh))], 0)
        sign(fund, 0, base.outputs[j], key)
        value = t.reserve + j * t.tick
        raised, fields = a.raise_bid(t, head, fund, value, pkh, pkh, 2800 - value, pkh)
        sign(raised, 2, fund.outputs[0], key)
        if j == a.MAX_BIDS:
            verify(raised, 0, head.outputs[1], False, "33rd raise")
            break
        for i, src in enumerate([head.outputs[1], head.outputs[2], fund.outputs[0]]):
            verify(raised, i, src, True, "funded bid %d" % j, native=False)
        heads.append(raised)
        head = raised
    tx, fields = a.close(t, issuance, heads, clock)
    sources = [head.outputs[1], head.outputs[2], issuance.outputs[0], clock.outputs[0]]
    spend_all(tx, sources, "32-bid close")
    print(
        "32-bid proof",
        sum(len(x.to_bytes()) for x in heads),
        "bytes; terminal transaction",
        len(tx.to_bytes()),
        "bytes",
    )
    assert all(len(x.to_bytes()) < a.MAX_RAISE_BYTES for x in heads)

    # Bitcoin's height lock applies strictly below candidate height. The
    # structurally valid private gate cannot enter a block before H.
    def eligible(tx, height):
        return (
            tx.locktime == 0
            or tx.locktime < height
            or all(x.sequence == a.FINAL for x in tx.inputs)
        )

    assert not eligible(clock, t.height - 1) and eligible(clock, t.height)
    # Substituting bytes from a different branch cannot authorize the marker.
    alternative = deepcopy(heads[0])
    alternative.outputs[0] = output(1, p2pkh(pkh))
    alternative.inputs[2].prev_hash = bytes(32)
    bad = deepcopy(tx)
    bad.inputs[2].script_sig = witness(
        [alternative.to_bytes()]
        + [x.to_bytes() for x in heads[1:]]
        + [
            b"".join(opoint(x) for x in tx.inputs),
            a.preimage(tx, 2, issuance.outputs[0]),
        ]
    )
    verify(bad, 2, issuance.outputs[0], False, "orphaned ancestor", native=False)


if __name__ == "__main__":
    maximum(*fixture())
