"""Spend actual scripts, compare ready-before-assembly signatures, emit node replay vectors."""

import argparse
from copy import deepcopy
from hashlib import sha256
import subprocess
from pathlib import Path
import json
import cbor2
from bitcoinx import (
    InterpreterError,
    InterpreterLimits,
    MinerPolicy,
    PrivateKey,
    Script,
    Tx,
    TxInputContext,
    TxOutput,
    hash160,
    int_to_item,
    push_int,
)
from crowdfund import (
    PROFILE,
    CHECK,
    GUARD_CHECK,
    FULL,
    PLEDGE,
    ZERO,
    ONE,
    assemble,
    decode_offer,
    encode_offer,
    guarded,
    inspect_offer,
    inventory_checked,
    input_for,
    marker_script,
    pay_script,
    pledge,
    point,
    preimage,
    reserve_script,
    tag,
    target,
    template,
    witness,
)


def verify(tx, index, previous, debug=False):
    limits = InterpreterLimits(
        MinerPolicy(1_000_000, 128, 128 << 20, 1_000_000, 64),
        is_genesis_enabled=True,
        is_consensus=False,
    )
    try:
        return bool(TxInputContext(tx, index, previous).verify_input(limits, True))
    except InterpreterError:
        if debug:
            raise
        return False


def sign_full(tx, n, prev, key):
    return key.sign(
        tx.signature_hash(n, prev.value, prev.script_pubkey, FULL), hasher=None
    ) + bytes([FULL])


def fixture(mode):
    once, color = mode != "basic", mode == "color"
    owner = PrivateKey.from_int(11)
    donors = [PrivateKey.from_int(n) for n in (12, 13, 14, 15)]
    pub = lambda k: k.public_key.to_bytes()
    ordinary = lambda k: pay_script(pub(k))
    # Isolated UTXO-set fixtures. Build a real binary fixed-supply deployment for color.
    seed = Tx(
        1,
        [input_for(bytes.fromhex("99" * 32) + ZERO)],
        [
            TxOutput(5000, ordinary(donors[0])),
            TxOutput(1000, ordinary(donors[0])),
            TxOutput(2000, ordinary(owner)),
        ],
        0,
    )
    amounts = [400, 600, 450, 550] if once else [400, 650, 300, 750]
    deploy = Tx(
        1,
        [input_for(seed.hash() + ZERO)],
        [
            TxOutput(
                1,
                Script(
                    bytes([0])
                    + push_int(sum(amounts))
                    + bytes([0x6D])
                    + ordinary(donors[0]).to_bytes()
                ),
            ),
            TxOutput(4990, ordinary(donors[0])),
        ],
        0,
    )
    deploy.inputs[0].script_sig = witness(
        sign_full(deploy, 0, seed.outputs[0], donors[0]), pub(donors[0])
    )
    assert verify(deploy, 0, seed.outputs[0])
    asset = deploy.hex_hash() + "_0" if color else "bsv"
    # Confirmed source inventory may be pre-created before this or any other campaign.
    deposits = Tx(
        1,
        [input_for(deploy.hash() + ZERO) if color else input_for(seed.hash() + ZERO)],
        [
            TxOutput(1 if color else units, guarded(pub(k), asset, units) if once else ordinary(k))
            for k, units in zip(donors, amounts)
        ],
        0,
    )
    if color:
        deposits.inputs.append(input_for(seed.hash() + ONE))
        deposits.outputs.append(TxOutput(987, ordinary(donors[0])))
        originals = [deploy.outputs[0], seed.outputs[1]]
    else:
        deposits.outputs.append(TxOutput(5000 - sum(amounts) - 10, ordinary(donors[0])))
        originals = [seed.outputs[0]]
    for i, source in enumerate(originals):
        deposits.inputs[i].script_sig = witness(
            sign_full(deposits, i, source, donors[0]), pub(donors[0])
        )
        assert verify(deposits, i, source)
    points = [deposits.hash() + i.to_bytes(4, "little") for i in range(len(amounts))]
    terms = {
        "profile": PROFILE,
        "key": pub(owner),
        "asset": asset,
        "script": ordinary(owner).to_bytes(),
        "goal": "1000",
        "fee": "50",
        "expires": 2_000_000_000,
    }
    if once:
        terms.update(mode="once", coins=[[r, str(u)] for r, u in sorted(zip(points, amounts))])
    issue_input = input_for(seed.hash() + bytes.fromhex("02000000"))
    payload = cbor2.dumps({"c": point(issue_input), "p": terms}, canonical=True)
    outs = [TxOutput(1, marker_script(payload))]
    if once:
        outs.append(TxOutput(50, reserve_script()))
    issuance = Tx(1, [issue_input], outs, 0)
    issuance.inputs[0].script_sig = witness(
        sign_full(issuance, 0, seed.outputs[2], owner), pub(owner)
    )
    assert verify(issuance, 0, seed.outputs[2])

    def resolve(reference, *, spendable):
        return deposits, amounts[points.index(reference)] if color else None

    inventory_checked(terms, resolve)
    marker = issuance.hash() + ZERO
    offers = []
    for i, (key, reference, prev) in enumerate(zip(donors, points, deposits.outputs)):
        k, s = pledge(terms, issuance, reference, key, terms["expires"] - 1, resolve)
        assert s[-1] == PLEDGE
        assert inspect_offer(terms, marker, reference, prev, k, s) == amounts[i]
        # This fixture injects the already-verified parent at the BEEF transport boundary.
        encoded = encode_offer(
            bytes(32),
            bytes(20),
            marker,
            reference,
            k,
            s,
            b"fixture-parent",
            b"fixture-token" if color else None,
        )
        row, checked_value = decode_offer(
            encoded,
            terms,
            bytes(32),
            bytes(20),
            marker,
            lambda *args: (deposits, amounts[i] if color else None),
        )
        assert checked_value == amounts[i] and row == (reference, prev, k, s)
        offers.append(row)
    return terms, issuance, deposits, owner, offers, resolve


def suite():
    records = []

    def check(label, tx, index, prev, expected):
        actual = verify(tx, index, prev, debug=expected)
        assert actual == expected, (label, actual, expected)
        records.append(
            {
                "name": label,
                "wire": tx.to_hex(),
                "index": index,
                "sourceValue": prev.value,
                "sourceScript": prev.script_pubkey.to_hex(),
                "valid": expected,
            }
        )

    for mode in ["basic", "once", "color"]:
        terms, issue, deposits, owner, offers, resolve = fixture(mode)
        once = mode != "basic"
        marker = issue.hash() + ZERO
        tx = assemble(terms, issue, offers[:2], terms["expires"] - 1, resolve)
        off = 2 if once else 0
        prevs = ([*issue.outputs] if once else []) + [p[1] for p in offers[:2]]
        assert (
            sum(x.value for x in prevs) - sum(x.value for x in tx.outputs)
            == {"basic": 50, "once": 51, "color": 52}[mode]
        )
        for i, prev in enumerate(prevs):
            check(mode + " accepted input " + str(i), tx, i, prev, True)
        assert tx.outputs[0] == target(terms) and tx.outputs[1] == tag(marker)
        tx2 = assemble(terms, issue, offers[2:], terms["expires"] - 1, resolve)
        assert tx2.hash() != tx.hash()
        if once:
            assert point(tx.inputs[0]) == point(tx2.inputs[0])
        else:
            assert set(map(point, tx.inputs)).isdisjoint(map(point, tx2.inputs))
            assert tx2.outputs == tx.outputs
            for i, offer in enumerate(offers[2:]):
                check("basic disjoint payout input " + str(i), tx2, i, offer[1], True)
        bad = deepcopy(tx)
        bad.outputs[0].value += 1
        check(mode + " changed destination value", bad, off, prevs[off], False)
        bad = deepcopy(tx)
        bad.outputs[0].script_pubkey = Script.from_hex("51")
        check(mode + " redirected output", bad, off, prevs[off], False)
        bad = deepcopy(tx)
        bad.locktime = 1
        check(mode + " changed locktime", bad, off, prevs[off], False)
        bad = deepcopy(tx)
        bad.inputs[off].sequence -= 1
        check(mode + " changed own sequence", bad, off, prevs[off], False)
        bad = deepcopy(tx)
        bad.inputs.append(input_for(bytes.fromhex("55" * 32) + ZERO))
        check(mode + " added input with original witness", bad, off, prevs[off], not once)
        if not once:
            extra = PrivateKey.from_int(16)
            extra_pub = extra.public_key.to_bytes()
            prev = TxOutput(100, pay_script(extra_pub))
            excess = deepcopy(tx)
            excess.inputs.append(input_for(bytes.fromhex("52" * 32) + ZERO))
            excess.inputs[-1].script_sig = witness(sign_full(excess, 2, prev, extra), extra_pub)
            assert sum(x.value for x in prevs) + prev.value - sum(x.value for x in excess.outputs) == 150
            assert excess.outputs == tx.outputs
            assert [point(i) for i in excess.inputs[:2]] == [point(i) for i in tx.inputs]
            for i, source in enumerate([*prevs, prev]):
                check("basic added fee preserves original authorization " + str(i),
                      excess, i, source, True)
            small = template(terms, marker, [offers[0][0]])
            small.inputs[0].script_sig = witness(offers[0][3], offers[0][2])
            check(mode + " partial signature valid in isolation", small, 0, offers[0][1], True)
            assert offers[0][1].value < sum(o.value for o in small.outputs)
            small.inputs.append(input_for(bytes.fromhex("12" * 32) + ZERO))
            check(mode + " outside top-up preserves released pledge", small, 0, offers[0][1], True)
            continue

        def donor_witness(other, i=off):
            src = prevs[off]
            return witness(
                offers[0][3],
                other.outputs[0].to_bytes(),
                b"".join(map(point, other.inputs)),
                preimage(other, i, src, GUARD_CHECK),
                b"",
            )

        def rebuild_marker(other, indices):
            selected = {offers[i][0] for i in indices}
            flags = [int_to_item(int(c[0] in selected)) for c in reversed(terms["coins"])]
            other.inputs[0].script_sig = witness(
                *flags, preimage(other, 0, issue.outputs[0], CHECK), b""
            )

        bad = deepcopy(tx)
        bad.inputs[0].prev_hash = bytes.fromhex("42" * 32)
        bad.inputs[off].script_sig = donor_witness(bad)
        check(mode + " substituted marker with rebuilt public witness", bad, off, prevs[off], False)
        bad = deepcopy(tx)
        bad.inputs[off + 1] = input_for(bytes.fromhex("35" * 32) + ZERO)
        rebuild_marker(bad, [0, 1])
        check(
            mode + " counterfeit replacement with regenerated witness",
            bad,
            0,
            issue.outputs[0],
            False,
        )
        bad = deepcopy(tx)
        bad.inputs.pop()
        rebuild_marker(bad, [0])
        check(mode + " below threshold", bad, 0, issue.outputs[0], False)
        bad = deepcopy(tx)
        bad.inputs.append(input_for(offers[2][0]))
        rebuild_marker(bad, [0, 1, 2])
        check(mode + " excess authentic contributions", bad, 0, issue.outputs[0], False)
        bad = deepcopy(tx)
        bad.outputs[0].script_pubkey = Script.from_hex("51")
        rebuild_marker(bad, [0, 1])
        check(
            mode + " substituted target with rebuilt public witness",
            bad,
            0,
            issue.outputs[0],
            False,
        )
        bad = deepcopy(tx)
        bad.inputs[0].script_sig = witness(
            sign_full(bad, 0, issue.outputs[0], owner),
            preimage(bad, 0, issue.outputs[0], CHECK),
            b"\x01",
        )
        check(mode + " owner cannot cancel with donors attached", bad, 0, issue.outputs[0], False)
        cancel = Tx(
            1,
            [input_for(marker), input_for(issue.hash() + ONE)],
            [TxOutput(1, pay_script(owner.public_key.to_bytes()))],
            0,
        )
        cancel.inputs[0].script_sig = witness(
            sign_full(cancel, 0, issue.outputs[0], owner),
            preimage(cancel, 0, issue.outputs[0], CHECK),
            b"\x01",
        )
        cancel.inputs[1].script_sig = witness(b"", preimage(cancel, 1, issue.outputs[1], CHECK))
        check(mode + " clean cancellation marker", cancel, 0, issue.outputs[0], True)
        check(mode + " clean cancellation reserve", cancel, 1, issue.outputs[1], True)
        steal = Tx(1, [input_for(marker), input_for(offers[0][0])], [target(terms)], 0)
        steal.inputs[1].script_sig = witness(offers[0][3], b"\x01")
        check(mode + " pledge cannot authorize withdrawal", steal, 1, offers[0][1], False)
        own = PrivateKey.from_int(12)
        steal.inputs[1].script_sig = witness(sign_full(steal, 1, offers[0][1], own), b"\x01")
        check(mode + " owner can independently revoke source", steal, 1, offers[0][1], True)
    return records


def rejected(operation):
    try:
        operation()
    except ValueError:
        return
    raise AssertionError("invalid wallet operation succeeded")


def interoperability():
    vectors = {}
    for mode in ("basic", "once", "color"):
        terms, issue, _, _, offers, resolve = fixture(mode)
        marker = issue.hash() + ZERO
        tx = assemble(terms, issue, offers[:2], terms["expires"] - 1, resolve)
        payload = next(issue.outputs[0].script_pubkey.ops())
        signed = []
        for source, previous, public_key, signature in offers[:2]:
            one = template(terms, marker, [source])
            digest = one.signature_hash(0, previous.value, previous.script_pubkey, PLEDGE)
            signed.append(
                {
                    "outpoint": source.hex(),
                    "satoshis": previous.value,
                    "sourceScriptSha256": sha256(previous.script_pubkey.to_bytes()).hexdigest(),
                    "pubkey": public_key.hex(),
                    "digest": digest.hex(),
                    "signature": signature.hex(),
                }
            )
        vectors[mode] = {
            "registration": payload.hex(),
            "code": hash160(payload).hex(),
            "marker": marker.hex(),
            "markerScriptSha256": sha256(issue.outputs[0].script_pubkey.to_bytes()).hexdigest(),
            "reserveScriptSha256": sha256(issue.outputs[1].script_pubkey.to_bytes()).hexdigest()
            if mode != "basic"
            else None,
            "offers": signed,
            "serializedOutputs": b"".join(o.to_bytes() for o in tx.outputs).hex(),
            "settlementTxid": tx.hex_hash(),
            "minerFee": sum(o[1].value for o in offers[:2])
            + (sum(o.value for o in issue.outputs) if mode != "basic" else 0)
            - sum(o.value for o in tx.outputs),
        }
    return vectors


def wallet_checks():
    for mode in ("basic", "once", "color"):
        terms, issue, deposits, owner, offers, resolve = fixture(mode)
        marker = issue.hash() + ZERO
        expiry = terms["expires"]
        before = expiry - 1
        source, previous, pub, sig = offers[0]
        donor = PrivateKey.from_int(12)
        actual = assemble(terms, issue, offers[:2], before, resolve)
        for now in (expiry, expiry + 1):
            rejected(lambda: pledge(terms, issue, source, donor, now, resolve))
            rejected(lambda: assemble(terms, issue, offers[:2], now, resolve))
            # Expiry does not change the Bitcoin signature or erase an in-flight settlement.
            assert verify(actual, 0 if mode == "basic" else 2, previous)
        rejected(lambda: assemble(terms, issue, [offers[0]], before, resolve))
        rejected(lambda: assemble(terms, issue, [offers[0], offers[0]], before, resolve))
        rejected(lambda: pledge(terms, issue, source[:-1], donor, before, resolve))
        rejected(lambda: inspect_offer(terms, marker, source[:-1], previous, pub, sig))
        rejected(
            lambda: inspect_offer(terms, marker, source, previous, pub, sig[:-1] + bytes([FULL]))
        )
        rejected(lambda: pledge(terms, issue, source, owner, before, resolve))

        def no_longer_live(ref, *, spendable):
            if spendable and ref == source:
                raise ValueError("spent after observation")
            return resolve(ref, spendable=spendable)

        rejected(lambda: assemble(terms, issue, offers[:2], before, no_longer_live))
        different = deepcopy(issue)
        different.outputs[0].value = 2
        rejected(lambda: pledge(terms, different, source, donor, before, resolve))
        rejected(lambda: assemble(terms, different, offers[:2], before, resolve))
        different = deepcopy(issue)
        different.inputs[0].prev_idx += 1
        rejected(lambda: pledge(terms, different, source, donor, before, resolve))
        different = deepcopy(issue)
        payload = next(issue.outputs[0].script_pubkey.ops())
        different.outputs[0].script_pubkey = Script(
            issue.outputs[0].script_pubkey.to_bytes() + bytes([0x61])
        )
        rejected(lambda: pledge(terms, different, source, donor, before, resolve))
        # The hash commits the received advisory binary64 bits, including values that fit float16.
        data = cbor2.loads(payload)
        data["i"] = {"unrecognized": 1.5}
        half = cbor2.dumps(data, canonical=True)
        wide = half.replace(bytes.fromhex("f93e00"), bytes.fromhex("fb3ff8000000000000"), 1)
        assert wide != half
        different.outputs[0].script_pubkey = marker_script(wide)
        pledge(terms, different, source, donor, before, resolve)
        rejected(lambda: marker_script(half))
        if mode != "basic":
            different = deepcopy(issue)
            different.outputs[1].value -= 1
            rejected(lambda: pledge(terms, different, source, donor, before, resolve))
            rejected(lambda: assemble(terms, different, offers[:2], before, resolve))
            different.outputs[1].value += 1
            different.outputs[1].script_pubkey = previous.script_pubkey
            rejected(lambda: pledge(terms, different, source, donor, before, resolve))
        check = lambda *_: (deposits, 400 if mode == "color" else None)
        raw = encode_offer(
            bytes(32),
            hash160(payload),
            marker,
            source,
            pub,
            sig,
            b"fixture",
            b"fixture-token" if mode == "color" else None,
        )
        accepted = lambda x: decode_offer(x, terms, bytes(32), hash160(payload), marker, check)
        assert accepted(raw) == (offers[0], 400)
        for field, repl in (
            ("chain", b"h" * 32),
            ("code", b"h" * 20),
            ("marker", b"h" * 36),
            ("source", source[:-1]),
            ("sig", sig[:-1] + b"A"),
            ("beef", b""),
        ):
            msg = cbor2.loads(raw)
            msg[field] = repl
            rejected(lambda: accepted(cbor2.dumps(msg, canonical=True)))
        if mode == "color":
            rejected(
                lambda: decode_offer(
                    raw, terms, bytes(32), hash160(payload), marker, lambda *_: (deposits, 399)
                )
            )

            def no_longer_admitted(ref, *, spendable):
                parent, units = resolve(ref, spendable=spendable)
                return parent, 399 if spendable and ref == source else units

            rejected(lambda: assemble(terms, issue, offers[:2], before, no_longer_admitted))
    # CompactSize's input-count boundary must not impose a 254-input ceiling.
    terms, issue, _, _, _, _ = fixture("basic")
    donor = PrivateKey.from_int(41)
    parent = Tx(
        1,
        [input_for(b"D" * 32 + ZERO)],
        [TxOutput(4, pay_script(donor.public_key.to_bytes())) for _ in range(255)],
        0,
    )

    def resolve(ref, *, spendable):
        return parent, None

    offers = []
    for i, o in enumerate(parent.outputs):
        ref = parent.hash() + i.to_bytes(4, "little")
        pub, sig = pledge(terms, issue, ref, donor, terms["expires"] - 1, resolve)
        offers.append((ref, o, pub, sig))
    for n in (253, 255):
        tx = assemble(terms, issue, offers[:n], terms["expires"] - 1, resolve)
        assert len(tx.inputs) == n and tx.to_bytes()[4:7] == b"\xfd" + n.to_bytes(2, "little")
        assert verify(tx, n - 1, offers[n - 1][1])


def replay_node(container, rows):
    """Independently replay precisely the BitcoinX script contexts using SV Node."""
    cfg = subprocess.check_output(
        ["docker", "inspect", "-f", "{{.HostConfig.NetworkMode}}", container], text=True
    ).strip()
    if cfg != "none":
        raise ValueError("requires an isolated --network none regtest")
    for case in rows:
        req = [
            {
                "tx": case["wire"],
                "n": case["index"],
                "txo": {"lock": case["sourceScript"], "value": case["sourceValue"], "height": 3},
                "reportflags": True,
            }
        ]
        run = subprocess.check_output(
            [
                "docker",
                "exec",
                container,
                "bitcoin-cli",
                "-datadir=/data",
                "-regtest",
                "verifyscript",
                json.dumps(req),
                "false",
                "10000",
            ],
            text=True,
        )
        result = json.loads(run)[0]
        status = result["result"]
        assert status in ("ok", "error") and (status == "ok") == case["valid"], (
            case["name"],
            result,
        )


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--node-vectors", type=Path, help="write replayable verifyscript cases to this path"
    )
    parser.add_argument(
        "--node", help="replay through this isolated regtest SV Node Docker container"
    )
    parser.add_argument(
        "--write-vectors", action="store_true", help="regenerate frozen interoperability vectors"
    )
    args = parser.parse_args()
    rows = suite()
    wallet_checks()
    path = Path(__file__).with_name("vectors.json")
    vectors = interoperability()
    if args.write_vectors:
        path.write_text(json.dumps(vectors, indent=2) + "\n")
    assert json.loads(path.read_text()) == vectors, (
        "unexpected change to frozen interoperability vectors"
    )
    if args.node_vectors:
        args.node_vectors.write_text(json.dumps(rows, separators=(",", ":")) + "\n")
    if args.node:
        replay_node(args.node, rows)
    print(
        f"{len(rows)} Script expectations across basic BSV, one-shot BSV and 1Color; "
        f"wallet boundaries and 3 frozen vectors passed"
        + (f"; SV Node matched all {len(rows)} results" if args.node else "")
    )
