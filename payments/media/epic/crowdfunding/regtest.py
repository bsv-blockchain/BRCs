"""Mine all three funding variants on an isolated, expendable SV Node regtest."""

import argparse
from decimal import Decimal
from io import BytesIO
import json
from functools import lru_cache
import subprocess

import cbor2
from bitcoinx import (
    BitcoinRegtest,
    PrivateKey,
    Script,
    Tx,
    TxOutput,
    Ops,
    item_to_int,
    double_sha256,
    hash160,
    pack_varint,
    read_varint,
    push_int,
    push_item,
)

from crowdfund import (
    ONE,
    PROFILE,
    ZERO,
    assemble,
    encode_offer,
    decode_offer,
    guarded,
    input_for,
    marker_script,
    pay_script,
    pledge,
    point,
    reserve_script,
    target,
    token_prefix,
    witness,
)
from test_crowdfund import sign_full


def mined_beef(rpc, transactions):
    """Create BRC-62 v1 from this fixture's two-transaction blocks using complete BRC-74 paths."""
    paths, bodies = [], []
    for i, tx in enumerate(transactions):
        block_id = rpc("getrawtransaction", tx.hex_hash(), 1)["blockhash"]
        block = rpc("getblock", block_id)
        assert len(block["tx"]) == 2 and block["tx"][1] == tx.hex_hash()
        sibling = bytes.fromhex(block["tx"][0])[::-1]
        # One tree level, two leaves. Offset 0 sibling and offset 1 relevant transaction.
        paths.append(
            pack_varint(block["height"])
            + bytes.fromhex("01020000")
            + sibling
            + bytes.fromhex("0102")
            + tx.hash()
        )
        bodies.append(tx.to_bytes() + b"\x01" + pack_varint(i))
    return (
        bytes.fromhex("0100beef")
        + pack_varint(len(paths))
        + b"".join(paths)
        + pack_varint(len(bodies))
        + b"".join(bodies)
    )


def read_mined_beef(rpc, raw):
    """Verify this closed corpus's BEEF/BUMP against independently resolved active-chain headers."""
    stream = BytesIO(raw)
    take = stream.read
    assert take(4) == bytes.fromhex("0100beef")
    count = read_varint(take)
    assert count in (1, 2)
    subjects = []
    for _ in range(count):
        height = read_varint(take)
        assert take(4) == bytes.fromhex("01020000")
        left = take(32)
        assert take(2) == bytes.fromhex("0102")
        right = take(32)
        header = rpc("getblockheader", rpc("getblockhash", height))
        assert header["merkleroot"] == double_sha256(left + right)[::-1].hex()
        subjects.append(right)
    assert read_varint(take) == count
    rows = []
    for i in range(count):
        tx = Tx.read(take)
        assert take(1) == b"\x01" and read_varint(take) == i and subjects[i] == tx.hash()
        rows.append(tx)
    assert not take(1)
    return rows


def fixed_supply_topic(rpc, asset):
    """Independent closed-fixture 1Color topic check from actual mined parent bodies.
    This test's only deploy is fixed supply at vout 0; no authority, mint or legacy encoding.
    """
    deploy_id = asset[:-2]
    asset_wire = bytes.fromhex(deploy_id)[::-1]

    @lru_cache(maxsize=None)
    def confirmed(txid):
        entry = rpc("getrawtransaction", txid, 1)
        assert entry["confirmations"] > 0
        tx = Tx.from_hex(entry["hex"])
        assert tx.hex_hash() == txid
        return tx

    def quantity(script, token_id):
        it = iter(script.ops())
        ident, encoded, drop = next(it, None), next(it, None), next(it, None)
        if ident != token_id or not isinstance(encoded, bytes) or drop != Ops.OP_2DROP:
            return 0
        value = item_to_int(encoded)
        assert 0 < value <= 2**64 - 1
        assert script.to_bytes().startswith(
            push_item(token_id) + push_int(value) + bytes([Ops.OP_2DROP])
        )
        return value

    @lru_cache(maxsize=None)
    def admitted(txid):
        tx = confirmed(txid)
        if txid == deploy_id:
            minted = quantity(tx.outputs[0].script_pubkey, b"")
            assert minted
            return {0: minted}
        described = {
            i: n
            for i, o in enumerate(tx.outputs)
            if (n := quantity(o.script_pubkey, asset_wire)) > 0
        }
        if not described:
            return {}
        total_in = 0
        for inp in tx.inputs:
            if inp.prev_hash == bytes(32):
                continue
            parent_id = inp.prev_hash[::-1].hex()
            parent = confirmed(parent_id)
            ident = b"" if parent_id == deploy_id and inp.prev_idx == 0 else asset_wire
            if quantity(parent.outputs[inp.prev_idx].script_pubkey, ident):
                total_in += admitted(parent_id).get(inp.prev_idx, 0)
        assert sum(described.values()) <= total_in, "unbacked 1Color output"
        return described

    return admitted


def run(container):
    def exec_cli(*args):
        return subprocess.check_output(["docker", *args], text=True).strip()

    if exec_cli("inspect", "-f", "{{.HostConfig.NetworkMode}}", container) != "none":
        raise ValueError("requires an isolated --network none disposable node")

    def rpc(method, *args):
        raw = exec_cli(
            "exec", container, "bitcoin-cli", "-datadir=/data", "-regtest", method, *map(str, args)
        )
        try:
            return json.loads(raw, parse_float=Decimal)
        except json.JSONDecodeError:
            return raw

    assert rpc("getblockchaininfo")["chain"] == "regtest"
    if rpc("getblockcount") < 105:
        rpc("generate", 105 - rpc("getblockcount"))

    def submit(tx):
        assert rpc("sendrawtransaction", tx.to_hex(), "true") == tx.hex_hash()
        rpc("generate", 1)
        assert rpc("getrawtransaction", tx.hex_hash(), 1)["confirmations"] >= 1

    owner = PrivateKey.from_int(31)
    donors = [PrivateKey.from_int(x) for x in (32, 33, 34, 35)]

    def ordinary(key):
        return pay_script(key.public_key.to_bytes())

    def get_funds():
        id_ = rpc("sendtoaddress", str(owner.public_key.to_address(network=BitcoinRegtest)), "0.01")
        rpc("generate", 1)
        t = Tx.from_hex(rpc("gettransaction", id_)["hex"])
        i = next(
            i
            for i, o in enumerate(t.outputs)
            if o.script_pubkey == ordinary(owner) and o.value == 1_000_000
        )
        return input_for(t.hash() + i.to_bytes(4, "little")), t.outputs[i]

    def signer(tx, i, source):
        tx.inputs[i].script_sig = witness(
            sign_full(tx, i, source, owner), owner.public_key.to_bytes()
        )

    result = []
    for mode in ("basic", "once", "color"):
        once = mode != "basic"
        color = mode == "color"
        contributions = (
            [40_000, 60_000, 45_000, 55_000] if once else [40_000, 75_000, 45_000, 70_000]
        )
        si, so = get_funds()
        asset = "bsv"
        if color:
            minted_script = (
                bytes([0])
                + push_int(sum(contributions))
                + bytes([0x6D])
                + ordinary(owner).to_bytes()
            )
            minted = Tx(
                1, [si], [TxOutput(1, Script(minted_script)), TxOutput(980_000, ordinary(owner))], 0
            )
            signer(minted, 0, so)
            submit(minted)
            inputs = [input_for(minted.hash() + ZERO), input_for(minted.hash() + ONE)]
            orig = minted.outputs
            asset = minted.hex_hash() + "_0"
        else:
            inputs, orig = [si], [so]
        funded = [
            TxOutput(
                1 if color else units,
                guarded(k.public_key.to_bytes(), asset, units) if once else ordinary(k),
            )
            for k, units in zip(donors, contributions)
        ]
        funded.append(
            TxOutput(
                sum(o.value for o in orig) - sum(o.value for o in funded) - 20_000, ordinary(owner)
            )
        )
        deposits = Tx(1, inputs, funded, 0)
        for i, o in enumerate(orig):
            signer(deposits, i, o)
        submit(deposits)
        refs = [deposits.hash() + i.to_bytes(4, "little") for i in range(4)]
        terms = {
            "profile": PROFILE,
            "key": owner.public_key.to_bytes(),
            "asset": asset,
            "script": ordinary(owner).to_bytes(),
            "goal": "100000",
            "fee": "15000",
            "expires": 2_000_000_000,
        }
        if once:
            terms.update(
                mode="once", coins=[[r, str(u)] for r, u in sorted(zip(refs, contributions))]
            )
        mi, mo = get_funds()
        payload = cbor2.dumps({"p": terms, "c": point(mi)}, canonical=True)
        outputs = [TxOutput(1, marker_script(payload))]
        if once:
            outputs.append(TxOutput(15_000, reserve_script()))
        outputs.append(TxOutput(mo.value - sum(o.value for o in outputs) - 20_000, ordinary(owner)))
        issue = Tx(1, [mi], outputs, 0)
        signer(issue, 0, mo)
        submit(issue)
        topic = fixed_supply_topic(rpc, asset) if color else None

        def resolve(r, *, spendable):
            n = refs.index(r)
            if spendable:
                assert rpc("gettxout", deposits.hex_hash(), n)
            return deposits, topic(deposits.hex_hash())[n] if color else None

        chain = bytes.fromhex(rpc("getblockhash", 0))
        code = hash160(payload)
        marker = issue.hash() + ZERO
        source_proof = mined_beef(rpc, [deposits])
        color_proof = mined_beef(rpc, [minted, deposits]) if color else None

        def verify_artifacts(beef, packet, ref, _terms):
            (parent,) = read_mined_beef(rpc, beef)
            if color:
                deploy, transfer = read_mined_beef(rpc, packet)
                assert (
                    deploy.hex_hash() + "_0" == _terms["asset"] and transfer.hash() == parent.hash()
                )
                assert any(
                    i.prev_hash == deploy.hash() and i.prev_idx == 0 for i in transfer.inputs
                )
            n = int.from_bytes(ref[32:], "little")
            assert rpc("gettxout", parent.hex_hash(), n)
            return parent, topic(parent.hex_hash())[n] if color else None

        packets = []
        for i in range(2 if once else 4):
            key, sig = pledge(terms, issue, refs[i], donors[i], terms["expires"] - 1, resolve)
            packets.append(
                encode_offer(chain, code, marker, refs[i], key, sig, source_proof, color_proof)
            )
        # The assembler below receives only public packets and registration/chain evidence.
        offers = [
            decode_offer(raw, terms, chain, code, marker, verify_artifacts)[0] for raw in packets
        ]
        final = assemble(terms, issue, offers[:2], terms["expires"] - 1, resolve)
        submit(final)
        output = rpc("gettxout", final.hex_hash(), 0)
        assert output["scriptPubKey"]["hex"] == target(terms).script_pubkey.to_hex()
        assert int(output["value"] * 100_000_000) == (1 if color else 100_000)
        assert bool(rpc("gettxout", issue.hex_hash(), 0)) == (not once)
        second_settlement = None
        if not once:
            second = assemble(terms, issue, offers[2:], terms["expires"] - 1, resolve)
            assert set(map(point, final.inputs)).isdisjoint(map(point, second.inputs))
            assert second.outputs == final.outputs
            submit(second)
            second_settlement = second.hex_hash()
            assert rpc("gettxout", final.hex_hash(), 0)["confirmations"] >= 2
            assert rpc("gettxout", second_settlement, 0)["confirmations"] >= 1
            assert all(not rpc("gettxout", deposits.hex_hash(), i) for i in range(4))
            assert rpc("gettxout", issue.hex_hash(), 0)
        if color:
            assert topic(final.hex_hash()) == {0: 100_000}
            assert sum(contributions) == 200_000
            assert (
                deposits.outputs[0].script_pubkey.to_bytes().startswith(token_prefix(asset, 40_000))
            )
            assert (
                deposits.outputs[1].script_pubkey.to_bytes().startswith(token_prefix(asset, 60_000))
            )
            assert target(terms).script_pubkey.to_bytes().startswith(token_prefix(asset, 100_000))
        result.append(
            dict(
                mode=mode,
                issue=issue.hex_hash(),
                settlement=final.hex_hash(),
                disjointBasicSettlement=second_settlement,
                confirmations=output["confirmations"],
                tokenUnits=topic(final.hex_hash())[0] if color else None,
            )
        )
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("container", help="disposable private SV Node regtest container")
    run(p.parse_args().container)
