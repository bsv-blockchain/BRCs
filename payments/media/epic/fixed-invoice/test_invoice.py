"""Run BitcoinX checks, recreate the complete fixture and compare it with frozen bytes."""
from hashlib import sha256
from pathlib import Path
from struct import pack
import argparse
import json

from bitcoinx import (InterpreterError, InterpreterLimits, MinerPolicy, PrivateKey, Script,
                      SigHash, Tx, TxInput, TxInputContext, TxOutput, double_sha256,
                      hash160, push_item, ripemd160)
import cbor2
from fixed_invoice import PROFILE, SCOPE, SCRIPT_CODE, locking_script, outpoint, payment_output, settlement, unlock_fields, unlocking_script


def hexscript(s):
    return s.to_bytes().hex()


def p2pkh(key):
    return Script(bytes.fromhex("76a914") + hash160(key.public_key.to_bytes()) + bytes.fromhex("88ac"))


def source_key(n):
    return PrivateKey.from_int(n)


def funding_input(tx, index, parent, parent_index, key):
    output = parent.outputs[parent_index]
    digest = tx.signature_hash(index, output.value, output.script_pubkey, SigHash(SCOPE))
    sig = key.sign(digest, hasher=None) + bytes([SCOPE])
    tx.inputs[index].script_sig = Script(push_item(sig) + push_item(key.public_key.to_bytes()))


def evaluate(tx, index, output):
    limits = InterpreterLimits(MinerPolicy(1_000_000, 128, 128 << 20, 1_000_000, 8),
                               is_genesis_enabled=True, is_consensus=False)
    try:
        return bool(TxInputContext(tx, index, output).verify_input(limits, True))
    except InterpreterError:
        return False


def fixtures():
    payer, payee = source_key(2), source_key(3)
    # Synthetic funding parent. Source transactions provide the isolated test UTXO set.
    base = Tx(1, [TxInput(b"\x91" * 32, 0, Script(), 0xffffffff)],
              [TxOutput(5000, p2pkh(payer)), TxOutput(9000, p2pkh(payer)),
               TxOutput(5000, p2pkh(payer))], 0)
    terms = {"profile": PROFILE, "amount": "1000", "key": payee.public_key.to_bytes()}
    def issue(index):
        inp = TxInput(base.hash(), index, Script(), 0xffffffff)
        payload = cbor2.dumps({"c": outpoint(inp), "p": terms}, canonical=True)
        tx = Tx(1, [inp], [TxOutput(1, locking_script(payload)),
                          TxOutput(4800, p2pkh(payer))], 0)
        funding_input(tx, 0, base, index, payer)
        assert evaluate(tx, 0, base.outputs[index])
        return tx, payload
    issuer, payload = issue(0)
    # DAG-CBOR requires a float to occupy 64 bits even if binary16 could store it.
    root = cbor2.loads(payload)
    def with_metadata(value):
        return (b"\xa3" + cbor2.dumps("c") + cbor2.dumps(root["c"]) +
                cbor2.dumps("i") + cbor2.dumps({"score": None})[:-1] + value +
                cbor2.dumps("p") + cbor2.dumps(terms, canonical=True))
    extended = with_metadata(bytes.fromhex("fb3ff8000000000000"))
    assert locking_script(extended).to_bytes()[len(push_item(extended)):] == (
        locking_script(payload).to_bytes()[len(push_item(payload)):])
    try:
        locking_script(with_metadata(bytes.fromhex("f93e00")))
    except ValueError:
        pass
    else:
        raise AssertionError("accepted a half-precision metadata float")
    twin, _ = issue(2)
    marker = issuer.outputs[0]
    change = TxOutput(7601, p2pkh(payer))
    first = payment_output(terms)
    def build(outputs, *, version=1, locktime=0):
        return Tx(version, [TxInput(issuer.hash(), 0, Script(), 0xffffffff),
                            TxInput(base.hash(), 1, Script(), 0xffffffff)],
                  outputs, locktime)

    # Normal payer entry point authenticates the exact registration and output.
    funding = TxInput(base.hash(), 1, Script(), 0xffffffff)
    prepared = settlement(issuer, ripemd160(payload), [funding], [change])
    assert prepared.outputs[0] == first and evaluate(prepared, 0, marker)
    bad_lock = Tx.from_hex(issuer.to_hex())
    bad_lock.outputs[0].script_pubkey = Script(push_item(payload) + bytes.fromhex("7551"))
    bad_c = Tx.from_hex(issuer.to_hex())
    bad_c.inputs[0].prev_idx = 2
    for candidate, code, inputs in [
        (issuer, ripemd160(b"unrelated"), [funding]),
        (bad_lock, ripemd160(payload), [funding]),
        (bad_c, ripemd160(payload), [funding]),
        (issuer, ripemd160(payload), [funding, funding]),
    ]:
        try:
            settlement(candidate, code, inputs, [change])
        except ValueError:
            continue
        raise AssertionError("accepted a substituted issuance or duplicate source")

    records = []
    def record(name, tx, target=0, expected=True, mark_index=None):
        for index, inp in enumerate(tx.inputs):
            if inp.prev_hash == base.hash():
                funding_input(tx, index, base, inp.prev_idx, payer)
                assert evaluate(tx, index, base.outputs[inp.prev_idx])
        parent = twin if tx.inputs[target].prev_hash == twin.hash() else issuer
        assert evaluate(tx, target, parent.outputs[0]) == expected, name
        delta = {"name":name, "rawTx":tx.to_hex(), "inputIndex":target,
                 "expectedMarkerValid":expected}
        if mark_index is not None:
            assert evaluate(tx, mark_index, issuer.outputs[0])
            delta["otherMarkerValidAt"] = mark_index
        records.append(delta)
    def with_fields(tx, fields, index=0):
        tx.inputs[index].script_sig = Script(b"".join(push_item(f) for f in fields))
        return tx

    for name, outputs in [("just-output-zero", [first]), ("change-output", [first, change]),
                          ("arbitrary-output-tail", [first, TxOutput(0, Script.from_hex("006a020102")), change]),
                          ("compactsize-253-tail-script", [first, TxOutput(0, Script(b"\x00\x6a"+b"\x61"*251)), change])]:
        tx = build(outputs)
        tx.inputs[0].script_sig = unlocking_script(tx)
        record(name, tx)
    # BRC-215's signer assembles strict low-S DER inside Script. Cover the two rare
    # integer-encoding boundaries deterministically by varying an otherwise inert locktime.
    order = int("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141", 16)
    r = int("f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9", 16)
    seen = set()
    for locktime in range(10000):
        tx = build([first, change], locktime=locktime)
        digest = tx.signature_hash(0, 1, Script(SCRIPT_CODE), SigHash(SCOPE))
        original = ((int.from_bytes(digest, "big") + 2*r)*pow(3, -1, order)) % order
        low_s = min(original, order-original)
        unsigned = low_s.to_bytes(32, "big")
        if unsigned[0] == 0:
            label = "DER-short-S-sign-padding" if unsigned[1] & 0x80 else "DER-short-S"
        elif original > order // 2:
            label = "DER-high-S-normalized"
        else:
            continue
        if label not in seen:
            tx.inputs[0].script_sig = unlocking_script(tx)
            record(label, tx)
            seen.add(label)
        if len(seen) == 3:
            break
    assert len(seen) == 3
    valid = build([first, change])
    fields = unlock_fields(valid)
    for name, outputs in [("underpay", [TxOutput(999, first.script_pubkey), change]),
                          ("overpay", [TxOutput(1001, first.script_pubkey), change]),
                          ("redirect", [TxOutput(1000, p2pkh(payer)), change]),
                          ("pay-at-output-one", [change, first]),
                          ("nonstandard-same-key", [TxOutput(1000, Script(first.script_pubkey.to_bytes()+b"\x61")), change])]:
        tx = build(outputs)
        record(name, with_fields(tx, unlock_fields(tx)), expected=False)
    tx = build([first, change], version=2)
    record("version-two-with-rebuilt-witness", with_fields(tx, unlock_fields(tx)), expected=False)
    tx = build([first, change], locktime=1)
    record("replayed-locktime", with_fields(tx, fields), expected=False)
    tx = build([first, change]); tx.inputs[1].sequence -= 1
    record("replayed-sequence-hash", with_fields(tx, fields), expected=False)
    for name, i, replacement in [
        ("short-locktime", 0, b"\x00"),
        ("added-tail-byte", 1, fields[1]+b"\x00"),
        ("truncated-tail", 1, fields[1][:-1]),
        ("short-sequence", 2, b"\xff"),
        ("substituted-source", 3, b"\x00" * 36),
        ("copy-input-zero-instead-of-siblings", 3, outpoint(valid.inputs[0])),
        ("bad-sequence-hash",4,b"\x00" * 32+fields[4][32:]),
        ("short-outpoint",4,fields[4][:-1]),
    ]:
        changed = fields.copy(); changed[i] = replacement
        record(name, with_fields(build([first, change]), changed), expected=False)
    for name, forged in [("injected-DER-signature", fields+[bytes.fromhex("300602010102010141")]),
                         ("injected-sighash-ANYONECANPAY",fields+[b"\xc1"]),
                         ("missing-witness-field", fields[:-1])]:
        record(name, with_fields(build([first, change]), forged), expected=False)
    two = build([first, change])
    two.inputs.insert(1, TxInput(twin.hash(), 0, Script(), 0xffffffff))
    with_fields(two, unlock_fields(two, 0), 0)
    with_fields(two, unlock_fields(two, 1), 1)
    record("two-markers-one-payment", two, target=1, expected=False, mark_index=0)
    wrong_value = TxOutput(2, marker.script_pubkey)
    with_fields(valid, fields)
    assert not evaluate(valid, 0, wrong_value)
    digest = valid.signature_hash(0, 1, Script(SCRIPT_CODE), SigHash(SCOPE))
    expected_preimage = (pack("<I", 1) + double_sha256(outpoint(valid.inputs[0])+fields[3]) +
                         fields[4] + bytes([2]) + SCRIPT_CODE + pack("<Q",1) + fields[2] +
                         double_sha256(first.to_bytes()+fields[1]) + fields[0] + pack("<I",SCOPE))
    assert double_sha256(expected_preimage) == digest
    for bad in ["0","00","01","-1",1,"2100000000000001"]:
        try:
            payment_output(dict(terms, amount=bad))
        except ValueError:
            continue
        raise AssertionError(f"bad amount {bad!r}")
    try:
        payment_output(dict(terms, key=bytes.fromhex("02"+"ff"*32)))
    except ValueError:
        pass
    else:
        raise AssertionError("invalid public key accepted")
    return {"profile":PROFILE, "payload":payload.hex(), "paymentOutput":first.to_bytes().hex(),
            "lockingScriptSha256":sha256(marker.script_pubkey.to_bytes()).hexdigest(),
            "funding":base.to_hex(),"issuance":issuer.to_hex(),"secondIssuance":twin.to_hex(),
            "changeCasePreimage":expected_preimage.hex(),"changeCaseDigest":digest.hex(),"cases":records}


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write-vectors", action="store_true")
    generated = fixtures()
    file = Path(__file__).with_name("vectors.json")
    if parser.parse_args().write_vectors:
        file.write_text(json.dumps(generated, indent=2)+"\n")
    assert generated == json.loads(file.read_text())
    print(f"BitcoinX verified {len(generated['cases'])} transaction cases, funding signatures and byte reproducibility")
