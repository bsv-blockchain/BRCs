"""EPIC fixed-key invoice encoder and public marker unlock (post-Genesis BSV)."""
from hashlib import sha256
from pathlib import Path
import re
from struct import pack
import sys

from bitcoinx import (Ops, PublicKey, Script, Tx, TxInput, TxOutput, double_sha256,
                      hash160, push_item, ripemd160)

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from epic_cbor import decode_payload


PROFILE = "https://brc.dev/epic/v1/fixed-key-invoice"
MAX_MONEY = 2_100_000_000_000_000
SCOPE = 0x41

# The last executed separator is immediately before CHECKSIGVERIFY and TRUE.
SCRIPT_CODE = bytes([Ops.OP_CHECKSIGVERIFY, Ops.OP_1])
SCRIPT_AND_VALUE = bytes([len(SCRIPT_CODE)]) + SCRIPT_CODE + pack("<Q", 1)


def authenticating_program():
    """Import the normative bytes by digest, independent of names/line numbers."""
    spec = Path(__file__).resolve().parents[4] / "scripts" / "0215.md"
    digest = "a7689b1f7f38b3a10b1581998d4ffa957a72ebdd371d0a723a3caab29fbbd42b"
    for candidate in re.findall(r"^([0-9a-f]{1884})$", spec.read_text(), re.M):
        program = bytes.fromhex(candidate)
        if sha256(program).hexdigest() == digest and program[-1] == Ops.OP_CHECKSIGVERIFY:
            return program[:-1] + bytes([Ops.OP_CODESEPARATOR]) + SCRIPT_CODE
    raise ValueError("BRC-215 PART_A could not be verified")


def payment_output(terms):
    if set(terms) != {"profile", "amount", "key"} or terms["profile"] != PROFILE:
        raise ValueError("wrong invoice profile or fields")
    amount = terms["amount"]
    if not isinstance(amount, str) or not re.fullmatch(r"[1-9][0-9]{0,15}", amount):
        raise ValueError("amount must be a positive canonical decimal satoshi string")
    if int(amount) > MAX_MONEY:
        raise ValueError("amount exceeds MAX_MONEY")
    key = terms["key"]
    if not isinstance(key, bytes) or len(key) != 33 or key[0] not in (2, 3):
        raise ValueError("expected compressed public key")
    PublicKey.from_bytes(key)  # Validate the curve point.
    p2pkh = bytes.fromhex("76a914") + hash160(key) + bytes.fromhex("88ac")
    return TxOutput(int(amount), Script(p2pkh))


def locking_script(payload):
    """Caller performs EPIC core validation including c against the actual issuance."""
    descriptor = decode_payload(payload)
    output = payment_output(descriptor["p"]).to_bytes()
    # Witness from bottom to top: locktime, tail of outputs, sequence, tail of outpoints,
    # and hashSequence || this outpoint. Each segment below emits literal Script bytes.
    return Script(b"".join([
        push_item(payload), bytes([Ops.OP_DROP]),
        bytes([Ops.OP_DEPTH, Ops.OP_5, Ops.OP_NUMEQUALVERIFY]),
        bytes([Ops.OP_SIZE]), push_item(bytes([68])), bytes([Ops.OP_NUMEQUALVERIFY]),
        bytes([Ops.OP_DUP]), push_item(bytes([32])),
        bytes([Ops.OP_SPLIT, Ops.OP_NIP, Ops.OP_ROT, Ops.OP_CAT, Ops.OP_HASH256,
               Ops.OP_SWAP, Ops.OP_CAT]),
        push_item(SCRIPT_AND_VALUE), bytes([Ops.OP_CAT, Ops.OP_SWAP, Ops.OP_SIZE,
                                          Ops.OP_4, Ops.OP_NUMEQUALVERIFY, Ops.OP_CAT]),
        push_item(output), bytes([Ops.OP_ROT, Ops.OP_CAT, Ops.OP_HASH256, Ops.OP_CAT]),
        bytes([Ops.OP_SWAP, Ops.OP_SIZE, Ops.OP_4, Ops.OP_NUMEQUALVERIFY, Ops.OP_CAT]),
        push_item(pack("<I", 1)), bytes([Ops.OP_SWAP, Ops.OP_CAT]),
        push_item(pack("<I", SCOPE)), bytes([Ops.OP_CAT]), authenticating_program(),
    ]))


def settlement(issuance, expected_digest, funding_inputs, other_outputs):
    """Construct an unsigned payment from a verified live issuance and the scanned digest.

    The caller independently validates chain state, uniqueness, native funding sources,
    amounts and fees before signing. The marker itself needs no wallet signature.
    """
    if not issuance.outputs or issuance.outputs[0].value != 1:
        raise ValueError("expected a one-satoshi registration at output zero")
    script = issuance.outputs[0].script_pubkey
    payload = next(iter(script.ops()), None)
    if not isinstance(payload, bytes) or ripemd160(payload) != expected_digest:
        raise ValueError("registration differs from scanned digest")
    descriptor = decode_payload(payload)
    if not any(outpoint(inp) == descriptor["c"] for inp in issuance.inputs):
        raise ValueError("issuance does not consume registration reference")
    if locking_script(payload) != script:
        raise ValueError("substituted registration script")
    marker = TxInput(issuance.hash(), 0, Script(), 0xffffffff)
    inputs = [marker, *funding_inputs]
    if len({outpoint(inp) for inp in inputs}) != len(inputs):
        raise ValueError("duplicate settlement input")
    tx = Tx(1, inputs, [payment_output(descriptor["p"]), *other_outputs], 0)
    tx.inputs[0].script_sig = unlocking_script(tx)
    return tx


def outpoint(txin):
    return txin.prev_hash + pack("<I", txin.prev_idx)


def unlock_fields(tx, marker_index=0):
    marker = tx.inputs[marker_index]
    others = b"".join(outpoint(i) for index, i in enumerate(tx.inputs) if index != marker_index)
    seq_hash = double_sha256(b"".join(pack("<I", i.sequence) for i in tx.inputs))
    tail = b"".join(o.to_bytes() for o in tx.outputs[1:])
    return [pack("<I", tx.locktime), tail, pack("<I", marker.sequence),
            others, seq_hash + outpoint(marker)]


def unlocking_script(tx):
    """Build the marker unlock for input zero after inputs/outputs/locktime are fixed."""
    if tx.version != 1 or not tx.inputs or not tx.outputs:
        raise ValueError("expected a version-1 transaction with inputs and outputs")
    return Script(b"".join(push_item(field) for field in unlock_fields(tx)))
