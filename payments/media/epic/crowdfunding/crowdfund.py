"""EPIC assurance contracts. Byte-exact scripts, portable one-round pledges and assembly."""

from hashlib import sha256
from pathlib import Path
import re
import sys
from functools import lru_cache
from struct import pack

import cbor2
from bitcoinx import (
    Ops as O,
    PublicKey,
    Script,
    SigHash,
    Signature,
    Tx,
    TxInput,
    TxOutput,
    double_sha256,
    hash160,
    int_to_item,
    pack_varbytes,
    push_int,
    push_item,
)

from bitcoinx.consts import CURVE_ORDER
from bitcoinx.signature import compact_signature_to_der

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from epic_cbor import decode_payload

PROFILE = "https://brc.dev/epic/v1/crowdfund"
MONEY = 2_100_000_000_000_000
U64 = (1 << 64) - 1
FINAL = 0xFFFFFFFF
ZERO = bytes(4)
ONE = pack("<I", 1)
FULL = SigHash(0x41)
PLEDGE = SigHash(0xC1)
# Last output: zero value, 44-byte script OP_FALSE OP_RETURN PUSH41 "EPICF" M.
TAG_PREFIX = bytes(8) + bytes.fromhex("2c006a29") + b"EPICF"
CHECK = bytes([O.OP_CHECKSIGVERIFY, O.OP_1])
GUARD_CHECK = CHECK + bytes([O.OP_ENDIF])


def require(test, reason):
    if not test:
        raise ValueError(reason)


def amount(value, maximum):
    require(
        isinstance(value, str) and re.fullmatch("[1-9][0-9]{0,19}", value),
        "noncanonical positive amount",
    )
    result = int(value)
    require(result <= maximum, "amount overflow")
    return result


def compressed(key):
    require(
        isinstance(key, bytes) and len(key) == 33 and key[0] in (2, 3), "compressed key required"
    )
    PublicKey.from_bytes(key)
    return key


def checked(terms):
    keys = {"profile", "asset", "goal", "script", "fee", "expires", "key"}
    once = terms.get("mode") == "once"
    require(set(terms) == (keys | {"mode", "coins"} if once else keys), "unexpected fields")
    require(terms["profile"] == PROFILE, "profile")
    color = terms["asset"] != "bsv"
    require(
        not color
        or (
            once
            and isinstance(terms["asset"], str)
            and re.fullmatch("[0-9a-f]{64}_0", terms["asset"])
        ),
        "asset",
    )
    goal = amount(terms["goal"], U64 if color else MONEY)
    amount(terms["fee"], MONEY - 1)
    require(type(terms["expires"]) is int and 0 < terms["expires"] < 2**53, "expiry")
    compressed(terms["key"])
    dest = terms["script"]
    require(isinstance(dest, bytes) and 0 < len(dest) <= 100_000, "destination size")
    if once:
        coins = terms["coins"]
        require(isinstance(coins, list) and 1 <= len(coins) <= 64, "inventory size")
        before = b""
        total = 0
        for coin in coins:
            require(isinstance(coin, list) and len(coin) == 2, "inventory entry")
            reference, value = coin
            require(
                isinstance(reference, bytes) and len(reference) == 36 and reference > before,
                "unordered or duplicate inventory",
            )
            before = reference
            total += amount(value, U64 if color else MONEY)
        require(total >= goal, "inventory too small")
    return once, color, goal


def ops(*codes):
    return bytes(codes)


@lru_cache(maxsize=1)
def public_check():
    ref = Path(__file__).resolve().parents[4] / "scripts" / "0215.md"
    for line in ref.read_text().splitlines():
        if len(line) == 1884 and re.fullmatch("[0-9a-f]+", line):
            part = bytes.fromhex(line)
            if (
                sha256(part).hexdigest()
                == "a7689b1f7f38b3a10b1581998d4ffa957a72ebdd371d0a723a3caab29fbbd42b"
            ):
                return part[:-1] + ops(O.OP_CODESEPARATOR) + CHECK
    raise ValueError("missing BRC-215 Part A")


def fixed_slice(start, length):
    return (
        push_int(start) + ops(O.OP_SPLIT, O.OP_NIP) + push_int(length) + ops(O.OP_SPLIT, O.OP_DROP)
    )


# The authenticated preimage is kept on altstack through each independent assertion.
GET_P = ops(O.OP_FROMALTSTACK, O.OP_DUP, O.OP_TOALTSTACK)


def member(start, length):
    return GET_P + fixed_slice(start, length)


def check_preimage(code):
    length = 156 + 1 + len(code)
    return (
        GET_P
        + ops(O.OP_SIZE)
        + push_int(length)
        + ops(O.OP_NUMEQUALVERIFY, O.OP_DROP)
        + member(0, 4)
        + push_item(ONE)
        + ops(O.OP_EQUALVERIFY)
        + member(length - 44, 4)
        + push_item(pack("<I", FINAL))
        + ops(O.OP_EQUALVERIFY)
        + member(length - 8, 8)
        + push_item(ZERO + pack("<I", FULL))
        + ops(O.OP_EQUALVERIFY)
    )


def output_hash(code):
    return member(156 + 1 + len(code) - 40, 32)


def scope_check(value):
    # Preserve the DER signature and verify its appended sighash byte.
    return (
        ops(O.OP_DUP, O.OP_SIZE, O.OP_1SUB, O.OP_SPLIT, O.OP_NIP)
        + push_item(bytes([value]))
        + ops(O.OP_EQUALVERIFY)
    )


def clear_stack():
    return ops(O.OP_DEPTH, O.OP_0, O.OP_NUMEQUALVERIFY)


def token_prefix(asset, units):
    return push_item(bytes.fromhex(asset.split("_")[0])[::-1]) + push_int(units) + ops(O.OP_2DROP)


def target(terms):
    _, color, goal = checked(terms)
    script = terms["script"]
    if color:
        operations = iter(Script(script).ops())
        first, second = next(operations, None), next(operations, None)
        empty_payload = (
            ops(O.OP_0, O.OP_DROP) if isinstance(first, bytes) and second == O.OP_DROP else b""
        )
        script = token_prefix(terms["asset"], goal) + empty_payload + script
    return TxOutput(1 if color else goal, Script(script))


def tag(marker):
    require(len(marker) == 36 and marker[-4:] == ZERO, "marker")
    return TxOutput(0, Script(TAG_PREFIX[9:] + marker))


def point(txin):
    return txin.prev_hash + pack("<I", txin.prev_idx)


def input_for(reference):
    require(isinstance(reference, bytes) and len(reference) == 36, "outpoint length")
    return TxInput(reference[:32], int.from_bytes(reference[32:], "little"), Script(), FINAL)


def template(terms, marker, inputs):
    return Tx(1, [input_for(o) for o in inputs], [target(terms), tag(marker)], 0)


def guarded(key, asset="bsv", units=0):
    """Generic prior deposit. One signature by the contributor is all the closer receives."""
    key = push_item(compressed(key))
    bytecode = [
        ops(O.OP_IF),
        scope_check(FULL),
        key,
        ops(O.OP_CHECKSIGVERIFY),
        clear_stack(),
        ops(O.OP_1),
        ops(O.OP_ELSE, O.OP_TOALTSTACK),
        check_preimage(GUARD_CHECK),
        # Stack: signature, exact serialized first output, all prevouts.
        ops(O.OP_DUP, O.OP_HASH256),
        member(4, 32),
        ops(O.OP_EQUALVERIFY),
        push_int(36),
        ops(O.OP_SPLIT, O.OP_DROP),
        push_item(TAG_PREFIX),
        ops(O.OP_SWAP, O.OP_CAT, O.OP_CAT, O.OP_HASH256),
        output_hash(GUARD_CHECK),
        ops(O.OP_EQUALVERIFY),
        scope_check(PLEDGE),
        key,
        ops(O.OP_CHECKSIGVERIFY),
        clear_stack(),
        ops(O.OP_FROMALTSTACK),
        public_check(),
        ops(O.OP_ENDIF),
    ]
    prefix = b"" if asset == "bsv" else token_prefix(asset, units)
    return Script(prefix + b"".join(bytecode))


def marker_siblings():
    # Own outpoint (vout 0), then vout 1 of the same issuance.
    return (
        member(68, 36)
        + ops(O.OP_DUP)
        + fixed_slice(32, 4)
        + push_item(ZERO)
        + ops(O.OP_EQUALVERIFY, O.OP_DUP)
        + fixed_slice(0, 32)
        + push_item(ONE)
        + ops(O.OP_CAT, O.OP_CAT)
    )


def marker_script(payload):
    data = decode_payload(payload)
    terms = data["p"]
    once, _, goal = checked(terms)
    key = push_item(terms["key"])
    prefix = push_item(payload) + ops(O.OP_DROP)
    if not once:
        return Script(prefix + key + ops(O.OP_CHECKSIG))
    bytecode = [
        prefix,
        ops(O.OP_SWAP, O.OP_TOALTSTACK),
        check_preimage(CHECK),
        ops(O.OP_IF),
        scope_check(FULL),
        key,
        ops(O.OP_CHECKSIGVERIFY),
        marker_siblings(),
        # Cancellation may consume only these two inputs. It cannot parasitize a pledge.
        ops(O.OP_ELSE),
        marker_siblings(),
        ops(O.OP_0),
    ]
    # Flags are supplied in reverse inventory order, so the lowest outpoint is processed first.
    for reference, units in terms["coins"]:
        bytecode += [
            ops(O.OP_ROT, O.OP_IF),
            push_int(int(units)),
            ops(O.OP_ADD, O.OP_SWAP),
            push_item(reference),
            ops(O.OP_CAT, O.OP_SWAP, O.OP_ENDIF),
        ]
    bytecode += [
        push_int(goal),
        ops(O.OP_NUMEQUALVERIFY),
        push_item(target(terms).to_bytes() + TAG_PREFIX),
        member(68, 36),
        ops(O.OP_CAT, O.OP_HASH256),
        output_hash(CHECK),
        ops(O.OP_EQUALVERIFY, O.OP_ENDIF),
        ops(O.OP_HASH256),
        member(4, 32),
        ops(O.OP_EQUALVERIFY),
        clear_stack(),
        ops(O.OP_FROMALTSTACK),
        public_check(),
    ]
    return Script(b"".join(bytecode))


def reserve_script():
    # Witness: remaining donor prevouts and public preimage. Match marker and sibling positions.
    return Script(
        b"".join(
            [
                ops(O.OP_TOALTSTACK),
                check_preimage(CHECK),
                member(68, 36),
                ops(O.OP_DUP),
                fixed_slice(32, 4),
                push_item(ONE),
                ops(O.OP_EQUALVERIFY),
                ops(O.OP_DUP),
                fixed_slice(0, 32),
                push_item(ZERO),
                ops(O.OP_CAT, O.OP_SWAP, O.OP_CAT, O.OP_SWAP, O.OP_CAT, O.OP_HASH256),
                member(4, 32),
                ops(O.OP_EQUALVERIFY),
                clear_stack(),
                ops(O.OP_FROMALTSTACK),
                public_check(),
            ]
        )
    )


def preimage(tx, n, prev, code):
    current = tx.inputs[n]
    return (
        pack("<i", tx.version)
        + double_sha256(b"".join(map(point, tx.inputs)))
        + double_sha256(b"".join(pack("<I", i.sequence) for i in tx.inputs))
        + point(current)
        + pack_varbytes(code)
        + pack("<qI", prev.value, current.sequence)
        + double_sha256(b"".join(o.to_bytes() for o in tx.outputs))
        + pack("<II", tx.locktime, FULL)
    )


def witness(*fields):
    return Script(b"".join(push_item(f) for f in fields))


def pay_script(key):
    return Script(bytes.fromhex("76a914") + hash160(compressed(key)) + bytes.fromhex("88ac"))


def registration(terms, issuance):
    """Bind the fields to the exact issuance. Its chain/SPV/state checks are provided by §3."""
    once, _, _ = checked(terms)
    require(issuance.outputs and issuance.outputs[0].value == 1, "marker value")
    first = issuance.outputs[0]
    payload = next(iter(first.script_pubkey.ops()), None)
    doc = decode_payload(payload)
    require(
        doc["p"] == terms and doc["c"] in {point(i) for i in issuance.inputs}, "issuance commitment"
    )
    require(first.script_pubkey == marker_script(payload), "marker program")
    if once:
        require(
            len(issuance.outputs) > 1
            and issuance.outputs[1] == TxOutput(int(terms["fee"]), reserve_script()),
            "incorrect fee reserve",
        )
    return issuance.hash() + ZERO


def permit_new(terms, now):
    require(type(now) is int and 0 <= now < terms["expires"], "expired or invalid clock")


def pledge(terms, issuance, source, owner, now, resolve_source):
    """resolve_source validates chain evidence and, for spendable=True, live spendability. It returns (source parent, verified color units).
    The caller verifies §3 registration freshness, all signing permissions, destination and fees.
    """
    permit_new(terms, now)
    marker = registration(terms, issuance)
    inventory_checked(terms, resolve_source)
    require(isinstance(source, bytes) and len(source) == 36, "invalid pledge outpoint")
    parent, admitted = resolve_source(source, spendable=True)
    require(source[:32] == parent.hash(), "wrong source")
    index = int.from_bytes(source[32:], "little")
    require(index < len(parent.outputs), "source vout")
    prev = parent.outputs[index]
    once, color, _ = checked(terms)
    pub = owner.public_key.to_bytes()
    if once:
        require(source in dict(terms["coins"]), "unlisted source")
        units = int(dict(terms["coins"])[source])
        require(
            prev.script_pubkey == guarded(pub, terms["asset"], units)
            and (not color or admitted == units),
            "source ownership or color",
        )
    else:
        require(prev.script_pubkey == pay_script(pub) and 0 < prev.value <= MONEY, "native source")

    tx = template(terms, marker, [source])
    sig = owner.sign(
        tx.signature_hash(0, prev.value, prev.script_pubkey, PLEDGE), hasher=None
    ) + bytes([PLEDGE])
    return owner.public_key.to_bytes(), sig


def inspect_offer(terms, marker, source, prev, key, sig):
    """Given an independently validated source output, verify replaceable pledge bytes."""
    once, color, _ = checked(terms)
    compressed(key)
    require(isinstance(source, bytes) and len(source) == 36, "pledge outpoint")
    require(isinstance(sig, bytes) and 9 <= len(sig) <= 73 and sig[-1] == PLEDGE, "scope")
    if once:
        inventory = dict(terms["coins"])
        require(source in inventory, "source outside inventory")
        units = int(inventory[source])
        expected = guarded(key, terms["asset"], units)
        require(prev.value == (1 if color else units), "source amount")
    else:
        expected = pay_script(key)
        units = prev.value
        require(0 < units <= MONEY, "source amount")
    require(expected == prev.script_pubkey, "source script")
    tx = template(terms, marker, [source])
    digest = tx.signature_hash(0, prev.value, expected, PLEDGE)
    # Match spending strict-DER/low-S requirements, including rejecting nonminimal DER.
    r, s = Signature.parse_lax_to_r_s(sig[:-1])
    require(
        0 < r < CURVE_ORDER
        and 0 < s <= CURVE_ORDER // 2
        and compact_signature_to_der(r.to_bytes(32, "big") + s.to_bytes(32, "big")) == sig[:-1],
        "strict low-S DER",
    )
    require(
        PublicKey.from_bytes(key).verify_der_signature(sig[:-1], digest, hasher=None),
        "invalid funding signature",
    )
    return units


def assemble(terms, issuance, selections, now, resolve_source):
    """selections is a sequence of (outpoint, source TxOutput, public key, signature)."""
    once, color, goal = checked(terms)
    permit_new(terms, now)
    marker = registration(terms, issuance)
    inventory_checked(terms, resolve_source)
    selected = sorted(selections, key=lambda r: r[0])
    points = [entry[0] for entry in selected]
    require(points and len(set(points)) == len(points), "duplicate/count")
    for reference, previous, _, _ in selected:
        require(isinstance(reference, bytes) and len(reference) == 36, "invalid assembled outpoint")
        parent, admitted = resolve_source(reference, spendable=True)
        index = int.from_bytes(reference[32:], "little")
        require(
            parent.hash() == reference[:32]
            and index < len(parent.outputs)
            and parent.outputs[index] == previous,
            "unverified assembled source",
        )
        require(
            not color or admitted == int(dict(terms["coins"])[reference]),
            "source no longer admitted",
        )
    total = sum(inspect_offer(terms, marker, *entry) for entry in selected)
    require(
        total == goal if once else goal <= total <= goal + int(terms["fee"]), "funding target/fee"
    )
    starts = [marker, issuance.hash() + ONE] if once else []
    tx = template(terms, marker, starts + points)
    if once:
        which = set(points)
        flags = [int_to_item(int(c[0] in which)) for c in reversed(terms["coins"])]
        tx.inputs[0].script_sig = witness(*flags, preimage(tx, 0, issuance.outputs[0], CHECK), b"")
        tx.inputs[1].script_sig = witness(
            b"".join(points), preimage(tx, 1, issuance.outputs[1], CHECK)
        )
    for index, (_, prev, key, sig) in enumerate(selected, len(starts)):
        tx.inputs[index].script_sig = (
            witness(
                sig,
                tx.outputs[0].to_bytes(),
                b"".join(map(point, tx.inputs)),
                preimage(tx, index, prev, GUARD_CHECK),
                b"",
            )
            if once
            else witness(sig, key)
        )
    require(len(tx.to_bytes()) <= 16_000_000, "oversize claim")
    return tx


def inventory_checked(terms, resolve_source):
    """resolve_source(outpoint, spendable=False) authenticates its historical parent BEEF and required
    color lineage/admission under wallet policy. Return (parent Tx, admitted units).
    Run for the complete immutable inventory before issuing or releasing a once pledge.
    """
    once, color, _ = checked(terms)
    if not once:
        return
    for reference, units_text in terms["coins"]:
        parent, admitted = resolve_source(reference, spendable=False)
        require(parent.hash() == reference[:32], "wrong inventory parent")
        index = int.from_bytes(reference[32:], "little")
        require(index < len(parent.outputs), "inventory vout")
        prev = parent.outputs[index]
        units = int(units_text)
        require(
            prev.value == (1 if color else units) and (not color or admitted == units),
            "inventory value or admission",
        )
        candidates = (
            op
            for op in prev.script_pubkey.ops()
            if isinstance(op, bytes) and len(op) == 33 and op[0] in (2, 3)
        )
        require(
            any(guarded(k, terms["asset"], units) == prev.script_pubkey for k in candidates),
            "unauthorized inventory script",
        )


def encode_offer(chain, code, marker, source, key, sig, beef, color_proof=None):
    """Encode the exact public pledge packet. Evidence is verified through wallet policy."""
    obj = {
        "v": 1,
        "chain": chain,
        "code": code,
        "marker": marker,
        "source": source,
        "key": key,
        "sig": sig,
        "beef": beef,
    }
    if color_proof is not None:
        obj["colorProof"] = color_proof
    raw = cbor2.dumps(obj, canonical=True)
    require(len(raw) <= 16_000_000, "oversize pledge")
    return raw


def decode_offer(raw, terms, chain, code, marker, verify_evidence):
    """verify_evidence(beef, colorProof or None, source, terms) verifies Bitcoin, spends and
    required color provenance/admission; return (parent Tx, verified token units or None).
    """
    _, color, _ = checked(terms)
    require(isinstance(raw, bytes) and 0 < len(raw) <= 16_000_000, "pledge size")
    msg = cbor2.loads(raw)
    require(cbor2.dumps(msg, canonical=True) == raw, "noncanonical pledge")
    fields = {"v", "chain", "code", "marker", "source", "key", "sig", "beef"}
    require(
        isinstance(msg, dict) and set(msg) == (fields | {"colorProof"} if color else fields),
        "pledge members",
    )
    require(
        type(msg["v"]) is int
        and msg["v"] == 1
        and len(chain) == 32
        and len(code) == 20
        and msg["chain"] == chain
        and msg["code"] == code
        and msg["marker"] == marker,
        "pledge context",
    )
    reference = msg["source"]
    require(isinstance(reference, bytes) and len(reference) == 36, "pledge outpoint")
    require(
        isinstance(msg["beef"], bytes)
        and msg["beef"]
        and (not color or isinstance(msg["colorProof"], bytes) and msg["colorProof"]),
        "pledge evidence",
    )
    parent, admitted = verify_evidence(msg["beef"], msg.get("colorProof"), reference, terms)
    index = int.from_bytes(reference[32:], "little")
    require(parent.hash() == reference[:32] and index < len(parent.outputs), "pledge parent")
    row = (reference, parent.outputs[index], msg["key"], msg["sig"])
    units = inspect_offer(terms, marker, *row)
    require(not color or units == admitted, "pledge admission")
    return row, units
