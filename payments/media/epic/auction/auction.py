"""Normative byte-oriented assembler and public transaction builders for EPIC Auction."""

from dataclasses import dataclass
from functools import lru_cache
from hashlib import sha256
from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from epic_cbor import decode_payload
from bitcoinx import (
    Ops,
    Script,
    Tx,
    TxInput,
    TxOutput,
    double_sha256,
    push_int,
    push_item,
    pack_varint,
)

PROFILE = "https://brc.dev/epic/v1/auction"
MAX_MONEY = 2_100_000_000_000_000
MAX_BIDS = 32
MAX_RAISE_BYTES = 12_288
FINAL = 0xFFFFFFFF
V1 = b"\x01\0\0\0"
ZERO4 = bytes(4)
ONE = (1).to_bytes(4, "little")
TWO = (2).to_bytes(4, "little")
FINAL4 = bytes.fromhex("ffffffff")
SAT = (1).to_bytes(8, "little")
P2A, P2B = bytes.fromhex("76a914"), bytes.fromhex("88ac")


def le(v, n):
    return v.to_bytes(n, "little")


def op(s):
    return bytes(getattr(Ops, "OP_" + name) for name in s.split())


@lru_cache(maxsize=1)
def authenticator():
    spec = Path(__file__).resolve().parents[4] / "scripts" / "0215.md"
    for candidate in re.findall(r"^([0-9a-f]{1884})$", spec.read_text(), re.M):
        program = bytes.fromhex(candidate)
        if (
            sha256(program).hexdigest()
            == "a7689b1f7f38b3a10b1581998d4ffa957a72ebdd371d0a723a3caab29fbbd42b"
        ):
            return program
    raise ValueError("missing BRC-215 split-form PART_A")


@dataclass(frozen=True)
class Terms:
    asset: bytes  # 32 internal-order bytes, deployment index zero
    amount: int
    reserve: int
    tick: int
    height: int
    seller: bytes
    fee: int

    @classmethod
    def read(cls, p):
        if (
            set(p)
            != {
                "profile",
                "asset",
                "amount",
                "reserve",
                "tick",
                "closeHeight",
                "sellerPKH",
                "closeFee",
            }
            or p["profile"] != PROFILE
        ):
            raise ValueError("auction schema")
        if not isinstance(p["asset"], str) or not re.fullmatch(
            "[0-9a-f]{64}_0", p["asset"]
        ):
            raise ValueError("asset")

        def amount(k, maximum):
            v = p[k]
            if (
                not isinstance(v, str)
                or not re.fullmatch("[1-9][0-9]{0,19}", v)
                or int(v) > maximum
            ):
                raise ValueError(k)
            return int(v)

        h, k = p["closeHeight"], p["sellerPKH"]
        if (
            type(h) is not int
            or not 2 <= h < 500000000
            or not isinstance(k, bytes)
            or len(k) != 20
        ):
            raise ValueError("closeHeight or sellerPKH")
        fee = amount("closeFee", (MAX_MONEY - 3) // 2)
        return cls(
            bytes.fromhex(p["asset"][:-2])[::-1],
            amount("amount", (1 << 64) - 1),
            amount("reserve", MAX_MONEY - fee),
            amount("tick", MAX_MONEY),
            h,
            k,
            fee,
        )


def p2pkh(k):
    return P2A + k + P2B


def token(t):
    return push_item(t.asset) + push_int(t.amount) + op("2DROP")


# Expressions produce one stack item, preserving their input witness. Depth is
# the number of temporary stack items above the named, fixed witness layout.
def expr(x, args, depth=0):
    if isinstance(x, int):
        return push_int(x)
    if isinstance(x, bytes):
        return push_item(x)
    if isinstance(x, str):
        return push_int(len(args) - 1 - args.index(x) + depth) + op("PICK")
    postfix, *children = x
    if postfix == "CHOOSE":
        condition, yes, no = children
        return (
            expr(condition, args, depth)
            + op("IF")
            + expr(yes, args, depth)
            + op("ELSE")
            + expr(no, args, depth)
            + op("ENDIF")
        )
    return b"".join(expr(c, args, depth + i) for i, c in enumerate(children)) + op(
        postfix
    )


def cut(x, pos, size):
    rest = ("SPLIT NIP", x, pos)
    return ("SPLIT DROP", rest, size)


def cat(*parts):
    result = parts[0]
    for part in parts[1:]:
        result = ("CAT", result, part)
    return result


def num(x):
    return ("BIN2NUM", cat(x, b"\x00"))


def width(x, n):
    return ("NUM2BIN", x, n)


def byte_unsigned(x):
    return cut(width(x, 2), 0, 1)


def size(x):
    return ("SIZE NIP", x)


def eq(a, b):
    return ("EQUAL", a, b)


def checks(args, *tests):
    return b"".join(expr(x, args) + op("VERIFY") for x in tests)


def dep(n):
    return op("DEPTH") + push_int(n) + op("NUMEQUALVERIFY")


def finish(n):
    return op("2DROP " * (n // 2) + ("DROP " if n % 2 else "") + "1")


def auth(args):
    return expr("pre", args) + authenticator()


def check_pre(args, sequence=FINAL, locktime=0):
    # The real BIP143 preimage is authenticated before any field is used.
    return auth(args) + checks(
        args,
        eq(cut("pre", 0, 4), V1),
        eq(cut("pre", 4, 32), ("HASH256", "outs")),
        eq(cut("pre", ("SUB", size("pre"), 44), 4), le(sequence, 4)),
        eq(cut("pre", ("SUB", size("pre"), 8), 8), le(locktime, 4) + le(0x41, 4)),
    )


def field_outpoint():
    return cut("pre", 68, 36)


def check_outputs(args, raw):
    return checks(args, eq(("HASH256", raw), cut("pre", ("SUB", size("pre"), 40), 32)))


def pkh_output(value, k):
    return cat(value, b"\x19" + P2A, k, P2B)


def one_lot(t, k):
    return cat(SAT + pack_varint(len(token(t)) + 25) + token(t) + P2A, k, P2B)


def pot_script():
    args = ["outs", "pre"]
    mine = field_outpoint()
    common = cut(mine, 0, 32)
    return (
        dep(2)
        + check_pre(args)
        + checks(
            args,
            eq(cut("outs", 0, 72), cat(common, ONE, common, TWO)),
            eq(cut("outs", 36, 36), mine),
            ("LESSTHANOREQUAL", size("outs"), 180),
        )
        + finish(2)
    )


# Pledge-preparation ensures that the caller cannot hide arbitrarily large
# input scripts in a confirmed raise that future marker backtracing must read.
FUND_PREFIX = (
    op("DEPTH 2 NUMEQUALVERIFY SIZE")
    + push_int(33)
    + op("NUMEQUALVERIFY OVER SIZE NIP")
    + push_int(73)
    + op("LESSTHANOREQUAL VERIFY OVER SIZE 1SUB SPLIT NIP")
    + push_item(b"\x41")
    + op("EQUALVERIFY")
)


def funding_script(k):
    return FUND_PREFIX + p2pkh(k)


def deposit_txid():
    s = cat(FUND_PREFIX + P2A, "fk", P2B)
    return (
        "HASH256",
        cat(
            V1 + b"\x01",
            "fo",
            byte_unsigned(size("fs")),
            "fs",
            FINAL4 + b"\x01",
            "fv",
            pack_varint(len(funding_script(bytes(20)))),
            s,
            ZERO4,
        ),
    )


def permit_script(root):
    args = ["outs", "pre"]
    # Permit input needs the actual marker as input 2. Its owner cannot burn it
    # with a look-alike marker. The real marker verifies the rest of the graph.
    return (
        dep(2)
        + check_pre(args)
        + checks(
            args,
            eq(cut("outs", 72, 36), cat(root, ZERO4)),
            eq(cut("outs", 108, 36), field_outpoint()),
        )
        + finish(2)
    )


def gate_script(t):
    args = ["outs", "pre"]
    root = cut(field_outpoint(), 0, 32)
    # Construct the permit script with its 32-byte root literal replaced.
    sentinel = bytes(range(32))
    a, b = permit_script(sentinel).split(sentinel)
    raw = cat(SAT + pack_varint(len(a) + 32 + len(b)) + a, root, b)
    return (
        dep(2)
        + check_pre(args, FINAL - 1, t.height - 1)
        + checks(args, eq("outs", field_outpoint()), eq(cut("outs", 32, 4), le(3, 4)))
        + check_outputs(args, raw)
        + finish(2)
    )


def marker_script(payload):
    # Caller pushes older bid txs first. Stack after preamble is
    # [oldest,...,newest,root,current]. Analyze at most MAX_BIDS edges.
    # OP_DEPTH on a variable-height proof stack is checked after all edges.
    preamble = (
        push_item(payload)
        + op("DROP DUP")
        + authenticator()
        + op("OVER")
        + push_int(32)
        + op("SPLIT NIP")
        + push_int(4)
        + op("SPLIT DROP")
        + push_item(ONE)
        + op("EQUALVERIFY")
        + op("DUP")
        + push_int(4)
        + op("SPLIT NIP")
        + push_int(32)
        + op("SPLIT DROP 2 PICK HASH256 EQUALVERIFY")
        + op("DUP")
        + push_int(68)
        + op("SPLIT NIP")
        + push_int(36)
        + op("SPLIT DROP")
        + op("2 PICK")
        + push_int(72)
        + op("SPLIT NIP")
        + push_int(36)
        + op("SPLIT DROP OVER EQUALVERIFY")
        + push_int(32)
        + op("SPLIT")
        + push_item(ZERO4)
        + op("EQUALVERIFY NIP SWAP")
        + push_int(32)
        + op("SPLIT DROP")
    )
    # [proofs,root,cur]. If unequal: authenticate top proof as current txid,
    # require a canonical 3-input version-1 transaction whose first input is
    # sibling 1 of its parent. Its raw first prevout is at offset five.
    edge = (
        op("2DUP EQUAL NOT IF ROT SIZE")
        + push_int(MAX_RAISE_BYTES)
        + op("LESSTHANOREQUAL VERIFY DUP HASH256 ROT EQUALVERIFY")
        + push_int(5)
        + op("SPLIT SWAP")
        + push_item(V1 + b"\x03")
        + op("EQUALVERIFY")
        + push_int(32)
        + op("SPLIT")
        + push_int(4)
        + op("SPLIT DROP")
        + push_item(ONE)
        + op("EQUALVERIFY ENDIF")
    )
    return preamble + edge * MAX_BIDS + op("EQUALVERIFY DEPTH 0 NUMEQUAL")


# A state serializes 81 bytes: round, high price, lot/refund PKHs, original issuance txid.
EMPTY = bytes(81)


def metadata(round_, high, lot, refund, root):
    return le(round_, 1) + le(high, 8) + lot + refund + root


@lru_cache(maxsize=256)
def state_template(t):
    # Use fixed-width encoded S to splice the *authenticated* source script.
    # The builder finds its own length. Its scriptCode has a three-byte CompactSize.
    start = len(token(t)) + 4  # empty token payload, 0x4c 0x51 metadata push
    args = [
        "outs",
        "bid",
        "lot",
        "refund",
        "fo",
        "fs",
        "fk",
        "fv",
        "change",
        "pre",
        "mode",
    ]
    pre = "pre"
    prev = cut(pre, 68, 36)
    parent = cut(prev, 0, 32)
    so = 107  # version + hashes + outpoint + 3-byte CompactSize
    current = cut(pre, so + start, 81)
    rnd = num(cut(current, 0, 1))
    high = num(cut(current, 1, 8))
    oldlot = cut(current, 9, 20)
    oldrefund = cut(current, 29, 20)
    new = num("bid")
    root = ("CHOOSE", rnd, cut(current, 49, 32), parent)
    nextmd = cat(byte_unsigned(("ADD", rnd, 1)), "bid", "lot", "refund", root)
    pot = pot_script()
    pot_out = cat(width(("ADD", new, t.fee), 8), pack_varint(len(pot)) + pot)
    fixed = [
        eq(cut("outs", 0, 72), cat(parent, ONE, parent, TWO)),
        eq(cut("outs", 0, 36), prev),
        eq(cut(pre, ("SUB", size(pre), 52), 8), SAT),
    ]
    bidchecks = [
        eq(size("outs"), 108),
        eq(cut("outs", 72, 36), cat(deposit_txid(), ZERO4)),
        eq(size("bid"), 8),
        eq(size("lot"), 20),
        eq(size("refund"), 20),
        eq(size("fo"), 36),
        ("LESSTHANOREQUAL", size("fs"), 252),
        eq(size("fk"), 20),
        eq(size("fv"), 8),
        eq(size("change"), 8),
        ("LESSTHAN", rnd, MAX_BIDS),
        ("GREATERTHAN", new, high),
        ("GREATERTHANOREQUAL", new, t.reserve),
        ("LESSTHANOREQUAL", new, MAX_MONEY - t.fee),
        eq(("MOD", ("SUB", new, t.reserve), t.tick), 0),
    ]

    def body(script_len):
        new_script = cat(
            cut(pre, so, start),
            nextmd,
            cut(pre, so + start + 81, script_len - start - 81),
        )
        out = cat(SAT + pack_varint(script_len), new_script, pot_out)
        ifold = (
            expr(rnd, args)
            + op("IF")
            + expr(pkh_output(width(high, 8), oldrefund), args)
            + op("ELSE")
            + push_item(bytes(8) + bytes.fromhex("02006a"))
            + op("ENDIF")
        )
        outcode = ifold + expr(out, args, 1) + op("CAT")
        outcode += (
            expr(num("change"), args, 1)
            + op("IF")
            + expr(pkh_output("change", "fk"), args, 1)
            + op("CAT ENDIF")
        )
        verified = (
            op("HASH256")
            + expr(cut(pre, ("SUB", size(pre), 40), 32), args, 1)
            + op("EQUALVERIFY")
        )
        # A terminal closes with a genuine maturity permit at index 3. The
        # permit's creator must be an actual child of issuance #3; see below.
        closechecks = [
            ("GREATERTHANOREQUAL", size("outs"), 144),
            ("LESSTHANOREQUAL", size("outs"), 180),
            eq(("MOD", size("outs"), 36), 0),
            eq(cut("outs", 72, 36), cat(root, ZERO4)),
        ]
        # Rebuild the unique gate spend to bind the maturity permit's txid.
        # Because gate input script may use an equivalent encoding, verify raw
        # gate tx's actual hash and its unique first input. The actual marker
        # identifier is the txid at input 2. The genuine gate enforces outputs.
        gate_checks = [
            ("LESSTHANOREQUAL", size("fo"), 12000),
            eq(cut("fo", 0, 41), cat(V1 + b"\x01", cut("outs", 72, 32), le(3, 4))),
            eq(cut("outs", 108, 36), cat(("HASH256", "fo"), ZERO4)),
        ]
        for name in ["bid", "lot", "refund", "fs", "fk", "fv", "change"]:
            closechecks.append(eq(name, b""))
        pays = (
            expr(rnd, args)
            + op("IF")
            + expr(cat(one_lot(t, oldlot), pkh_output(width(high, 8), t.seller)), args)
            + op("ELSE")
            + expr(one_lot(t, t.seller), args)
            + op("ENDIF")
        )
        return (
            dep(len(args))
            + check_pre(args)
            + checks(args, *fixed)
            + expr("mode", args)
            + op("IF")
            + checks(args, eq("mode", 1), *bidchecks)
            + outcode
            + verified
            + op("ELSE")
            + checks(args, eq("mode", 0), *closechecks, *gate_checks)
            + pays
            + verified
            + op("ENDIF")
            + finish(len(args))
        )

    prefix = token(t) + op("0 DROP") + push_item(EMPTY) + op("DROP")
    length = 4000
    for _ in range(5):
        program = body(length)
        if length == len(prefix) + len(program):
            assert 253 <= length < 3600
            return program
        length = len(prefix) + len(program)
    raise AssertionError("unstable script size")


def state_script(t, md):
    assert len(md) == 81
    return token(t) + op("0 DROP") + push_item(md) + op("DROP") + state_template(t)


def opoint(inp):
    return inp.prev_hash + le(inp.prev_idx, 4)


def preimage(tx, i, source):
    inp = tx.inputs[i]
    return (
        le(tx.version, 4)
        + double_sha256(b"".join(opoint(x) for x in tx.inputs))
        + double_sha256(b"".join(le(x.sequence, 4) for x in tx.inputs))
        + opoint(inp)
        + pack_varint(len(source.script_pubkey.to_bytes()))
        + source.script_pubkey.to_bytes()
        + le(source.value, 8)
        + le(inp.sequence, 4)
        + double_sha256(b"".join(o.to_bytes() for o in tx.outputs))
        + le(tx.locktime, 4)
        + le(0x41, 4)
    )


def witness(fields):
    return Script(b"".join(push_item(f) for f in fields))


def public_unlock(tx, i, src):
    return witness([b"".join(opoint(x) for x in tx.inputs), preimage(tx, i, src)])


def output(value, locking):
    return TxOutput(value, Script(locking))


def inp(parent, idx, seq=FINAL):
    return TxInput(parent.hash(), idx, Script(), seq)


def genesis_outputs(payload):
    if not 1 <= len(payload) <= 32768:
        raise ValueError("auction registration payload limit")
    doc = decode_payload(payload)
    t = Terms.read(doc["p"])
    return [
        output(1, marker_script(payload)),
        output(1, state_script(t, EMPTY)),
        output(t.fee, pot_script()),
        output(t.fee + 1, gate_script(t)),
    ]


def maturity(issuance, t):
    tx = Tx(
        1,
        [inp(issuance, 3, FINAL - 1)],
        [output(1, permit_script(issuance.hash()))],
        t.height - 1,
    )
    tx.inputs[0].script_sig = public_unlock(tx, 0, issuance.outputs[3])
    return tx


def read_md(t, head):
    s = head.outputs[1].script_pubkey.to_bytes()
    i = len(token(t)) + 4
    md = s[i : i + 81]
    if s != state_script(t, md):
        raise ValueError("different auction template")
    return md[0], int.from_bytes(md[1:9], "little"), md[9:29], md[29:49], md[49:81]


def raise_bid(t, head, deposit, bid, lot, refund, change, funder_hash):
    rnd, high, _, oldrefund, root = read_md(t, head)
    if not rnd:
        root = head.hash()
    first = output(high, p2pkh(oldrefund)) if rnd else output(0, bytes.fromhex("006a"))
    outs = [
        first,
        output(1, state_script(t, metadata(rnd + 1, bid, lot, refund, root))),
        output(bid + t.fee, pot_script()),
    ]
    if change:
        outs.append(output(change, p2pkh(funder_hash)))
    tx = Tx(1, [inp(head, 1), inp(head, 2), inp(deposit, 0)], outs, 0)
    vs = b"".join(opoint(x) for x in tx.inputs)
    src = deposit.inputs[0]
    fields = [
        vs,
        le(bid, 8),
        lot,
        refund,
        opoint(src),
        src.script_sig.to_bytes(),
        funder_hash,
        le(deposit.outputs[0].value, 8),
        le(change, 8),
        preimage(tx, 0, head.outputs[1]),
        b"\x01",
    ]
    tx.inputs[0].script_sig = witness(fields)
    tx.inputs[1].script_sig = public_unlock(tx, 1, head.outputs[2])
    return tx, fields  # bidder signs only the funding input, index 2


def close(t, issuance, raises, clock, donation=None):
    head = raises[-1] if raises else issuance
    rnd, high, owner, _, _ = read_md(t, head)
    outs = [output(1, token(t) + p2pkh(owner if rnd else t.seller))]
    if rnd:
        outs.append(output(high, p2pkh(t.seller)))
    ins = [inp(head, 1), inp(head, 2), inp(issuance, 0), inp(clock, 0)]
    if donation:
        ins.append(inp(*donation))
    tx = Tx(1, ins, outs, 0)
    vs = b"".join(opoint(x) for x in ins)
    fields = [
        vs,
        b"",
        b"",
        b"",
        clock.to_bytes(),
        b"",
        b"",
        b"",
        b"",
        preimage(tx, 0, head.outputs[1]),
        b"",
    ]
    tx.inputs[0].script_sig = witness(fields)
    tx.inputs[1].script_sig = public_unlock(tx, 1, head.outputs[2])
    tx.inputs[2].script_sig = witness(
        [tx_.to_bytes() for tx_ in raises] + [vs, preimage(tx, 2, issuance.outputs[0])]
    )
    tx.inputs[3].script_sig = public_unlock(tx, 3, clock.outputs[0])
    return tx, fields
