"""Strict DAG-CBOR reader for the EPIC script assemblers. It preserves numeric types."""
from math import isfinite
from struct import unpack

from cbor2 import CBORTag


def _check_link(raw):
    """DAG-CBOR identity prefix followed by a complete CIDv0 or CIDv1."""
    if not raw or raw[0] != 0:
        raise ValueError("missing CID identity prefix")
    cid = raw[1:]
    if len(cid) == 34 and cid[:2] == b"\x12\x20":
        return
    pos = 0

    def varint():
        nonlocal pos
        value = 0
        for shift in range(0, 63, 7):
            if pos == len(cid):
                break
            byte = cid[pos]
            pos += 1
            value |= (byte & 127) << shift
            if byte < 128:
                if shift and byte == 0:
                    break
                return value
        raise ValueError("invalid CID varint")

    if varint() != 1:
        raise ValueError("unsupported CID version")
    varint()  # content codec
    varint()  # multihash code
    size = varint()
    if size != len(cid) - pos:
        raise ValueError("incorrect multihash digest length")


def decode_payload(raw):
    """Validate the original wire bytes, then return the common registration map."""
    if not isinstance(raw, bytes) or not 1 <= len(raw) <= 8_000_000:
        raise ValueError("registration size")
    position = 0

    def take(size):
        nonlocal position
        end = position + size
        if end > len(raw):
            raise ValueError("truncated DAG-CBOR")
        val = raw[position:end]
        position = end
        return val

    def item(depth):
        if depth > 64:
            raise ValueError("DAG-CBOR nesting limit")
        major, arg = divmod(take(1)[0], 32)
        if major == 7:
            if arg in (20, 21, 22):
                return {20: False, 21: True, 22: None}[arg]
            if arg == 27:
                val = unpack(">d", take(8))[0]
                if isfinite(val):
                    return val
            raise ValueError("invalid DAG-CBOR simple value or float")
        if arg >= 24:
            if arg > 27:
                raise ValueError("reserved or indefinite argument")
            width = 1 << (arg - 24)
            arg = int.from_bytes(take(width), "big")
            if arg < {1: 24, 2: 256, 4: 65536, 8: 1 << 32}[width]:
                raise ValueError("nonminimal argument")
        if major in (0, 1):
            return arg if major == 0 else -arg - 1
        if major == 6:
            if arg != 42:
                raise ValueError("unknown DAG-CBOR tag")
            value = item(depth + 1)
            if not isinstance(value, bytes):
                raise ValueError("link must wrap a byte string")
            _check_link(value)
            return CBORTag(42, value)
        if arg > len(raw) - position:
            raise ValueError("declared size exceeds input")
        if major in (2, 3):
            value = take(arg)
            return value if major == 2 else value.decode("utf-8", errors="strict")
        if major == 4:
            return [item(depth + 1) for _ in range(arg)]
        result = {}
        previous = (-1, b"")
        for _ in range(arg):
            start = position
            key = item(depth + 1)
            if not isinstance(key, str):
                raise ValueError("nontext map key")
            order = (position - start, raw[start:position])
            if order <= previous:
                raise ValueError("duplicate or unordered map key")
            previous = order
            result[key] = item(depth + 1)
        return result

    record = item(0)
    if position != len(raw) or not isinstance(record, dict):
        raise ValueError("expected exactly one map")
    if set(record) - {"c", "e", "i", "p"} or not isinstance(record.get("p"), dict):
        raise ValueError("invalid registration keys")
    if not isinstance(record.get("c"), bytes) or len(record["c"]) != 36:
        raise ValueError("invalid consumed outpoint")
    if "e" in record and not (isinstance(record["e"], bytes) and 1 <= len(record["e"]) <= 49):
        raise ValueError("invalid nonce")
    if "i" in record:
        advisory = record["i"]
        if not isinstance(advisory, dict):
            raise ValueError("invalid advisory map")
        for key, limit in (("label", 120), ("memo", 500)):
            if key in advisory and not (isinstance(advisory[key], str)
                                        and len(advisory[key].encode()) <= limit):
                raise ValueError("invalid advisory text")
    return record
