import { CID } from 'multiformats/cid'

const utf8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true })
const widths = [1, 2, 4, 8]
const minima = [24n, 256n, 65536n, 4294967296n]

// Preserve the wire kind even for an integral-valued binary64.
export class DagFloat {
  constructor(value) {
    this.value = value
    Object.freeze(this)
  }
}

/** Decode a bounded EPIC DAG-CBOR value, checking its original bytes as consumed.
 * IEEE binary64 can encode an integral float. JS reencoding would silently turn it into an int.
 */
export function decodeCanonical(raw) {
  if (!(raw instanceof Uint8Array)) throw Error('expected DAG-CBOR bytes')
  raw = Buffer.from(raw.buffer, raw.byteOffset, raw.byteLength)
  let offset = 0
  function take(length) {
    if (length > raw.length - offset) throw Error('truncated DAG-CBOR item')
    const bytes = raw.subarray(offset, offset + length)
    offset += length
    return bytes
  }
  function item(depth) {
    if (depth > 64) throw Error('DAG-CBOR nesting limit')
    const head = take(1)[0], type = head >> 5, info = head & 31
    if (type === 7) {
      if (info === 20) return false
      if (info === 21) return true
      if (info === 22) return null
      if (info !== 27) throw Error('expected binary64 or DAG-CBOR simple value')
      const value = take(8).readDoubleBE()
      if (!Number.isFinite(value)) throw Error('nonfinite float')
      return new DagFloat(value)
    }
    let n = BigInt(info)
    if (info >= 24) {
      if (info > 27) throw Error('indefinite or reserved encoding')
      const field = take(widths[info - 24])
      n = field.length === 8 ? field.readBigUInt64BE() : BigInt(field.readUIntBE(0, field.length))
      if (n < minima[info - 24]) throw Error('nonminimal CBOR argument')
    }
    if (type < 2) {
      const value = type === 1 ? -1n - n : n
      return value >= BigInt(Number.MIN_SAFE_INTEGER) && value <= BigInt(Number.MAX_SAFE_INTEGER)
        ? Number(value) : value
    }
    if (type === 6) {
      if (n !== 42n || (raw[offset] >> 5) !== 2) throw Error('invalid link tag')
      const link = item(depth + 1)
      if (link.length < 2 || link[0] !== 0) throw Error('invalid CID prefix')
      return CID.decode(link.subarray(1))
    }
    if (n > raw.length - offset) throw Error('declared size exceeds input')
    const count = Number(n)
    if (type === 2) return take(count)
    if (type === 3) return utf8.decode(take(count))
    if (type === 4) {
      const list = []
      for (let i = 0; i < count; i++) list.push(item(depth + 1))
      return list
    }
    const map = Object.create(null)
    let previousKey
    for (let i = 0; i < count; i++) {
      const start = offset
      if ((raw[start] >> 5) !== 3) throw Error('non-text map key')
      const key = item(depth + 1), encoded = raw.subarray(start, offset)
      if (previousKey && (previousKey.length > encoded.length ||
          (previousKey.length === encoded.length && previousKey.compare(encoded) >= 0))) {
        throw Error('unordered or duplicate map key')
      }
      previousKey = encoded
      map[key] = item(depth + 1)
    }
    return map
  }
  const value = item(0)
  if (offset !== raw.length) throw Error('trailing DAG-CBOR bytes')
  return value
}
