import { createHash } from 'node:crypto'
import { decodeCanonical } from './canonical.mjs'
import { base58btc } from 'multiformats/bases/base58'

export const MAX_PAYLOAD = 8_000_000
const tag = Buffer.from('EPIC', 'ascii')

function requireValue(condition, message) {
  if (!condition) throw new Error(message)
}

function isMap(value) {
  return value !== null && typeof value === 'object' &&
    (Object.getPrototypeOf(value) === Object.prototype || Object.getPrototypeOf(value) === null)
}

function bytes(value, length) {
  return value instanceof Uint8Array && value.length === length
}

export function payloadDigest(payload) {
  return createHash('ripemd160').update(payload).digest()
}

function shortDigest(digest) {
  requireValue(bytes(digest, 20), 'digest length')
  let length = 20
  while (length && digest[length - 1] === 0) length--
  requireValue(length > 0, 'empty body')
  return digest.subarray(0, length)
}

// These functions serialize inert fixtures. Production dispatch additionally requires §8.1.
export function encodeCode(digest, scheme) {
  requireValue(scheme === 'epic' || scheme === 'epic-unsafe', 'unknown scheme')
  return scheme + ':' + base58btc.baseEncode(shortDigest(digest))
}

export function encodeBinary(digest, scheme) {
  requireValue(scheme === 'epic', 'binary tag requires production scheme')
  return Buffer.concat([tag, shortDigest(digest)])
}

export function decodeCode(input) {
  let scheme, body
  if (typeof input === 'string') {
    const match = /^(epic(?:-unsafe)?):([1-9A-HJ-NP-Za-km-z]{1,28})$/i.exec(input)
    requireValue(match && match[0] === input, 'malformed text URI')
    scheme = match[1].toLowerCase()
    body = base58btc.baseDecode(match[2])
  } else {
    requireValue(input instanceof Uint8Array && input.length > 4 && input.length <= 24 &&
      tag.equals(input.subarray(0, 4)), 'invalid binary code')
    scheme = 'epic'
    body = input.subarray(4)
  }
  requireValue(body.length >= 1 && body.length <= 20 && body[body.length - 1] !== 0,
    'invalid or noncanonical body')
  const digest = Buffer.alloc(20)
  digest.set(body)
  if (typeof input === 'string') {
    requireValue(encodeCode(digest, scheme).split(':')[1] === input.split(':')[1], 'base58 alias')
  }
  return { scheme, digest }
}

function profileUri(uri) {
  requireValue(typeof uri === 'string' && uri.startsWith('https://') &&
    !/[\s\u0000-\u001f]/u.test(uri), 'invalid profile URI')
  requireValue(new URL(uri).hostname.length > 0, 'profile URI lacks a host')
}

// This returns advertised choices. A caller must still verify the selected profile, script,
// lineage, admission, eligibility, chain, spend status, and its own certification.
export function readRegistration({ index, satoshis, script, inputOutpoints, digest }) {
  requireValue(index === 0 && satoshis === 1, 'registration output')
  requireValue(script instanceof Uint8Array && script.length > 2, 'empty script')
  const raw = Buffer.from(script.buffer, script.byteOffset, script.byteLength)
  const op = raw[0]
  let start = 1, size = op
  if (op === 0x4c || op === 0x4d || op === 0x4e) {
    const width = 2 ** (op - 0x4c)
    requireValue(raw.length > width, 'truncated push')
    size = raw.readUIntLE(1, width)
    requireValue(size >= [76, 256, 65536][op - 0x4c], 'nonminimal push')
    start += width
  } else requireValue(op > 0 && op <= 75, 'not a data push')
  const end = start + size
  requireValue(size <= MAX_PAYLOAD && end < raw.length && raw[end] === 0x75, 'length or OP_DROP')
  const payload = raw.subarray(start, end)
  requireValue(bytes(digest, 20) && payloadDigest(payload).equals(digest), 'wrong digest')
  const record = decodeCanonical(payload)
  requireValue(isMap(record) && Object.keys(record).every(k => ['c', 'e', 'i', 'p'].includes(k)),
    'invalid outer map')
  requireValue(bytes(record.c, 36) && inputOutpoints.some(prev => bytes(prev, 36) &&
    Buffer.from(prev).equals(record.c)), 'unconsumed c')
  if ('e' in record) requireValue(record.e instanceof Uint8Array && record.e.length >= 1 &&
    record.e.length <= 49, 'bad nonce')
  if ('i' in record) {
    requireValue(isMap(record.i), 'invalid advisory map')
    for (const [key, max] of [['label', 120], ['memo', 500]]) {
      if (key in record.i) requireValue(typeof record.i[key] === 'string' &&
        Buffer.byteLength(record.i[key]) <= max, 'invalid advisory text')
    }
  }
  requireValue(isMap(record.p), 'missing profile map')
  let choices
  if (Array.isArray(record.p.profile)) {
    const { profile: uris, options } = record.p
    requireValue(Object.keys(record.p).length === 2 && uris.length >= 2 && uris.length <= 16 &&
      new Set(uris).size === uris.length && Array.isArray(options) &&
      options.length === uris.length, 'invalid alternatives')
    choices = uris.map((uri, i) => {
      profileUri(uri)
      requireValue(isMap(options[i]) && !('profile' in options[i]), 'invalid option')
      return { ...options[i], profile: uri }
    })
  } else {
    profileUri(record.p.profile)
    choices = [record.p]
  }
  return { payload, record, choices, suffix: raw.subarray(end + 1) }
}

export function decodeMessage(raw) {
  requireValue(raw instanceof Uint8Array && raw.length > 0 && raw.length <= 16_000_000,
    'EPIC transport size')
  const message = decodeCanonical(raw)
  requireValue(isMap(message), 'expected one EPIC operation map')
  return message
}

// Aggregate results for one scheme, chain and digest after independent validation of each
// candidate. The caller supplies every selected host's outcome, including failed requests.
export function resolutionResult(results, knownConflict = false) {
  if (knownConflict) return { state: 'conflicted' }
  const candidates = new Set()
  let allEmpty = results.length > 0
  for (const result of results) {
    if (result.state === 'empty') continue
    allEmpty = false
    if (result.state === 'unavailable') continue
    requireValue(result.state === 'verified' && bytes(result.outpoint, 36),
      'expected a verified wire outpoint, empty or unavailable')
    candidates.add(Buffer.from(result.outpoint).toString('hex'))
  }
  if (candidates.size > 1) return { state: 'conflicted' }
  if (candidates.size === 1) {
    return { state: 'resolved', outpoint: Buffer.from(candidates.values().next().value, 'hex') }
  }
  return { state: allEmpty ? 'not-found' : 'indeterminate' }
}

// Framing check for §7.1. The caller separately validates the complete policy,
// authenticated session, consent and currency before acting on its contents.
export function readPolicyRequired(raw, {code, attempt, profile, option}, previousRaw) {
  const outer = decodeMessage(raw)
  const outerKeys = ['code', 'attempt', 'state', 'rev', 'challenge', ...(option ? ['profile'] : [])]
  const hasExactly = (m, keys) => isMap(m) && Object.keys(m).length === keys.length &&
    keys.every(k => Object.hasOwn(m, k))
  requireValue(hasExactly(outer, outerKeys) && outer.state === 'policy-required' &&
    Number.isSafeInteger(outer.rev) && outer.rev > 0, 'invalid policy-required envelope')
  const equal = (left, right, n) => bytes(left, n) && bytes(right, n) && Buffer.from(left).equals(right)
  requireValue(equal(outer.code, code, 20) && equal(outer.attempt, attempt, 32) &&
    (!option || outer.profile === profile), 'incorrect outer attempt')
  const p = outer.challenge
  requireValue(hasExactly(p, ['op','code','attempt','profile','challenge','subject','verifier',
    'requirements','certifiers','policyId','purpose','retention','expires']) && p.op === 'policy' &&
    bytes(p.challenge, 32) && equal(p.code, code, 20) && equal(p.attempt, attempt, 32) &&
    p.profile === profile, 'incorrect nested policy')
  if (previousRaw !== undefined && decodeMessage(previousRaw).rev === outer.rev) {
    requireValue(Buffer.from(raw).equals(previousRaw), 'inconsistent policy-required revision')
  }
  return p
}
