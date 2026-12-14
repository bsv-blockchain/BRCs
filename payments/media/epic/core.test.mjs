import test from 'node:test'
import assert from 'node:assert/strict'
import { createHash, createCipheriv } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { encode } from '@ipld/dag-cbor'
import { PrivateKey, KeyDeriver, EncryptedMessage, ProtoWallet } from '@bsv/sdk'
import { decodeCode, encodeCode, encodeBinary, payloadDigest, readRegistration, decodeMessage, readPolicyRequired, resolutionResult } from './core.mjs'
import { decodeCanonical, DagFloat } from './canonical.mjs'

const spec = readFileSync(new URL('../../0265.md', import.meta.url), 'utf8')
const B = hex => Buffer.from(hex, 'hex')
const sha = bytes => createHash('sha256').update(bytes).digest()
const seq = n => Buffer.from(Array.from({ length: n }, (_, i) => i))
const uri = last => 'https://brc.dev/epic/v1/' + last
const g = PrivateKey.fromHex('01').toPublicKey().toString()
const c = Buffer.concat([seq(32), B('07000000')])
const reusableIssuer = new KeyDeriver(PrivateKey.fromHex('03'))
const basic = { c, e: B('0240'), p: { profile: uri('bsv-pay'), payee: B(reusableIssuer.identityKey), url: 'https://pay.example/epic' } }
const suffix = B('2102b4ade95863bf837bf34550db0adad658b64635edff87bf9b7963ab5e0a51aaeeac')
function push(data) {
  const len = data.length
  let header
  if (len < 76) header = Buffer.from([len])
  else if (len < 256) header = Buffer.from([0x4c, len])
  else if (len < 65536) { header = Buffer.alloc(3); header[0] = 0x4d; header.writeUInt16LE(len, 1) }
  else { header = Buffer.alloc(5); header[0] = 0x4e; header.writeUInt32LE(len, 1) }
  return Buffer.concat([header, data])
}
function output(raw) {
  return { index: 0, satoshis: 1, script: Buffer.concat([push(raw), B('75'), suffix]),
    inputOutpoints: [c], digest: payloadDigest(raw) }
}

test('published BSV Pay payload, index query, shortened text, binary QR and alias', () => {
  const raw = Buffer.from(encode(basic))
  assert.equal(raw.length, 161)
  const quoted = spec.match(/Payload \(161 bytes\)\n([0-9a-f\n]+)\nLocking script/)
  assert.ok(quoted)
  assert.equal(raw.toString('hex'), quoted[1].replaceAll('\n', ''))
  const entry = output(raw)
  assert.ok(entry.script.subarray(0, 2).equals(B('4ca1')))
  assert.deepEqual(readRegistration(entry).suffix, suffix)
  const protocol = [2, 'epic reusable cancellation']
  const keyID = c.toString('base64')
  const publicChild = new KeyDeriver('anyone').derivePublicKey(protocol, keyID, reusableIssuer.identityKey)
  const issuerChild = reusableIssuer.derivePublicKey(protocol, keyID, 'anyone', true)
  assert.equal(publicChild.toString(), issuerChild.toString())
  assert.deepEqual(suffix, B('21' + publicChild.toString() + 'ac'))
  assert.ok(spec.includes('75' + suffix.toString('hex')))
  const hex = entry.digest.toString('hex')
  assert.equal(hex, '1fc0f70dae1ee029d0b56a73d5fa5aab0a0e3200')
  assert.ok(spec.includes('"hash": "' + hex + '"'))
  assert.equal(encodeCode(entry.digest, 'epic'), 'epic:6pAawKp4tJXTqnPF6v7oenjrUq')
  assert.equal(encodeBinary(entry.digest, 'epic').toString('hex'), '45504943' + hex.slice(0, -2))
  assert.throws(() => decodeCode('epic:SfBJnn2k9SMTUKKBF7T2unt9Pps'))
})

test('text and binary retain zero prefixes, case and scheme boundary', () => {
  for (let length = 1; length <= 20; length++) {
    const digest = Buffer.alloc(20)
    digest[length - 1] = 255
    for (const scheme of ['epic', 'epic-unsafe']) {
      const code = encodeCode(digest, scheme)
      assert.deepEqual(decodeCode(code.replace(scheme, scheme.toUpperCase())), { scheme, digest })
    }
    assert.deepEqual(decodeCode(encodeBinary(digest, 'epic')), { scheme: 'epic', digest })
  }
  for (const bad of ['epic:', 'epic:0', 'epic:I', 'epic:O', 'epic:l', ' epic:12', 'epic:12\n',
    'epic:12?x', 'other:12', 'epic:' + 'z'.repeat(28), B('455049430100'), B('45504944ff')]) {
    assert.throws(() => decodeCode(bad))
  }
  assert.throws(() => encodeBinary(seq(20), 'epic-unsafe'))
})

test('wire validity, unknown advisory data, exact input commitment and script framing', () => {
  const raw = Buffer.from(encode(basic)), entry = output(raw)
  for (const changes of [{ index: 1 }, { satoshis: 2 }, { digest: seq(20) }, { inputOutpoints: [] },
    { script: Buffer.concat([B('4da100'), raw, B('75')]) }, { script: entry.script.subarray(0, 100) },
    { script: Buffer.concat([push(raw), B('76'), suffix]) }]) {
    assert.throws(() => readRegistration({ ...entry, ...changes }))
  }
  for (const record of [{ ...basic, e: Buffer.alloc(0) }, { ...basic, e: Buffer.alloc(50) },
    { ...basic, c: seq(32) }, { ...basic, i: [] }, { ...basic, x: true }]) {
    assert.throws(() => readRegistration(output(encode(record))))
  }
  const advisory = readRegistration(output(encode({ ...basic, i: { future: [1, 'a'] } })))
  assert.deepEqual(advisory.record.i.future, [1,'a'])
  for (const malformed of ['a2616101616102', 'a2616201616102', '7f6161ff', '1801', '63ffffff',
    'a10101', 'fb7ff0000000000000', 'f7', 'f93c00', '0102', 'd82a4100']) {
    assert.throws(() => decodeCanonical(B(malformed)))
  }
  const integralFloat = decodeCanonical(B('fb3ff0000000000000'))
  assert.ok(integralFloat instanceof DagFloat)
  assert.equal(integralFloat.value, 1)
  assert.equal(Number.isSafeInteger(integralFloat), false)
  assert.equal(decodeCanonical(B('01')), 1)
  assert.equal(decodeCanonical(B('1bffffffffffffffff')), 18446744073709551615n)
  assert.throws(() => decodeCanonical(B('81'.repeat(65) + '00')))
  // A canonical map with a "__proto__" key remains ordinary uninterpreted data.
  assert.equal(decodeCanonical(B('a1695f5f70726f746f5f5f01')).__proto__, 1)
})

test('registration boundary 8,000,000 bytes is independent of the signed delivery limit', () => {
  const record = { ...basic, i: { pad: Buffer.alloc(65536) } }
  const overhead = encode(record).length - 65536
  for (const size of [8_000_000, 8_000_001]) {
    record.i.pad = Buffer.alloc(size - overhead)
    const raw = encode(record)
    assert.equal(raw.length, size)
    if (size === 8_000_000) assert.equal(readRegistration(output(raw)).record.i.pad.length, size - overhead)
    else assert.throws(() => readRegistration(output(raw)))
  }
})

test('choices are ordered maps with independent URI validation', () => {
  const uris = ['bsv-invoice', '1color-invoice'].map(uri)
  const record = { c, p: { profile: uris, options: [{ boxes: [] }, { boxes: [] }] } }
  assert.deepEqual(readRegistration(output(encode(record))).choices.map(x => x.profile), uris)
  for (const p of [{ ...record.p, profile: [uris[0], uris[0]] }, { ...record.p, options: [] },
    { ...record.p, options: [{ profile: uris[0] }, {}] }, { ...record.p, extra: true },
    { profile: 'unversioned' }]) {
    assert.throws(() => readRegistration(output(encode({ c, p }))))
  }
})

const payer = PrivateKey.fromHex('02'), payee = PrivateKey.fromHex('03')
const payerId = payer.toPublicKey().toString(), payeeId = payee.toPublicKey().toString()
const walletA = new KeyDeriver(payer), walletB = new KeyDeriver(payee)
test('the §9 BRC-29 and BRC-207 sender distinctions reproduce all four public children', () => {
  const bsv = [2, '3241645161d8'], token = [2, 'p color ' + '0'.repeat(64) + 'v0 41513d3d 41673d3d']
  for (const [protocol, keyID, counterparty, expected] of [
    [bsv,'AQ== Ag==',payerId,'035405355e9ba3e810459bc3e246d07daf99fbafaa4d829624d3d049e585eb05cb'],
    [bsv,'AQ== Ag==',g,'03695c8599cc9e58500519b61ba2374795820b2b8252ccd79b616c36729971d131'],
    [token,'color',payerId,'027c2f50650d22b51bc266f25540a03e5f8b3117a63c8e59fe804b46e080bfa4ec'],
    [token,'color',g,'02ccecf9a3aa471bd7a61a2e878bfe93e1ddba17d95d5ce41707ec868f132a85d3']
  ]) {
    assert.equal(walletB.derivePublicKey(protocol, keyID, counterparty, true).toString(), expected)
    assert.ok(spec.includes(expected))
  }
})

test('invoice keys, salted terms, H and BRC-3 merchant signature', async () => {
  const q = seq(32), salt = Buffer.alloc(32, 0x22), chain = Buffer.alloc(32, 0x11)
  const point = B('00'.repeat(32) + '01000000'), keyID = q.toString('base64')
  const protocol = [2, 'epic invoice spend']
  const settleKey = B(walletA.derivePublicKey(protocol,keyID+' payer',payeeId,true).toString())
  const cancelKey = B(walletB.derivePublicKey(protocol,keyID+' payee',payerId,true).toString())
  assert.equal(walletB.derivePublicKey(protocol,keyID+' payer',payerId,false).toString(),settleKey.toString('hex'))
  assert.equal(walletA.derivePublicKey(protocol,keyID+' payee',payeeId,false).toString(),cancelKey.toString('hex'))
  const profile = uri('bsv-invoice')
  const terms = { profile, payer:B(payerId), payee:B(payeeId), url:'https://pay.example/epic',
    amount:'1000', expires:2000000000, settleKey, cancelKey }
  const D = sha(encode(['EPIC terms v1',chain,point,q,salt,terms]))
  const H = encode(['EPIC invoice v1',chain,point,q,[[profile,D]],settleKey,cancelKey])
  assert.equal(H.length,266)
  for (const value of [D,sha(H),settleKey,cancelKey]) assert.ok(spec.includes(value.toString('hex')))
  const signer = new ProtoWallet(payee), verifier = new ProtoWallet('anyone')
  const params = {protocolID:[2,'epic invoice terms'],keyID,data:[...H]}
  const {signature} = await signer.createSignature({...params,counterparty:'anyone'})
  assert.equal((await verifier.verifySignature({...params,counterparty:payeeId,signature})).valid,true)
  await assert.rejects(async () => {
    const v = await verifier.verifySignature({...params,counterparty:payerId,signature})
    if (!v.valid) throw Error('incorrect signer')
  })
})

test('BRC-78 vector decrypts only with the intended one-time key and authenticated bytes', () => {
  const sender = PrivateKey.fromHex('04'), viewer = PrivateKey.fromHex('05')
  const id = seq(32), iv = Buffer.from(id.map(x => x+32)), message = B('a1617800')
  const invoice = '2-message encryption-' + id.toString('base64')
  const senderChild = sender.deriveChild(viewer.toPublicKey(),invoice)
  const viewerChild = viewer.toPublicKey().deriveChild(sender,invoice)
  const shared = Buffer.from(senderChild.deriveSharedSecret(viewerChild).encode(true)).subarray(1)
  const cipher = createCipheriv('aes-256-gcm',shared,iv)
  const sealed = Buffer.concat([cipher.update(message),cipher.final(),cipher.getAuthTag()])
  const wire = Buffer.concat([B('42421033'),B(sender.toPublicKey().toString()),
    B(viewer.toPublicKey().toString()),id,iv,sealed])
  assert.ok(spec.includes(sealed.toString('hex')) && spec.includes(sha(wire).toString('hex')))
  assert.deepEqual(Buffer.from(EncryptedMessage.decrypt([...wire],viewer)), message)
  assert.throws(() => EncryptedMessage.decrypt([...wire],sender))
  for (const offset of [0,5,38,70,102,134,wire.length-1]) {
    const bad = Buffer.from(wire); bad[offset] ^= 1
    assert.throws(() => EncryptedMessage.decrypt([...bad],viewer))
  }
})

test('EPIC HTTP body boundary and original CBOR wire types', () => {
  // A map with one 1-byte text key and a byte string with a four-byte length.
  const limit = 16_000_000
  const body = Buffer.alloc(limit)
  body.set([0xa1, 0x61, 0x78, 0x5a])
  body.writeUInt32BE(limit - 8, 4)
  assert.equal(decodeMessage(body).x.length, limit - 8)
  for (const outer of [{kind:'fill', request:body}, {op:'submit', delivery:body}, {state:'accepted', final:body}]) {
    assert.throws(() => decodeMessage(encode(outer)), /transport size/)
  }
  assert.throws(() => decodeMessage(Buffer.concat([body, Buffer.of(0)])))
  assert.throws(() => decodeMessage(B('8100')))
  assert.throws(() => decodeMessage(B('a000')))
})

test('first resolution distinguishes an empty federation, unavailable hosts and verified conflicts', () => {
  const empty = { state: 'empty' }, failed = { state: 'unavailable' }
  const one = { state: 'verified', outpoint: Buffer.alloc(36, 1) }
  const two = { state: 'verified', outpoint: Buffer.alloc(36, 2) }
  for (const outcomes of [[], [failed], [failed, empty]]) {
    assert.equal(resolutionResult(outcomes).state, 'indeterminate')
  }
  assert.equal(resolutionResult([empty, empty]).state, 'not-found')
  assert.deepEqual(resolutionResult([failed, empty, one, one]), { state: 'resolved', outpoint: one.outpoint })
  assert.equal(resolutionResult([one, two]).state, 'conflicted')
  assert.equal(resolutionResult([one], true).state, 'conflicted')
})

test('maker verifies the taker-signed deadline and exact fill across a facilitator', async () => {
  const chain = Buffer.alloc(32, 0x31), code = Buffer.alloc(20, 0x42), attempt = seq(32)
  const profile = uri('swap-offer')
  // Inert fixture bytes; this test isolates the authenticated application transcript.
  const fill = { op:'fill', code, attempt, until:2_000_000_000, tx:B('01000000'),
    sources:[B('0102')], giveReceipt:{outputIndex:0}, wantReceipt:{outputIndex:1} }
  const data = body => [...encode(['EPIC swap fill v1', chain, code, attempt, profile,
    B(payerId), B(payeeId), body])]
  const maker = new ProtoWallet(payee), taker = new ProtoWallet(payer)
  const options = { protocolID:[2,'epic swap fill'], keyID:attempt.toString('base64') }
  const { signature } = await taker.createSignature({...options, counterparty:payeeId, data:data(fill)})
  const verify = async body => {
    const result = await maker.verifySignature({...options, counterparty:payerId, signature, data:data(body)})
    assert.equal(result.valid, true)
  }
  await verify(fill)
  await assert.rejects(() => verify({...fill, until:fill.until + 1}))
  await assert.rejects(() => verify({...fill, wantReceipt:fill.giveReceipt}))
  await assert.rejects(() => verify({...fill, attempt:Buffer.alloc(32)}))
})

test('policy-required preparation and status carry the complete §7.1 request; a poll returns its exact map', () => {
  const pub = n => B(new PrivateKey(n).toPublicKey().toString())
  const ctx = { code: Buffer.alloc(20, 1), attempt: Buffer.alloc(32, 2), profile: uri('bsv-pay'), option: false }
  const p = { op: 'policy', code: ctx.code, attempt: ctx.attempt, profile: ctx.profile,
    challenge: Buffer.alloc(32, 3), subject: pub(2), verifier: pub(3),
    requirements: [{ type: Buffer.alloc(32, 4), fields: ['name'] }], certifiers: [pub(4)],
    policyId: Buffer.alloc(32, 5), purpose: 'Verify name', retention: 'Session only', expires: 2000000000 }
  const reply = { code: ctx.code, attempt: ctx.attempt, state: 'policy-required', rev: 1, challenge: p }
  const raw = encode(reply), digest = sha(raw).toString('hex')
  assert.equal(raw.length, 570)
  assert.equal(digest, 'c1ff73f39f2c280095e4a67c269b34b56e16c75f6bdea2004ca791844f636edb')
  assert.ok(spec.includes(digest))
  assert.deepEqual(encode(readPolicyRequired(raw, ctx)), encode(p))
  const option = { ...reply, profile: ctx.profile }
  assert.deepEqual(encode(readPolicyRequired(encode(option), {...ctx, option: true})), encode(p))
  for (const changed of [
    { ...reply, ...p }, { ...reply, challenge: encode(p) }, { ...reply, challenge: p.challenge },
    { ...reply, challenge: null }, { ...reply, rev: 0 }, { ...reply, code: Buffer.alloc(20) },
    { ...reply, challenge: { ...p, code: Buffer.alloc(20) } },
    { ...reply, challenge: { ...p, attempt: Buffer.alloc(32) } },
    { ...reply, challenge: { ...p, profile: uri('expiring-pay') } }, option
  ]) assert.throws(() => readPolicyRequired(encode(changed),ctx))
  assert.throws(() => readPolicyRequired(raw,{...ctx,option:true}))
  const retry = structuredClone(reply)
  assert.deepEqual(encode(readPolicyRequired(encode(retry),ctx,raw)),encode(p))
  retry.challenge.expires--
  assert.throws(() => readPolicyRequired(encode(retry),ctx,raw), /inconsistent/)
})
