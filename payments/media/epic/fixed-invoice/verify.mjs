/** Independently replay frozen wire transactions in the pinned BSV SDK and optional SV Node. */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import {
  Script, Spend, Transaction, TransactionSignature
} from '@bsv/sdk'

const vectors = JSON.parse(readFileSync(new URL('./vectors.json', import.meta.url)))
const parents = new Map(['funding', 'issuance', 'secondIssuance'].map(name => {
  const tx = Transaction.fromHex(vectors[name])
  return [tx.id('hex'), tx]
}))
const checks = []
const sha = bytes => createHash('sha256').update(bytes).digest()
for (const sample of vectors.cases) {
  const tx = Transaction.fromHex(sample.rawTx)
  for (const [index, input] of tx.inputs.entries()) {
    const parent = parents.get(input.sourceTXID)
    const source = parent.outputs[input.sourceOutputIndex]
    const expected = index === sample.inputIndex ? sample.expectedMarkerValid : true
    const args = {
      sourceTXID: input.sourceTXID, sourceOutputIndex: input.sourceOutputIndex,
      sourceSatoshis: source.satoshis, inputSequence: input.sequence, inputIndex: index,
      transactionVersion: tx.version, otherInputs: tx.inputs.filter((_, i) => i !== index),
      outputs: tx.outputs, lockTime: tx.lockTime
    }
    const spend = new Spend({
      ...args, lockingScript: source.lockingScript, unlockingScript: input.unlockingScript
    })
    let valid
    try { valid = spend.validate() } catch { valid = false }
    assert.equal(valid, expected, sample.name + ' input ' + index)
    checks.push({
      test: sample.name + ' input ' + index, expected,
      node: { tx: sample.rawTx, n: index, reportflags: true,
        txo: { lock: source.lockingScript.toHex(), value: source.satoshis, height: 3 } }
    })
    if (sample.name === 'change-output' && index === 0) {
      const preimage = Buffer.from(TransactionSignature.format({
        ...args, subscript: Script.fromHex('ad51'), scope: 0x41
      }))
      assert.equal(preimage.toString('hex'), vectors.changeCasePreimage)
      assert.equal(sha(sha(preimage)).toString('hex'), vectors.changeCaseDigest)
      assert.equal(sha(Buffer.from(source.lockingScript.toBinary())).toString('hex'),
        vectors.lockingScriptSha256)
    }
  }
}
console.log('BSV SDK verified ' + checks.length + ' input verdicts and the reconstructed version-1 preimage')
if (process.argv.length > 2) {
  assert.equal(process.argv.length, 4)
  assert.equal(process.argv[2], '--sv-node')
  const container = process.argv[3]
  const flags = new Set()
  for (const item of checks) {
    const args = ['exec', container, 'bitcoin-cli', '-datadir=/data', '-regtest', 'verifyscript',
      JSON.stringify([item.node]), 'false', '10000']
    const [actual] = JSON.parse(execFileSync('docker', args, {encoding:'utf8'}))
    assert.equal(actual.result, item.expected ? 'ok' : 'error', item.test + ' ' + JSON.stringify(actual))
    flags.add(actual.flags)
  }
  console.log('SV Node verified ' + checks.length + ' input verdicts, flags ' + [...flags].join(','))
}
