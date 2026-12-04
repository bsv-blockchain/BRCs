# Fixed-key invoice

The profile URI is `https://brc.dev/epic/v1/fixed-key-invoice`. Any payer can settle this public, single-use BSV invoice without contacting or obtaining a signature from its issuer. The settlement spends the genuine registration at input 0 of a version-1 Bitcoin transaction. Output 0 pays the fixed amount to the fixed public key. An unrelated party can relay the complete transaction. A recipient can detect and verify payment by following the registration spend.

## Terms and lifecycle

The required map `p` contains exactly `profile`, `key`, and `amount`. The key is a 33-byte compressed, valid secp256k1 point encoded as a byte string. The amount is a canonical positive decimal string in satoshis, at most 2100000000000000. The amount denotes the face value of the required output. The input side includes the one satoshi the issuer placed in the registration. A wallet displays the asset, fixed key or corresponding address, face amount and fee. A receiving key can be a fresh child key. The profile conveys no merchant identity or ownership certificate by itself.

The registration is a non-intrinsic EPIC. Its amount is exactly one satoshi. Its complete locking script MUST match the template below byte for byte, with the exact canonical EPIC payload containing these terms. The issuer MUST control the private key for receiving the payment. There is no expiry, cancellation branch, authorization endpoint, designated customer, or reservation. Every consensus-valid spend forces the fixed payment. A direct payment to the same address that omits the marker cannot settle this invoice. Wallets MUST use the core verification and active-state rules on the issuance chain, including the verified-unconfirmed issuance path. Unknown required terms are invalid. This profile has no multi-profile combinations.

The payer MUST use the marker as input 0, preserve all output indices and use ordinary BSV funding. Before releasing signatures it MUST check the exact parent, destination, amount, all other outputs, fee, and source spendability and obtain consent. Changing any input or output requires rebuilding the marker unlock and affected funding signatures. The remaining outputs are available to the payer, including for change. Individual funding-input signers use ALL|FORKID (0x41) under this profile. The marker's independent on-chain check also always uses 0x41.

Persist the signed bytes and TXID, broadcast the same artifact and submit its BEEF to `tm_epic`. If two people pay simultaneously the chain can accept only one spend of the marker. A competing transaction cannot draw the losing transaction's funding using its 0x41 signatures. Reconcile the exact TXIDs before releasing uncertain funding. Credit once per (issuance chain, marker outpoint) upon independently verifying the winning transaction and output 0. A wallet can report processing acceptance as provisional, and confirmation after verifying inclusion. Re-evaluate on reorganization. Detection works through a chain scanner or overlay even when both wallets were offline at inclusion.

## Frozen consensus template

Use post-Genesis BSV Script. Let `PUSH(bytes)` be its shortest valid data push, `NUM(n)` the minimal Script-number opcode or push, `H256` double SHA-256, and `||` byte concatenation. Integers in the transaction serialization are little-endian. All displayed hex constants represent literal bytes, including leading zeros. Define:

```
P2PKH     = 76 a9 14 || HASH160(key) || 88 ac
PAYOUT    = uint64LE(amount) || 19 || P2PKH
SCRIPTVAL = 02 ad 51 01 00 00 00 00 00 00 00
```

`19` is the CompactSize script length of 25 bytes. `SCRIPTVAL` contains the CompactSize length and two-byte scriptCode `ad51` followed by the eight-byte source amount of one satoshi. The last executed code separator precedes `OP_CHECKSIGVERIFY OP_1`. Thus BIP143 actually signs those two remaining script bytes even when the EPIC payload is large. The outpoint binds the complete spent output.

The locking script is the exact concatenation below. The mnemonic names refer to Bitcoin opcodes. Each parenthesized integer operand is passed to `NUM`, and each parenthesized byte argument to `PUSH`. `AUTH` is the frozen 942-byte PART_A of [BRC-215 §2.1](../../../../scripts/0215.md#21-part-a-authenticating-the-preimage) with **its final `ad` removed**. Its original 942-byte SHA-256 is `a7689b1f7f38b3a10b1581998d4ffa957a72ebdd371d0a723a3caab29fbbd42b`. `AUTH` takes a preimage, computes its fixed-public-key ECDSA signature in strict DER and low-S form, appends `41` and pushes the corresponding public key. It uses no wallet secret.

```
PUSH(payload) OP_DROP
OP_DEPTH OP_5 OP_NUMEQUALVERIFY
OP_SIZE NUM(68) OP_NUMEQUALVERIFY
OP_DUP NUM(32) OP_SPLIT OP_NIP OP_ROT OP_CAT OP_HASH256 OP_SWAP OP_CAT
PUSH(SCRIPTVAL) OP_CAT OP_SWAP OP_SIZE OP_4 OP_NUMEQUALVERIFY OP_CAT
PUSH(PAYOUT) OP_ROT OP_CAT OP_HASH256 OP_CAT
OP_SWAP OP_SIZE OP_4 OP_NUMEQUALVERIFY OP_CAT
PUSH(01000000) OP_SWAP OP_CAT PUSH(41000000) OP_CAT
AUTH OP_CODESEPARATOR OP_CHECKSIGVERIFY OP_1
```

The canonical marker unlocking script consists of five minimal data pushes, bottom first:

| Position | Pushed bytes |
|---|---|
| 1 | `uint32LE(nLockTime)` |
| 2 | Complete serialization of outputs 1 through the last, concatenated without an output count. An empty tail uses `OP_0`. |
| 3 | `uint32LE(marker input sequence)` |
| 4 | Serialized input outpoints after input 0, in input order, without a count. Each is 32 wire-order hash bytes plus a little-endian uint32 index. |
| 5 | `H256(concatenated four-byte input sequences in input order) || markerOutpoint`, exactly 68 bytes |

Script extracts the last 36 bytes of item 5 and computes `hashPrevouts = H256(markerOutpoint || item4)`. Because the authenticated preimage also names that same outpoint as the currently executing input, it can match the real digest only in input position 0, up to the cryptographic assumptions of Push TX. Distinct matching invoices cannot both claim one payment output. Script computes `hashOutputs = H256(PAYOUT || item2)`. Its reconstructed preimage is:

```
01000000 || hashPrevouts || item5 || SCRIPTVAL || item3 ||
hashOutputs || item1 || 41000000
```

`OP_CHECKSIGVERIFY` compares the derived signature against the actual consensus digest of the spending input. Version 2, a different first output, a changed tail, a different source amount, or a witness for another input fails. The payer chooses the subsequent outputs before signing. The supplied tail must match their actual serialization. Adding bytes to the unlock cannot change the required first output. Wallets MUST rebuild the locking script from the verified terms, including the code separator and final opcodes. A permissive imitation with similar-looking metadata is invalid. The public constants in the preimage checker grant no alternate signature path.

## Reproducible conformance

[The reference encoder](fixed_invoice.py) builds the exact lock and marker unlock. Its payer entry point `settlement` checks the scanned digest, consumed `c`, one-satoshi output, complete covenant bytes and distinct inputs, then constructs the exact first output. The caller supplies independently verified chain state, approved ordinary funding and change, checks the fee, and signs the funding inputs. [The vectors](vectors.json) contain two distinct funded fixture issuances at the same amount and key, complete signed settlement transactions, a serialized first output, the reconstructed 159-byte preimage and digest, and per-case verdicts. The funding root is a synthetic test UTXO. All fixture keys are public test values.

The fixture key for the payee is three times the generator and the invoice is for 1000 satoshis. The serialized payment output is `e8030000000000001976a9147dd65592d0ab2fe0d0257d571abf032cd9db93dc88ac`. The first issuance's complete lock has SHA-256 `302628608a4642fda0f6bcf389d617a60c25861ee8bcf14c5d2f97a430180d09`. For the change-output example the marker's double-SHA-256 signing digest is `7468441a94b941c1027f461a642c515f662361946bd629abbe90c01bd9ee2ca6`.

Run from the BRC repository root:

```sh
npm ci --ignore-scripts --prefix payments/media/epic
uv run --with bitcoinX==0.9 --with cbor2==5.9.0 python payments/media/epic/fixed-invoice/test_invoice.py
node payments/media/epic/fixed-invoice/verify.mjs
```

The encoder validates EPIC DAG-CBOR on its original wire bytes, preserving finite binary64 extension values even when the number could occupy fewer bytes. The first test independently reconstructs the fixture bytes, checks the real funding signatures and verifies every marker with strict v1 Script checks. The second replays them in the pinned BSV SDK. The cases cover one output, ordinary change, arbitrary tail scripts and CompactSize boundaries, strict DER short-S and sign padding, low-S normalization, version and amount substitution, redirect, output reordering, altered sequence and locktime, witness length and contents, and simultaneous attempts to redeem two matching marker outputs.

To replay the same 55 input verdicts on SV Node, start a local isolated regtest with Genesis and Chronicle active at heights 1 and 2 and generate four blocks. With an existing Docker container exposing local `bitcoin-cli -datadir=/data -regtest`, run `node payments/media/epic/fixed-invoice/verify.mjs --sv-node CONTAINER`. This calls `verifyscript` with each exact prior script and amount at height 3. SV Node 1.2.3 returned the expected verdicts with flags 4014123. On the emulated amd64 validation host the default 3 ms per-script policy budget timed out. A 300 ms standard-validation budget completed the corpus. An implementation should measure its actual processing and relay policy, including the required intermediate Script-number width of up to 65 bytes in PART_A. These timings and limits are distinct from transaction consensus validity.

[The end-to-end regtest](regtest.py) funds a marker with a wallet-owned UTXO, submits the issuance and its public settlement before either confirms, mines them in the same block and verifies both the consumed marker and the exact 1000-satoshi recipient UTXO. Run it against a disposable local SV Node Docker container with networking disabled (`--network none`), a funded or mineable regtest wallet and the same activation heights:

```sh
uv run --no-project --with bitcoinX==0.9 --with cbor2==5.9.0 python payments/media/epic/fixed-invoice/regtest.py CONTAINER
```

The complete issuance and settlement were also relayed and mined on SV Node 1.2.3 with default validation time budgets.
