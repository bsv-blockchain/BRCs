# EPIC reference implementations and conformance

[The proposal](../../0265.md) defines ten profiles. The three covenant companions give the complete Bitcoin constructions, byte-level rules, and executable cases for [Auction](auction/README.md), [Crowdfunding](crowdfunding/README.md) and [Fixed-Key Invoice](fixed-invoice/README.md). Each profile can be implemented separately.

## Running the corpus

Run from the BRC repository root with Node.js 22.13 or later, npm, Python 3.10 or later and uv. The first invocation obtains the pinned dependencies. Subsequent runs can use a populated local cache. The default corpus uses public fixture keys and local Script interpreters.

```sh
npm ci --ignore-scripts --prefix payments/media/epic
uv run --no-project --with bitcoinX==0.9 --with cbor2==5.9.0 python payments/media/epic/verify.py
```

| Area | What is executed |
| --- | --- |
| Registration and URI | The published registration and shortened encoding, chain input commitment, minimal push, alternative ordering, distinct 8 MB registration and 16 MB message limits, optional metadata, malformed encodings, conflicting results and unavailable lookup hosts. [Core vectors](core.test.mjs) |
| Payment and receipt | BRC-29 and BRC-207 direct and facilitated key derivation, private invoice role keys, committed options, merchant signature, envelope decryption, and the end-to-end swap authorization binding the deadline and receipts. [Cryptographic vectors](core.test.mjs) |
| Profiles 1–7 | Required plaintext fields and suffixes, line totals, expiry boundaries, both authorized spends of an addressed invoice, intrinsic burn, all three swap asset combinations, BRC-234 address eligibility across a stage change. [Effective terms](endpoint_profiles.py) and [regression cases](test_profiles.py) |
| Auction | State transitions, competing bids, refunds, maturity permit, no sale, offline award, lineage, output substitution and the bid-count boundary. [Conformance and isolated-node replay](auction/README.md) |
| Crowdfunding | Original contributor signatures, independent verification and assembly, both native modes, bounded 1Color funding, competing subsets, source withdrawal and marker substitution. [Conformance and isolated-node replay](crowdfunding/README.md) |
| Fixed-Key Invoice | Complete transaction bytes, exact first output, authenticating the output suffix, signature serialization, honest change, incorrect spends and attempts at double credit. [BitcoinX, BSV SDK and isolated-node replay](fixed-invoice/README.md) |

The two Bitcoin libraries used in the default replay are BitcoinX 0.9 and `@bsv/sdk` 2.8.10. Core tests additionally use independent canonical CBOR encoding and Node's cryptography. The script assemblers use the byte-pinned preimage authentication program published in [BRC-215](../../../scripts/0215.md). The transaction examples construct real signatures. Some deterministic starting outpoints are synthetic. The companion mining procedures instead create and spend real mined regtest outputs.

## Implementing a wallet or service

Source verification is an explicit boundary. Pass the exact verified parent output to a signature checker, retain its chain and outpoint, check conflicts and validate any required asset lineage and topic admission. A signature checker with a caller-supplied value or script cannot look up the authoritative UTXO on the caller's behalf. A generic CBOR decoder that converts binary64 to a host integer before a type check can accept malformed terms. Validate the original wire types first.

The complete [interoperability and failure corpus](../../0265.md#91-interoperability-and-failure-corpus) covers the user-visible and operational behaviors that a wallet, overlay or receiving endpoint must exercise in its own environment. These include discovery across providers, unconfirmed ancestry, wallet receipt, BRC-177 recovery, private and facilitated exchanges, authentication, certificate policy, restart and reorganization. Capture the signed bytes, observed state and ledger effect at each boundary. TPNIL certification of a named implementation and role follows §8.1 of the proposal.

## Validation of the draft

The first review exercised the transaction authority of each role against the actual locking scripts. The second traced transactions across profiles and checked independent assembly, funding evidence, recovery and interoperability. The retained regressions include a substitute auction issuance and maturity permit, a genuine bid's unrelated output used as a supposed auction head, reuse of a donor signature during cancellation, two invoices claiming one payout, and a facilitator changing a swap's deadline.

On isolated SV Node 1.2.3 regtest chains, the auction runner mined a funded raise and displacement, then verified the mature award across block invalidation and reconsideration. The crowdfunding runner mined independent two-donor settlements for basic BSV, one-shot BSV and one-shot 1Color. Its local fixed-supply fixture verifies the mined token lineage and quantity. The invoice runner mined an issuance and its valid child in the same block and read back the exact 1,000-satoshi P2PKH output. The [fixed-key invoice replay notes](fixed-invoice/README.md#reproducible-conformance) give the differing time budgets for per-script fixture RPC calls and for normal transaction mining. Production processor policy, certified wallet integration and operational overlay admission are distinct checks in §9.
