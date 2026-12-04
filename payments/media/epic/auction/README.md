# Funded ascending auction

Normative companion to [EPIC §5.8](../../../0265.md#58-auction). A seller escrows a specific binary 1Color lot. Bidders pay native BSV. Bitcoin Script enforces the actual competition for that lot, the full bid, the previous bidder's refund and the terminal distribution. An independently authorized buyer may assign the underlying token any value, including zero. The overlay, seller and incumbent hold no key that can veto a valid raise or award.

## Registration and roles

`p` contains exactly the following fields. Use the core `c` outpoint and ordinary EPIC hashing and URI rules. The auction-specific payload limit is 32,768 bytes. Auction is non-intrinsic, single-sale and has no alternative-profile composition.

| Field | Value |
| --- | --- |
| `profile` | `https://brc.dev/epic/v1/auction` |
| `asset`, `amount` | Binary 1Color deploy ID `<64 lowercase display-order txid hex>_0` and a positive canonical decimal quantity through uint64 maximum |
| `reserve`, `tick` | Positive canonical decimal satoshis for first admissible price and spacing. Every bid is reserve plus a nonnegative whole number of ticks. |
| `closeHeight` | Integer H from 2 through 499,999,999. H is the **first eligible closing block**. |
| `sellerPKH` | 20-byte HASH160 of the seller's chosen receiving key. Used for BSV proceeds or returning the unsold token. |
| `closeFee` | Positive canonical decimal satoshis prefunded separately for the maturity transaction and terminal spend. Require 2 × closeFee + 3 ≤ MAX_MONEY and reserve + closeFee ≤ MAX_MONEY. |

There is no HTTP service requirement. The issuer's confirmed transaction has the following initial outputs at fixed positions. Additional issuance outputs are inspected during token due diligence.

| Index | Satoshis | Lock |
| --- | ---: | --- |
| 0 | 1 | EPIC payload push, OP_DROP, marker retirement program |
| 1 | 1 | Exact binary token prefix and initial auction state, with zeroed state data |
| 2 | closeFee | BSV pot covenant. Every spend must also spend sibling 1 as input 0. |
| 3 | closeFee + 1 | Single-input maturity gate, bound by its executing outpoint to this issuance |

Participants reconstruct all four scripts byte-for-byte with [the normative assembler](auction.py). The issuer publishes the issuance to `tm_epic` and its asset topic. In addition to §3 checks, a bidder verifies the actual issuance and current sibling outpoints, confirmation, spending history, amount, applicable deploy terms, receipts and asset-specific spendability against its selected BRC-207 providers or its own validating service. Evaluate the price and obtain user consent independently. A wallet MUST decline to bid on invalid, unsupported or insufficiently evidenced tokens. The Bitcoin contract reproduces the exact BRC-162 prefix and amount on each transition. Bitcoin never certifies the lot's history, admission, name, redemption or market value. There is no reverse bidding direction and no sealed-bid mode.

## State and actual bids

The current auction head is issuance vout 1 or its unique successive replacement at vout 1. Vout 2 in that transaction holds closeFee plus the leading bid in native BSV. Every accepted raise consumes both siblings. The immutable parts of the state program encode the terms. Its mutable 81 bytes are the one-byte raise count, little-endian uint64 price, 20-byte token-delivery PKH, 20-byte BSV-refund PKH, and 32-byte issuance txid in input-wire order. All five initial values are zero. The first raise derives the issuance txid from its executing input outpoint. Every subsequent raise copies it. Every close compares input 2 with that root at vout 0. This prevents an unrelated marker and a look-alike clock from authorizing an early sale.

One raise is one version-1, locktime-zero transaction that spends the previous lot, previous pot and bidder funding coin as inputs 0, 1 and 2. The state and pot require final sequences. Conforming builders set every sequence final. No other inputs are permitted. The new bid MUST exceed the old, fit within MAX_MONEY after adding closeFee, and lie on the reserve/tick grid. At most **32 funded raises** are permitted, counting the first bid. At the limit the incumbent is fixed; the award still observes the maturity gate. The limit bounds the on-chain provenance check when retiring the stationary marker. Display it alongside the reserve, tick and earliest close before obtaining approval. Count funded transitions, not people. The seller or one bidder can make several valid raises under different keys and exhaust the limit before H. Each such raise still locks the full new price and refunds the previous price. Show the number of remaining raises when bidding. A valid award makes no claim that every interested party could get a bid mined.

The state program checks the hash of the entire serialized output vector:

1. Vout 0 returns the **entire previous price** in BSV to the incumbent's refund P2PKH. On the first bid this slot is a zero-satoshi `OP_FALSE OP_RETURN` with no data.
2. Vout 1 contains one satoshi and the same token prefix, price rules and auction program. Advance count by one, carry the authentic root and record the bidder's offered price and two PKHs.
3. Vout 2 holds exactly new bid + closeFee under the same pot script.
4. A positive funding change amount produces exactly one final ordinary P2PKH output to the funding key. Omit this output if change is zero.

With a 50-unit lot, reserve 80 and tick 10, Alice can fund 80. Bob's raise to 110 immediately pays 80 to Alice and escrows 110. The winner pays their own bid. Change, network fees, the prepaid reserve and the one-satoshi token carrier do not count as price. The bidder chooses fresh receive and refund keys it controls, verifies their complete scripts and keeps its private derivation handles. BRC-207 wallets should derive an appropriate receivable custody key for the token leg and retain the data needed to import it. No later bidder, seller or relay signature is needed to receive the refund or award.

**Funding coin.** The bidder can prepare its own funding output without contacting any other party. Use a v1, locktime-zero transaction with one final input and exactly one output. The input unlocking script in that preparatory transaction is at most 252 bytes. Output 0 holds the amount available for the new bid, fees and any change. Its script is `funding_script(funderPKH)` in the assembler, an owner-controlled P2PKH form that additionally requires exactly two stack items, a 33-byte public key and a signature of at most 73 bytes ending in 0x41. It can be spent normally by its owner if a bid loses its race. The state authenticates this exact funding outpoint by reconstructing its parent from the committed input outpoint, one-byte unlocking-script length, supplied unlocking bytes, amount and funding PKH. This check and the v1 push-only rule bound the byte size of every successful raise, including equivalent input encodings. Accepting arbitrary extra inputs or arbitrary funding scripts would let someone publish an oversized but otherwise valid raise whose ancestry makes settlement impractical. Verify the confirmed funding coin and ordinarily consolidate or split funding before bidding. A wallet taking a provisional funding path MUST verify all unmined ancestry and processing risk under its disclosed policy.

The participant signs **only input 2**, with `SIGHASH_ALL | FORKID` (0x41), after checking the genuine head, all four scripts and values, keys, fee and current conflict state. The signatures used by the public covenants authenticate the transaction preimage and require no wallet key. A competing raise that wins the same outpoint invalidates the draft spend and its attempted debit. Rebase and obtain fresh consent when the new price or other signed terms change.

## Closing and recovery

The maturity gate at issuance vout 3 can only fund a one-satoshi closing permit. Its public spend has exactly one input, version 1, nLockTime H−1, sequence 0xfffffffe and exactly one output. The permit's script includes the issuance txid derived from the executing gate outpoint. Its only spend requires the same issuance's genuine marker as input 2 and the permit itself as input 3. The gate transaction pays exactly closeFee in mining fee. It can be constructed in advance. Its input is disjoint from every live bid, so placing it in a non-final pool does not reserve the auction head. Bidders can continue until a terminal spend wins or the raise limit is reached. Derive the permit from the actual accepted gate transaction since equivalent unlocking encodings can change its txid.

Anyone may submit the terminal transaction as soon as it can consume the permit. This transaction is v1, locktime zero, with the current lot, current pot, original marker and genuine permit in inputs 0–3, respectively. Builders set sequences final. The lot checks the marker root, the actual permit outpoint and its producing transaction's first input anchored to issuance vout 3. The marker independently verifies that input 0 is the authentic lot at **vout 1** by walking its published raise ancestry. The pot and permit enforce their sibling and position rules. A terminal spend with a winner has exactly two outputs: vout 0 transfers the one-satoshi token lot to the winner's committed P2PKH, and vout 1 pays the seller's P2PKH exactly the winning bid in satoshis. With no bid the only output is the one-satoshi lot returning to the seller's P2PKH. The normal terminal fee is closeFee + 2 satoshis, the additional two coming from marker and permit. An optional fifth input donates its whole value to the mining fee. Its owner approves that amount and signs 0x41. There is no caller-selected change or owed reward. Price and refund are never available for fees.

Wallets MUST assess both funded fee reserves before first use, against the configured processor's rates, script/transaction limits, expected maximum proof size and relay conditions, and verify a practical fee path. The terminal fee can be sponsored at closure. If the fixed gate fee becomes insufficient, a processor or child-pays-for-parent arrangement supporting that package must cover the deficit. Processor refusal or fee changes can delay publication. Mining submissions can go directly to independent processors. Closing safety requires no privileged processor.

**Timing.** Consensus first permits the gate in a block at H. At or beyond H, a higher funded bid can still win a race for the state before a terminal transaction wins it. The winning bid is the last valid funded state before closure on the accepted chain. Mining order selects between conflicting spends. Broadcast timestamps, a relay promise, or a local clock cannot reserve or freeze the lot. Normal Bitcoin confirmation and reorganization risks apply. No seller cancellation or private settlement branch exists after issuance. With an empty auction, the seller or any other party can return the lot after maturity.

**Independent discovery.** Submit every lot transition and terminal spend to the lot's BRC-207 asset topic. Submit issuance and the terminal marker spend to `tm_epic`. Bids leave the original marker live. Interfaces may also propagate gate and transition transactions with BEEF or raw txids and verifiable evidence. Given the issuance and a Bitcoin spend index or asset overlay, follow vout 1's actual spending transaction, validate its actual Script and sibling relationships, and repeat until reaching the live head or a terminal spend. A local copy of the accepted chain suffices. Track block and confirmation status; a WebSocket may accelerate notifications but cannot close, rank or admit bids. An unavailable index yields pending/unknown state. Reconcile every affected marker, pot, gate, bid, refund and wallet credit when a chain reorganization changes a spend. Verify Bitcoin settlement and token admission separately before crediting the winner's wallet.

## Bytecode and limits

The deterministic constructors in [auction.py](auction.py) are normative: `genesis_outputs`, `marker_script`, `state_script`, `pot_script`, `gate_script`, `permit_script` and `funding_script`. The assembler uses the 942 exact bytes of [BRC-215 Part A](../../../../scripts/0215.md#21-part-a-authenticating-the-preimage) with SHA-256 `a7689b1f7f38b3a10b1581998d4ffa957a72ebdd371d0a723a3caab29fbbd42b` to authenticate each public BIP143 preimage. Script-number policy must permit the intermediate widths specified there. No CODESEPARATOR is used here. `preimage` and the input outpoint vector are the actual 0x41 preimage and all serialized outpoints in input order, respectively. The source scriptCode includes the entire locking script. The state reads its own CompactSize-prefixed bytes, copies the immutable sections and checks the hash of all successor outputs. The token uses the minimal BRC-162 ID and amount pushes, OP_2DROP and an explicit empty optional payload before the mutable auction script. A terminal transfer uses the standard binary prefix followed directly by the designated P2PKH.

All off-chain wallet witnesses use minimal pushes. Stack items below are in push order, bottom first.

| Program or branch | Items |
| --- | --- |
| Lot raise | prevout vector, new price (8 LE), lot PKH, refund PKH, funding parent's input outpoint (36), funding parent's unlocking-script bytes, funding PKH, funding coin satoshis (8 LE), change (8 LE), current lot preimage, minimal 1 |
| Lot close | prevout vector, three empty items, complete raw gate transaction, four empty items, current lot preimage, empty branch selector |
| Pot, gate, permit | prevout vector, current input's preimage |
| Terminal marker | complete raw raise transactions in oldest-to-newest order, prevout vector, marker input preimage |
| Funding coin | owner signature with 0x41, compressed public key |

The marker starts at the actual input-zero head's txid and checks each supplied transaction's SHA256d before reading its first input. A raise starts with `0100000003`, then its parent txid and little-endian vout 1. A Bitcoin-valid spend of genesis vout 1 can create only the prescribed successor or terminal outputs. This induction, plus the terminal state's separate check of the original marker's outpoint, excludes look-alikes in either direction. The loop must reach the actual issuance txid with no extra proof elements. Neither asset metadata nor a program hash alone identifies a genuine state.

Each raise proof link is capped at 12,288 bytes. For all allowed parameters, the lot script is below 3,600 bytes and the pot is 1,112 bytes. The two authenticated input preimages add each source script plus 159 bytes or less. The funding parent witness is at most 252 input-script bytes, a 36-byte outpoint and the specified fixed-width fields. The only external input has two pushes bounded by 73 and 33 bytes. Even with five push-prefix bytes per item, the lot unlock is at most 4,294 bytes, the pot unlock 1,389 bytes and the funding unlock 116 bytes. The three input envelopes use at most 129 bytes altogether. The transaction header, counts and locktime use ten bytes. The outputs use at most 34 + 3,610 + 1,123 + 34 bytes, giving an upper bound of 10,739 bytes per valid raise. The 32-link witness contains at most 393,216 raw ancestry bytes, plus length prefixes, the bounded registration marker preimage and the current prevout vector. Wallets MUST preserve or be able to retrieve the actual confirmed transaction bodies, including their unlocking scripts, through settlement. A Merkle proof without those bodies does not supply this witness.

## Reproduction

Run from this directory using [BitcoinX](https://github.com/kyuupichan/bitcoinX) and an independent native SV Node if available:

```sh
uv run --no-project --with bitcoinX==0.9 --with cbor2==5.9.0 python test_auction.py
EPIC_NODE_CONTAINER=CONTAINER uv run --no-project --with bitcoinX==0.9 --with cbor2==5.9.0 python test_auction.py
```

The deterministic fixture checks six exact transaction IDs against [vectors.json](vectors.json). The optional native path invokes `bitcoin-cli -regtest -datadir=/data verifyscript` inside the named container. An isolated regtest with Genesis and Chronicle active by height 3 and sufficient per-script processing time can replay the deterministic corpus. Coverage includes valid issuance, first bid, competing price, immediate refund, fee sponsorship, no-sale, settlement after the 32nd bid, rejected 33rd bid, wrong source slot, changed amount, misdirected payouts, copied roots, substituted clock, stale ancestry and timing boundary.

[test_regtest.py](test_regtest.py) also mines a real binary deploy, issuance, independently funded bids and settlement on a fresh disposable node, then invalidates and reconsiders the closing block. Use an empty isolated regtest with wallet RPC enabled, transaction indexing, Genesis at 1, Chronicle at 2, and non-final checks enabled. A short `-checknonfinalfreq=100` (milliseconds) makes the first-eligible-block test repeatable. After the tip reaches H−1 the test waits for clock queue promotion before generating block H. A node that assembles a block sooner can mine the same valid gate later. The test requires a local wallet capable of mining regtest blocks. It does not contact a public Bitcoin network or operate a token overlay.

```sh
EPIC_MINING_CONTAINER=DISPOSABLE_CONTAINER uv run --no-project --with bitcoinX==0.9 --with cbor2==5.9.0 python test_regtest.py
```
