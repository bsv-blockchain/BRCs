# BRC-280 | Optional resale edition for General items

*Test network only. These rules are normative for `dpp-resale@3`. The [reader exercise](0280-reader.md) is informative.*

Use the [passport rules](../tokens/0280.md#how-a-passport-works), [wallet profile](../tokens/0280.md#wallet-profile), [reporting rules](../tokens/0280.md#reporting-and-compatibility) and [admission and recovery checks](../tokens/0280.md#admission-lookup-and-portable-recovery) of BRC-280. This edition reuses the parts of v8 identified below. Its signature, fee and handover rules apply only to deployments that selected it at issue.

This edition covers one serialised General item in direct holder custody. Each holder controls its identity and spending keys. Issue directly to a first controller distinct from the issuer. Models, lots, managed custody, delegated changes, exceptional transfers and linked processes are outside this edition. The original processing requirements cannot be extended later.

## Edition selection

Substitute the literal URI for `U` in map keys. These constants allocate no production identifier.

| Constant | Exact value |
| --- | --- |
| Network | `test` |
| Record and signing domain `D` | `dpp-resale@3` |
| Processor `U` | `https://dpp.example/resale` |
| Requirement map `R` | `{U:{version:3,params:null}}` |
| Wallet protocol ID for statements | `[1,"dpp resale trial 3"]` |
| Product profile and level | `general@2`, item |

Verify the original deployment and its exact `req` before interpreting later passport records. Use trusted local rules for that URI, version and parameters. Never fetch or execute code on the authority of a URI. The deployment fixes the requirements for the asset. A later `ext`, missing signature, wallet setting or service response cannot change them. Version 3 selects this processing contract. The product profile remains `general@2`.

Before issue, verify the intended first controller, destination, product, funding outpoints and transaction against authenticated instructions. The signed transaction fixes the deployment outpoint.

## Origin and evidence

Independently authenticate the expected network, edition, product binding, `passportId`, `subject`, issuer and publisher. Verify each key's authority for its role, scope and time. Retain the evidence, its source and any validity or status information. Keys in a seller's file can verify signatures without establishing who had authority. Without independent evidence the origin is incomplete.

Before completing the first handover, the recipient MUST bind the signed issue to an independently authenticated deployment outpoint or a valid [issuer confirmation](#signatures) for that transaction. Check all supplied confirmations under [Matching detached evidence](#matching-detached-evidence). Keep delivery pending if the binding is missing. Retain the binding, authority evidence, exact rules, product artefacts, transactions and input sources independently of the original services. A later buyer can verify these without a new issuer confirmation, the original order or the payer's private terms. The holder also keeps its own review, acceptance, derivation details and evidence of any pending or exposed spends.

Use the [v8 asset and record identifiers](../tokens/0280.md#verifying-the-origin). Preserve the exact passport identifier even if its URL stops working. Search retained copies or compatible services by that identifier, deployment or subject. To claim that a passport will remain discoverable, demonstrate retrieval without the original site and provide a fallback if the marking fails. If no copy survives, the history remains unavailable.

Combine observations of the same asset and retain each source. Verify distinct deployments separately. Two authenticated origins for the same passport in the same issuer context leave the choice disputed. Withhold dependent acceptance, restoration and resale until resolved. Service rankings cannot settle the choice. Matching serials under unrelated issuers or an unsupported allegation alone cannot create a dispute.

### Matching the item

Matching markings are consistent with the history but can be copied. To claim a stronger match, state the method, enrolment authority, feature examined, evidence, time and limits. A tag response alone cannot establish enrolment or continued attachment. A verified inspection supports its specific claim at its observation time. Verify [independent claims](../tokens/0280.md#independent-claims-and-disclosure) separately. A transfer grants no automatic access to private files.

If the item cannot be examined, report the match as unknown. A mismatch or credible conflict such as two frames bearing the same exclusive identifiers blocks any purchase that depends on identifying the item. An item dispute is separate from an origin dispute. Neither a scan nor an inspection changes passport state.

If a label is lost, use an independent reference and check the item again. Reprinting the same locator requires no spend. A replacement tag needs independent evidence linking the previous and new identifiers, the item, the exact passport record, the observer's authority and the effective time. Keep conflicting claims visible. Do not edit signed product fields to replace a tag.

## Product and size limits

Use the [General item derivation, schema and digests](../tokens/0280.md#product-profiles). The decoded `profiles` strings in the [resale input](0280-resale-input.json) supply the same bytes, including final line breaks. Verify both digests. Use the manifest digest as `profileDigest`. Require non-empty `modelIdentifier` and `serialNumber` strings. Only these fields determine the subject. A missing serial cannot select a model.

Keep `protectedDigest` fixed. If there is no protected payload, use a fresh random 32-byte value in hex at issue. Public replay checks its form and continuity. A digest alone cannot establish that a document exists or is available.

The public product travels with the unit. A transfer adds a predecessor reference and a release names the hold. An issue must leave room for both kinds of later record.

Let `bytes(s)` count the UTF-8 bytes of a well-formed string. Apply both limits, inclusively.

| Value | Required size |
| --- | ---: |
| `bytes(passportId)` | 1 to 800 |
| `bytes(passportId) + bytes(subject) + bytes(publicJSON)` | At most 61,440 |

Count each string once, including percent encoding in the subject and escaping in canonical JSON. Exclude CBOR headers and transport escaping. Never shorten or normalise an identifier to fit. Writers and wallets MUST check both limits before approval or signing. Readers MUST check issue and each correction and require exact preservation otherwise. Exceeding either limit breaks the history at that record. The [65,535-byte push limit](../tokens/0280.md#transaction-layout) also applies.

## Records and authority

Apply [State and authority](../tokens/0280.md#state-and-authority) with these conditions. The first controller differs from the issuer. Only the issuer may correct the care note. A transfer needs a different controller and destination. Retirement requires the issuer and explicit holder approval to burn. Every successor spends the preceding unit. Each input requires its own spending authority.

An issuer cannot force the holder's spend. If the issuer disappears, an active item remains eligible for ordinary transfer subject to the [handover checks](#acceptance-and-handover). A holder can still release its own ordinary hold when permitted.

An open finding still needs its matching issuer reversal. A review hold still needs a separate issuer release, even if the last finding was reversed years ago. Either restriction can block resale permanently. No timeout, inspection, restoration, domain purchase or new publisher supplies the missing authority.

Use [v8 encoding, commitments and required body members](../tokens/0280.md#encoding-and-commitments) with this edition's constants. Require exact re-encoding. The envelope `E` is exactly `{body,actorSignature,publisherSignature}` on issue and `{body,actorSignature}` on every successor, including retirement. Reject missing, extra and null signatures. Keep the original publisher key in every signed body. Only successors carry `assetId`, `previous` and `previousDigest`. Match them to the deployment, immediate predecessor outpoint and its envelope digest. No custody, recovery or delegation fields are permitted.

Apply the [event rules](../tokens/0280.md#event-rules). Only release, reversal and correction can carry a single target reference. Require it for release and reversal. A correction may omit it to target the predecessor. Reject an empty care note after ECMAScript trimming. Only findings and reversals carry the specified `findingGrounds`.

### Signatures

Use [BRC-100](https://github.com/bsv-blockchain/BRCs/blob/862c1210a2bbaebc024cb8d733c8a5b1e0445d9c/wallet/0100.md) with the [statement protocol ID](#edition-selection), counterparty `anyone` and the framed bytes directly as `data`. Verify from the public wallet with the signer as counterparty and identical protocol and key ID. A reader can perform this public verification locally without connecting to the holder's wallet. Substitute bracketed text exactly, preserving the single ASCII space before each substitution.

| Statement and signer | Key ID | Data |
| --- | --- | --- |
| Actor on every record | `actor <requestId>` | `F(D+"/actor",C(body))` |
| Publisher on issue only | Exact `passportId` | `F(D+"/publisher",C(body),actorSignature)` |
| Issuer confirming a completed issue | `origin <requestId>` | `F(D+"/origin",C({network,passportId,issuer,requestId,recordId,recordDigest}))` |
| Resulting controller accepting issue or transfer | `accept <requestId>` | `F(D+"/recipient",H(C(review)),C(decision))` |
| Controller confirming present control privately | `current <challenge>` | `F(D+"/current",C(current))` |

Use DER hex for off-chain signatures. The issuer confirmation binds the completed issue and its envelope digest. No successor carries publisher approval.

## Transactions and fees

Apply [Transaction layout](../tokens/0280.md#transaction-layout) with this edition's constants and envelope. Use the following rules for input evidence, destination checks and change in place of the v8 requirements. The [public fee check](#public-fee-check) replaces v8 fee reconstruction.

1. Require canonical serialisation and reject reused inputs. Resolve the passport input from the immediate predecessor. Resolve each funding input by exact outpoint against its parent transaction or independently authenticated evidence of its value and full locking script. Verify every spend against its source. A new payer may fund any change.
2. A public reader matches the live P2PKH suffix to the signed destination without requiring the original wallet instructions. Wallets check [control of the destination](#recovering-the-spending-destination) separately.
3. In addition to output zero, permit only an optional positive ordinary P2PKH output at index one.

### Public fee check

Compute `paid = sum(resolved input values) - sum(actual output values)` in satoshis using exact integers. Include the preceding carrier on every successor, including retirement. Count all outputs. The input total cannot exceed 2,100,000,000,000,000. Require `0 <= paid <= body.feeLimitSatoshis`. There is no minimum market price for replay. Relay and settlement remain separate.

For example, a one-satoshi carrier and a 1,000-satoshi funding input pay a fee of 3 satoshis when the successor carries 1 and change is 997. A signed cap of 3 permits this fee. A cap of 2 fails.

Readers, wallets and admitting services MUST NOT condition verification, admission, restoration, credit or a later transfer on a former payer's rate, quote, draft size, approval log, private change instructions or local cap. Never reprice an old transaction. The public record binds the controller and exact destination. Input signatures bind all outputs. A private audit of ownership of change or approval of the negotiated price has its own result.

### What the funding wallet checks now

Before signing, the funding wallet MUST authenticate the caller and payer's authority, resolve selected inputs, obtain current pricing terms, calculate the actual fee and enforce its own limit and the signed cap. For size-based terms use the serialised draft with a safe allowance for each unlock and check the signed size when available. Verify the exact change amount and destination against independent wallet instructions, including deliberate omission of change. Never treat a well-formed output or unused headroom under the cap as consent.

Obtain approval for the ordered transaction, funding, change and deadline. Recheck before releasing each signature and verify the completed bytes before submission. Refuse missing authority, an unacceptable price, unexpected change or an expired proposal. A material change requires a new review and fresh approvals. Keep commercial terms private.

## Acceptance and handover

Use the [v8 review and decision structures](../tokens/0280.md#signatures-and-consent) with the signatures above. Every issue and transfer needs private acceptance by the resulting controller **before any input signature is released**. Prepare the actor statement and, for issue, the publisher's signature first. Both parties check support for receipt and the next intended action. The recipient checks the origin, history, parties, restrictions, exact proposal and its own destination. Explain which fields and keys will be public and how reusing a key can link holdings.

Require `timestamp <= decisionAt < expiresAt`. At acceptance and at every input signature release require `timestamp <= now < expiresAt` and check that each decision relied upon has already occurred. Keep `{decision,signature}` and the exact review privately. Rebuild the review from the completed transaction and match it before credit. A timestamp alone cannot establish when a spend occurred. Never compare a completed acquisition's deadline to today's clock.

### Matching detached evidence

An issuer confirmation identifies a completed issue. An acceptance identifies an exact review before the final transaction ID exists. The following checks apply to every supplied proof of either kind, including optional copies. They introduce no new signed fields or transport format.

**Identify the target.** Match the purpose, network, edition, deployment, record ID and envelope digest. For a confirmation use the issuer, passport and request in the issue. For an acceptance use the resulting controller and `reviewDigest = h(C(review))` for the acquisition. Before the transaction is signed, identify the proposed acquisition by the authenticated proposal, funding context and exact review. Once signed, reconstruct the review from the completed transaction before binding it to its outpoint.

**Establish the association by either of two methods.**

- A signature verifies for the expected signer and exact [statement](#signatures). For an exact `{decision,signature}` pair verify the supplied decision even if one of its fields may be wrong. Unsigned additions do not acquire that association.
- A protected record of the original exchange authenticates the target and the exact proof bytes or their digest. This can associate even malformed bytes. Accept such a record only from a party that sent or received the proof in that exchange, or an independently authorised record keeper for that party, purpose and exchange.

**Check every associated proof.** Require the correct structure, signature and all applicable decision, time and evidence checks. A valid signature cannot make a late acceptance timely. Treat identical copies as one proof and preserve their sources. Check distinct copies separately. A valid proof cannot conceal a failed associated proof.

A file name, request ID, archive position, sender's label or authenticated transport alone cannot establish an association. A later assertion by a former participant grants no new power.

**Report a mismatched copy.** If the digest of a purported copy differs from the digest retained for that target, report the mismatch. The expected proof remains unavailable until recovered. The mismatch alone cannot establish a failed decision. Assess any independently verifiable proof separately.

| Evidence available | Issuer confirmation | Private acceptance |
| --- | --- | --- |
| Valid associated proof, with no associated failure | Satisfies the completed issue binding. Independent authority evidence is still required. | Verifies this acquisition only. |
| No associated proof | Use the independently authenticated deployment outpoint if available. Otherwise report public history `incomplete` before issue. | Report `undisclosed`. Withhold any operation requiring that decision. |
| Associated proof fails | Report `broken` before issue for this evidence set, even with a separate outpoint binding. | Report `invalid` at this acquisition and consent `broken`. Public replay continues independently. |

Keep unassociated attachments separate. They cannot displace a verified proof or authorise a decision. Preserve failures of associated proofs and unresolved conflicts across retries and restoration. Withhold dependent actions until resolved. Never discard a known failure and retry as if the proof were missing. An evidence failure alone cannot impose a hold or change the signed state.

For example, a seller sends the two bytes `{}` labelled as B's acceptance. The label alone establishes nothing about B's decision. If the original protected exchange record authenticates those bytes for B's review, the associated proof fails. If it instead authenticates `[]` for that review, report a bad copy. B's original proof is still missing.

### Whose receipt is required

The holder's acquisition is the latest issue or transfer into the current controller's custody. Updates move the live outpoint but leave that acquisition unchanged. A returning buyer cannot reuse an earlier receipt. A request ID alone grants no authority.

| Decision | Required evidence |
| --- | --- |
| Public verification | No private receipt. Report undisclosed decisions. |
| Issue or transfer | The issuing or spending wallet verifies the new recipient's timely decision before the spend. The recipient keeps it and checks it against the completed transaction before credit. |
| Further spend, including update or retirement | Verify the holder's own acquisition or [confirm present control](#confirming-present-control) for the current output. A new buyer always supplies its own fresh acceptance. |
| Full consent history | Check every required acquisition decision. No party is obliged to forward a private receipt. |

Report consent for the verified public prefix. Use `verified` for a non-empty prefix where every required decision verifies, `incomplete` for an empty prefix or missing decisions, and `broken` at the first failed associated decision even if an earlier decision is missing. Keep earlier gaps visible.

Check the particular decision required for each operation. The aggregate consent result alone cannot establish eligibility. A known failed associated decision blocks dependent credit, restoration and spending even if that receipt could otherwise have remained private.

### Recovering the spending destination

A new wallet must be able to reconstruct the [BRC-207 remittance](https://github.com/bsv-blockchain/BRCs/blob/862c1210a2bbaebc024cb8d733c8a5b1e0445d9c/wallet/0207.md#namespace-and-counterparty-derivation) for every live output from the signed branch. Use the first 32 characters of the output record's 64-character `nonce` as `derivationPrefix` and the last 32 as `derivationSuffix`. These are literal lower-case text strings. Apply BRC-207's UTF-8 hex encoding to those strings. Never use decoded nonce bytes in place of the strings.

| Output | Asset selector | `senderIdentityKey` |
| --- | --- | --- |
| Issue | `ISSUE`, including after the deployment ID is known | Issuer |
| Transfer | Actual `assetId` | Preceding controller |
| Update | Actual `assetId` | Continuing controller, even when the issuer signs the event |

Use the resulting controller as recipient. Check the exact P2PKH suffix against the wallet's protected derivation and retain the tuple under BRC-207. A public reader can recover the parameters. Only the wallet can establish its own key control. A mismatched destination, missing key or unavailable signing path stops custody. Never request a secret or a trial spend to prove control.

### Confirming present control

A missing decision can mean a lost receipt or an unsolicited transfer. Never infer consent or credit on discovery or import. Keep the output pending unless the holder initiates a separate review.

1. Require a completed acquisition with an unavailable receipt. Verify the public history, binding, controller, restrictions, admission, current unspent output and settlement policy. Reconcile pending actions and [later spends](#public-history-and-later-spends). Refuse a disputed origin, item or spend, a failed associated receipt, known refusal, known absence of consent or an unresolved delivery. This path cannot complete a failed purchase.
2. Verify the protected spending path and the controller's identity authority separately. These can share one root. A watch-only record, public key, old approval or inventory row alone is insufficient.
3. Show the item, acquisition, current output, restrictions, missing evidence and consequences. Let the holder leave the output pending.
4. For an explicit approval, the wallet generates a fresh single-use 32-byte `challenge` in hex. Sign [the private statement](#signatures) `current = {network,assetId,acquisition,acquisitionDigest,recordId,recordDigest,controller,destinationScript,challenge,confirmedAt}`. Use the acquisition's record ID and envelope digest, the current record's ID, digest, controller and destination, and the actual UTC decision time. Bind the challenge to this wallet, review and current observation. Reject reuse, a changed state or an expired review. Recheck current evidence and both roles before recording the decision.
5. Record the current output locally at most once, with restrictions intact. Label the basis **present control confirmed** and the old acceptance **unknown**. Keep this decision private. It creates no transaction, historical credit acknowledgement, access right or spending permission. A later spend still requires fresh authority, funding, current checks and any new recipient's acceptance.

This decision covers that exact output only. If it changes, verify the original acquisition receipt or repeat the present check for the new output. A new acquisition always needs fresh acceptance before spending to the buyer. Loss of the local confirmation permits another review. Contradictory evidence discovered later stops dependent action pending resolution. Only recovery and verification of the original acceptance can close its historical gap.

### Wallet safeguards

Apply [wallet processing](../tokens/0280.md#wallet-processing) with this edition's requirements, destination derivation, funding and consent checks. Verify continued control on updates. Bind each review to the edition and authenticated origin, using the issue and funding context until the deployment is known. Reserve and recheck inputs before signature release. Release only unused reservations free of other claims. Keep delivery and exposure records. Refuse operations the wallet cannot protect.

After delivery check historical admission of consumed inputs and current admission, availability and custody of the received unit separately. A spent predecessor need not remain available. Distinguish pending or restricted inventory from available credit.

## Public history and later spends

Apply the [reporting rules](../tokens/0280.md#reporting-and-compatibility) to each branch. The verified prefix ends before the first gap or failure. An empty history is incomplete. A proven contradiction takes precedence over an earlier gap for the overall result but cannot extend the prefix. Preserve both diagnostics. Report origin selection, item match, consent, restrictions, custody, admission, settlement and current spendability separately.

Assess spend evidence separately from the verified passport prefix. Even when passport replay stops early, preserve later inputs that name an output and check them against the available sources. Record the source, network, referenced outpoint, spending transaction and input position. Combine evidence across copies. A shorter archive cannot restore spent credit.

| Observation | Consequence |
| --- | --- |
| A transaction names the output, but evidence needed to check the spend is missing | Report the reference as unresolved. Retain it for reconciliation. A bare reference proves no consumption. |
| The inputs and spend signatures check against the sources | Report consumption within that branch even if the passport rules reject the successor. This alone establishes neither settlement nor the absence of a competing spend. |
| A transaction is proved incapable of spending that output | Record the failure. That attempt alone cannot consume the output or prove that it is still available. |

Before credit, restoration or spending, reconcile outstanding signatures, competing spends and unresolved references supported by a valid signature for the affected input or an authenticated spend observation under the accepted evidence policy. Obtain fresh admission and availability evidence. An unsupported claim grants no veto. Missing evidence grants no permission.
