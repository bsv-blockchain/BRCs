# Finding a bicycle passport in 2040

*BRC-280 reader exercise · General item `dpp-resale@3` · Draft · Offline*

Can a buyer authenticate the passport, match it to the bicycle and establish whether the seller can transfer it today? Record a separate answer to each question. Use the [optional resale edition](../tokens/0280.md#optional-resale-edition), [General item rules](0280-general-item.md) and [signed input](0280-resale-input.json). Save your conclusions before consulting the worked bicycle example or the expected results.

No network, signing keys or wallet operations are needed. All product and authority data is synthetic. Work from local copies. Treat the example URLs as identifiers. The files contain no live provider answers, proof of physical attachment or private acceptance records.

## First pass

The buyer has a bicycle marked `CITY-01` and `RECOVER-03`. The label reads `https://passports.example/bikes/restore-03`. The original website no longer works.

1. A seller has supplied the whole input file. You have no independently trusted issuer or publisher key. Which observations can you verify? Which claims must wait?
2. Now assume an independent source has authenticated exactly the four values under `trust` for the test network and the specified edition. Use the same transaction bytes. Determine the deployment, records, restrictions and final controller key. Record which decisions still depend on evidence outside the file.
3. Match the label and the observed identifiers to the signed history. Describe what the buyer could honestly be told about this frame, today's seller and the ability to transfer the unit now.

## Change one fact at a time

Start each row from the authenticated case and change only the evidence described. Keep the original transaction bytes. The observations are hypothetical. Do not invent another transaction or assume an inspection certificate exists.

| Case | New evidence |
| --- | --- |
| A | Two independent services return byte-identical transactions for the same asset. |
| B | A second frame in the shop has the same label and serial. Neither frame has an independent physical inspection. |
| C | A different issuer uses the same model and serial strings for a different product range. |
| D | Two authenticated deployments claim the same passport in the same issuer context. No authorised replacement link is available. |
| E | The original label is unreadable. The frame marks and an independently retained deployment reference survive. |
| F | A new tag has been fitted. Its key responds to a fresh challenge. Its enrolment and attachment to this frame are undocumented. |
| G | An inspection linked a particular frame to the fifth record. There is no evidence of continued attachment today. |
| H | The seller supplies only the first five records. A second source supplies the complete history. |
| I | An unrelated person alleges duplication but supplies no evidence. |

For each row record the candidate assets, issuer and origin result, observed item match, what remains unknown, any affected action and the evidence that could change the conclusion. Identify any rule that could lead two reasonable implementations to different decisions.

## Compare results

1. Replay the [evidence cases](#evidence-cases) separately. Keep the presented bytes identical when varying whether the original exchange authenticates them. Record the public history, verified prefix, private consent result, later spends and any mismatched copies.
2. Apply the [size cases](#size-cases) to unsigned values. Record the UTF-8 counts and whether the proposed values fit.
3. Compare with the [expected results](0280-resale-results.json) and [worked bicycle example](#worked-bicycle-example). Compare decisions before diagnostic wording. Keep physical observations and wallet decisions separate from conclusions supported by the public archive.

This exercise concerns only version 3 of the resale requirement. It uses the `general@2` product profile. Existing deployments retain their original processing contracts. The files contain no evidence of migration or replacement.

For each disagreement, capture the case, first affected record, evidence used, actual result, expected result and relevant paragraph. Identify the implementation and version, any shared validation code and any policy choices. Separate a missing input or unsupported operation from a different interpretation of the same evidence. Omit private keys, receipts and personal data.

## Reproducing the example

This exercise is informative. Only the two [pinned product artefacts](0280-general-item.md#product-and-size-limits) inside the input supply normative profile bytes. The container and results prescribe no transport format.

| File | SHA-256 of file bytes |
| --- | --- |
| [Synthetic input](0280-resale-input.json) | `9ec8afbe4b665f60a8973f35f874f81cbdb1c8cd617981ff75693ca59f382255` |
| [Expected results](0280-resale-results.json) | `fbe5f1aab7eda581c3ed7e49e927fea414d133ab72b2ef8abd364fd45ec3f1f5` |

1. Check the profile bytes. For the authenticated part of this exercise alone, treat the exact four values in `trust` as independently supplied. Validate the completed issue using `history.confirmation`. Never accept an untrusted packet's trust assertions on its own authority.
2. Read `history.transactions` in order. Index `history.parents` by display transaction ID, verify each entry against its bytes and resolve each input at its actual output index. Earlier accepted transactions can also provide sources. The synthetic funding parents have no network ancestry.
3. Compare the asset, record IDs, operations, derived status, ordered outstanding holds and findings, actual fees and limits. Compute `bodyDigest = h(C(body))`, `recordDigest = h(C(E))` and `reviewDigest = h(C(review))`. Compare `protocolName` with the BRC-207 protocol name for that output. It is distinct from the statement signing protocol.
4. Compare each record's byte counts under [Size limits](0280-general-item.md#product-and-size-limits). `identifier`, `subject` and `product` count the three strings in order. `total` is their sum.

The sample uses a random `protectedDigest` with no underlying document. It contains no private acceptance, signing secret, pricing table or live view. `undisclosed` identifies each unavailable acquisition decision and `not-required` identifies an update. The files cannot establish whether a receipt was lost or what the holder later decided in private.

### Evidence cases

Start each row from the original input. A **pin** means an independently authenticated deployment outpoint. A **retained link** means a protected record of the original exchange authenticates the stated target and exact proof bytes as described in [Matching detached evidence](0280-general-item.md#matching-detached-evidence). These are explicit assumptions for each case, never trusted fields in the packet. Use `00` for one raw zero byte and `{}` for the two UTF-8 bytes of an empty JSON object. B acquired the passport at record two.

| Case | Change to the evidence |
| --- | --- |
| `noConfirmation` | Remove the issuer confirmation. |
| `missingParent` | Remove the last transaction's funding parent. Record the reference to output zero of transaction five under `possibleSpend`. The source is the one-based position of the spending transaction and the input index is zero-based. |
| `changedReturn` | Reduce the last change output by one satoshi without signing again. |
| `wrongParent` | Substitute the issue transaction for that last funding parent under the original parent key. |
| `looseOnly` | Replace the confirmation with `00`. No retained link. |
| `looseWithPin` | Replace the confirmation with `00` and supply a pin. No retained link. |
| `boundWithPin` | Replace the confirmation with `00`. Supply a pin and a retained link for `00` as this issue's confirmation. |
| `boundWithValidCopy` | Keep the original valid confirmation. Also supply a pin and a retained link for the additional confirmation `00`, and present those bytes. |
| `looseReceipt` | Supply `{}` labelled as B's acceptance. No retained link. |
| `boundReceipt` | Supply `{}` with a retained link for these exact bytes and B's acquisition and review. |
| `otherReview` | Supply `{}`. Use a retained link for B's acquisition and these bytes, substituting the first record's review digest for B's. |
| `differentBytes` | Supply `{}` as B's copy. The retained link for B's review authenticates the different bytes `[]`. |

Compare the public result, verified prefix length and consent result. The answer file illustrates an unresolved spend in `missingParent`. For each case, also record the [later spends](0280-general-item.md#public-history-and-later-spends) and [copy mismatches](0280-general-item.md#matching-detached-evidence) supported by the supplied evidence, even where the answer file omits them. Diagnostic strings are illustrative. Keep each scenario separate. Omitting a previously associated failure is never a recovery procedure.

### Size cases

These are unsigned checks of prospective values. Do not modify or reinterpret a signed record. Start each pair from the stated product.

| Cases | First value | Second value |
| --- | --- | --- |
| `issueLimit`, `issueOver` | Append 60,990 ASCII `A` characters to the issue product's `name`. | Append one more `A`. |
| `correctionLimit`, `correctionOver` | Assume 60,987 extra `A` characters in the name from issue onwards. Apply record four's care correction to record three's product. | Use the same predecessor and add `!` at the end of the corrected care note. |
| `identifierLimit`, `identifierOver` | Use the original issue product with 400 copies of U+00E9 as the prospective `passportId`. | Append one ASCII `A` to that identifier. |

The first member of each pair fits. The second exceeds its applicable limit by one byte. `fits` describes only the size check. For this layout a conservative upper bound on a pushed record is 63,194 bytes. Allowing for the issue fields, both signatures and all successor fields together leaves 2,341 bytes below the push limit. The bound adds no extra record type or acceptance condition.

## Worked bicycle example

Without independent evidence of the original roles, the seller's file lets a buyer check signatures against the supplied keys. Origin remains incomplete before issue. With the stipulated trust evidence and the issuer confirmation, all six records verify. A receives the unit and transfers it to B. B's hold survives the issuer's care correction. In 2040 B releases that hold and transfers the same unit to C without another issuer or publisher signature.

The identifier and frame markings match. A copy could match too. C is the last recorded controller. None of the three private acceptances is included. The archive alone cannot establish that today's seller controls the output, that it is available or that the transfer settled. Withhold credit and another sale until the required checks pass.

| Case | Effect on the buyer's decision |
| --- | --- |
| A | Keep both sources for one asset. Agreement cannot establish current availability. |
| B | The frame is disputed. Withhold identification, dependent purchase and confirmation of present control. |
| C | Separate the issuer contexts. Reused markings alone establish no competing origin. |
| D | Verify both histories separately. Withhold origin selection, dependent actions and confirmation of present control until the dispute is resolved. |
| E | Recover the history by reference and check the item again. Reprinting the same locator needs no spend. |
| F | The response can show control of the tag key. Verify enrolment and attachment before relying on it for this frame. |
| G | Verify the inspection and its scope at record five. Current attachment and access to private files still need separate evidence. |
| H | Record six spends the output at five. The shorter copy cannot restore it. |
| I | An unsupported allegation grants no veto and creates no finding. |
