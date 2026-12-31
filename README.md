<div align="center">

# BRC

**Technical proposals for the BSV Blockchain.**

A repository for submitting, discussing, sharing, and indexing technical proposals for the BSV Blockchain.<br/>
Data models, user interfaces, script templates, encoding formats, communication protocols, and constructive critique of existing industry practice are all welcome.

<br/>

<a href="https://github.com/bsv-blockchain/BRCs/blob/master/LICENSE"><img src="https://img.shields.io/github/license/bsv-blockchain/BRCs?style=flat-square&color=blue" alt="Apache License 2.0"></a>

<br/>

<table align="center" border="0">
  <tr>
    <td align="right">
       <code>CI / CD</code> &nbsp;&nbsp;
    </td>
    <td align="left">
       <a href="https://github.com/bsv-blockchain/BRCs/actions/workflows/sync-readme.yml"><img src="https://img.shields.io/github/actions/workflow/status/bsv-blockchain/BRCs/sync-readme.yml?branch=master&label=map%20sync&logo=github&style=flat-square" alt="Short-link sync"></a>
       <a href="https://github.com/bsv-blockchain/BRCs/commits/master"><img src="https://img.shields.io/github/last-commit/bsv-blockchain/BRCs?style=flat-square&logo=git&logoColor=white&label=last%20update" alt="Last commit"></a>
    </td>
    <td align="right">
       &nbsp;&nbsp;&nbsp;&nbsp; <code>Quality</code> &nbsp;&nbsp;
    </td>
    <td align="left">
       <a href="https://github.com/bsv-blockchain/BRCs/actions/workflows/check-brc-redirect-map.yml"><img src="https://img.shields.io/github/actions/workflow/status/bsv-blockchain/BRCs/check-brc-redirect-map.yml?branch=master&label=map%20check&logo=github&style=flat-square" alt="Short-link map check"></a>
    </td>
  </tr>
  <tr>
    <td align="right">
       <code>Community</code> &nbsp;&nbsp;
    </td>
    <td align="left" colspan="3">
       <a href="https://github.com/bsv-blockchain/BRCs/graphs/contributors"><img src="https://img.shields.io/github/contributors/bsv-blockchain/BRCs?style=flat-square&color=orange" alt="Contributors"></a>
       <a href="https://github.com/bsv-blockchain/BRCs/discussions"><img src="https://img.shields.io/github/discussions/bsv-blockchain/BRCs?style=flat-square" alt="Discussions"></a>
    </td>
  </tr>
</table>

</div>

<br/>
<br/>

<div align="center">

### <code>Project Navigation</code>

</div>

<table align="center">
  <tr>
    <td align="center" width="33%">
       ⚡&nbsp;<a href="#-quick-start"><code>Quick&nbsp;Start</code></a>
    </td>
    <td align="center" width="33%">
       ✨&nbsp;<a href="#-features"><code>Features</code></a>
    </td>
    <td align="center" width="33%">
       🧭&nbsp;<a href="#-how-it-works"><code>How&nbsp;It&nbsp;Works</code></a>
    </td>
  </tr>
  <tr>
    <td align="center">
       📚&nbsp;<a href="#-documentation"><code>Documentation</code></a>
    </td>
    <td align="center">
       📌&nbsp;<a href="#-current-implementation-map"><code>Implementation&nbsp;Map</code></a>
    </td>
    <td align="center">
       🧪&nbsp;<a href="#-examples"><code>Examples</code></a>
    </td>
  </tr>
  <tr>
    <td align="center">
       🧰&nbsp;<a href="#-development"><code>Development</code></a>
    </td>
    <td align="center">
       🤝&nbsp;<a href="#-contributing"><code>Contributing</code></a>
    </td>
    <td align="center">
       📜&nbsp;<a href="#-standards"><code>Standards</code></a>
    </td>
  </tr>
  <tr>
    <td align="center" colspan="3">
       📝&nbsp;<a href="#-license"><code>License</code></a>
    </td>
  </tr>
</table>

<br/>
<br/>

**This repository is for builders who write proposals and for implementers who follow them. The standards are vendor-neutral. The goal is to provide a platform for sharing ideas without any bureaucratic overhead. Use the directory README files and in-spec status notes to determine which documents currently define interoperable behavior in a given area. Where a newer BRC narrows, extends, or authoritatively re-specifies behavior, implementers should follow the newer normative document rather than inferring precedence from chronology alone. The full index is [below](#-standards). Read more about areas of interest on [OpenStandards.cash](https://openstandards.cash).**

<br/>

## ⚡ Quick Start

Contributions from all builders are welcome and encouraged.

To propose a new BRC, fork the repo and create a new markdown file using [EXAMPLE.md](./EXAMPLE.md) as the template. The common structure, outlined in [How It Works](#-how-it-works), is a guideline to aid you rather than a strict requirement. Once your proposal is ready to share, submit a pull request so that others can review and discuss it.

To participate in discussions about existing proposals, simply open an [issue](https://github.com/bsv-blockchain/BRCs/issues) and link back to the BRC file in question.

For protocol, basket and certificate descriptions in wallet registries, see the [registry submission and maintenance guide](./REGISTRY_SUBMISSIONS.md). Start with the BRC process, then request inclusion from the desired operator. Registry metadata is optional and is not permission to use a protocol.

<br/>

## ✨ Features

Proposals in this repository may cover:

- Data models
- User interfaces
- Script templates
- Encoding formats
- Communication protocols
- Constructive critique of existing industry practice

The BRCs repository is organized into directories, each representing a different category of proposal. Categories may include, but are not limited to:

- Transaction Templates
- Bitcoin Script Templates
- Communication Protocols

Each category index is linked from [Documentation](#-documentation).

<br/>

## 🧭 How It Works

This repository contains both active interoperability specifications and historical design context.

Use the directory README files and in-spec status notes to determine which documents currently define interoperable behavior in a given area. Where a newer BRC narrows, extends, or authoritatively re-specifies behavior, implementers should follow the newer normative document rather than inferring precedence from chronology alone.

Each proposal should be written as a markdown file and should loosely adhere to the following:

- **Title:** A descriptive title for the standard being defined.
- **Author(s):** Who wrote the standard and where did it come from? How can they be reached?
- **Abstract:** A brief description of the proposed standard or template.
- **Motivation:** The reasoning behind the proposal and why it is needed.
- **Specification:** A detailed technical specification of the proposal.
- **Implementations:** Information on how the proposal has been or can be implemented.
- **References:** Any relevant literature or external resources related to the proposal.

**Note** that additional relevant content, identifiers or other information may be added to the document. Documents that already existed before the repository may not follow these requirements.

Things that help depict and understand the document, such as media, may also be added in a media subdirectory where appropriate.

<br/>

## 📚 Documentation

Category directories, and what each one says it contains:

| Directory | Scope |
| --- | --- |
| [Apps](./apps/README.md) | Schemas, templates, and conventions related to BSV app development. |
| [Wallet](./wallet/README.md) | Standards for controlling, interfacing with and extending Bitcoin wallets. |
| [Transactions](./transactions/README.md) | Standards for representing and conveying data associated with Bitcoin transactions, and templates for specific types of transactions. |
| [Scripts](./scripts/README.md) | Standards for representing and conveying scripts written in the Bitcoin Scripting Language, pseudo-opcodes, and templates for specific types of scripts. |
| [Payments](./payments/README.md) | Standards relating to protocols for exchanging payments in various contexts. |
| [Overlay networks](./overlays/README.md) | Standards for creating and interacting with overlay networks generally, and protocols for specific overlay networks. |
| [Peer-to-peer](./peer-to-peer/README.md) | Standards relating to protocols that facilitate the peer-to-peer exchange of messages, methods for establishing communications channels, and methods for authenticating peers. |
| [Tokens](./tokens/README.md) | Standards for defining and interacting with various forms of Bitcoin tokens. |
| [Key derivation](./key-derivation/README.md) | Standards related to various methods of deriving child cryptographic keys from parent keys. |
| [Outpoints](./outpoints/README.md) | Standards for representing, synchronizing, and storing Bitcoin transaction outpoints. |
| [State machines](./state-machines/README.md) | Standards for methods of implementing state machines and event chains scalably on the Bitcoin network. |
| [Opinions](./opinions/README.md) | Opinions that do not necessarily constitute a specific technical standard or protocol specification, but which still warrant inclusion and further discussion. |
| [sCrypt](./sCrypt/README.md) | Programs written in the sCrypt programming language. Nothing here yet. |

[SUMMARY.md](./SUMMARY.md) is the chapter list of the same proposals. The worked template is [EXAMPLE.md](./EXAMPLE.md). Registry listings are described in [REGISTRY_SUBMISSIONS.md](./REGISTRY_SUBMISSIONS.md). Read more about areas of interest on [OpenStandards.cash](https://openstandards.cash).

<br/>

## 📌 Current implementation map

The standards in this repository are vendor-neutral. Current BSV Association reference implementations include:

- `@bsv/sdk` for TypeScript SDK primitives, transactions, identities, overlays, storage, and the BRC-100 `WalletClient` interface.
- `@bsv/wallet-toolbox` for BRC-100 wallet storage, services, signing, monitoring, and wallet implementation tooling.
- BSV Desktop and BSV Browser as BSV Association reference wallet/browser applications for the BRC-100 interface.
- Overlay service implementations in [`bsv-blockchain/ts-stack`](https://github.com/bsv-blockchain/ts-stack/tree/main/packages/overlays), including the `overlay` and `overlay-express` packages, and related overlay example repositories.

Vendor distributions can implement the same standards with their own branding and hosted service defaults. Examples include Babbage's Metanet Desktop / Metanet Explorer as well as the Hodos Browser built by Matt Archbold.

<br/>

## 🧪 Examples

Refer to the [Banana-Powered Bitcoin Wallet Control Protocol](./EXAMPLE.md) for a fun example template you can copy when proposing your own standards. It walks through a title, authors, abstract, motivation, specification, implementations, and references.

Documents that already existed before the repository may not follow these requirements. Media that helps depict and understand a document may live in a media subdirectory where appropriate.

<br/>

## 🧰 Development

Pull requests, and pushes to `master`, run the short-link map check from [check-brc-redirect-map.yml](./.github/workflows/check-brc-redirect-map.yml):

```bash
python3 scripts/brc_redirect_map.py check
```

The check reads every numbered `NNNN.md` file and the index rows in this README. When a number has both a file and a row, the row's path has to match the file. Numbers that appear only in the README, such as [BRC-0](./EXAMPLE.md), are taken from those rows.

Keep each index row in [Standards](#-standards) on its own line, in the form `number | [title](./path.md)`. A push to `master` also runs [sync-readme.yml](./.github/workflows/sync-readme.yml), which publishes that map.

<br/>

## 🤝 Contributing

Contributions from all builders are welcome and encouraged. To propose a new BRC, fork the repo and create a new markdown file using [EXAMPLE.md](./EXAMPLE.md) as the template. The common structure outlined in [How It Works](#-how-it-works) is a guideline to aid you rather than a strict requirement. Once your proposal is ready to share, submit a pull request so that others can review and discuss it.

To participate in discussions about existing proposals, simply open an [issue](https://github.com/bsv-blockchain/BRCs/issues) and link back to the BRC file in question.

For protocol, basket and certificate descriptions in wallet registries, see the [registry submission and maintenance guide](./REGISTRY_SUBMISSIONS.md). Start with the BRC process, then request inclusion from the desired operator. Registry metadata is optional and is not permission to use a protocol.

### Iterative improvement

We believe in encouraging discussion and iterative improvement of proposals, resulting in incremental improvement within the bounds of the Bitcoin protocol. We welcome suggestions for improvement and are committed to working with contributors to improve proposals and ensure that they align with our guidelines.

**Note** that substantial revisions to standards (beyond fixing typos, adding context or wording) should go into a new standard that extends or revises the old one, so as not to disrupt existing implementations.

We look forward to your contributions and helping to create a world where transactions are seamlessly formed, and applications interact with each other with ease.

<br/>

## 📜 Standards

BRC | Standard
-----|------------------
0    | [Banana-Powered Bitcoin Wallet Control Protocol](./EXAMPLE.md)
1    | [Transaction Creation](./wallet/0001.md)
2    | [Data Encryption and Decryption](./wallet/0002.md)
3    | [Digital Signature Creation and Verification](./wallet/0003.md)
4    | [Input Redemption](./wallet/0004.md)
5    | [HTTP Wallet Communications Substrate](./wallet/0005.md)
6    | [XDM Wallet Communications Substrate](./wallet/0006.md)
7    | [Window Wallet Communication Substrate](./wallet/0007.md)
8    | [Everett-style Transaction Envelopes](./transactions/0008.md)
9    | [Simplified Payment Verification](./transactions/0009.md)
10   | [Merkle proof standardised format](./transactions/0010.md)
11   | [TSC Proof Format with Heights](./transactions/0011.md)
12   | [Raw Transaction Format](./transactions/0012.md)
13   | [TXO Transaction Object Format](./transactions/0013.md)
14   | [Bitcoin Script Binary, Hex and ASM Formats](./scripts/0014.md)
15   | [Bitcoin Script Assembly Language](./scripts/0015.md)
16   | [Pay to Public Key Hash](./scripts/0016.md)
17   | [Pay to R Puzzle Hash](./scripts/0017.md)
18   | [Pay to False Return](./scripts/0018.md)
19   | [Pay to True Return](./scripts/0019.md)
20   | [There is no BRC-20](./tokens/0020.md)
21   | [Push TX](./scripts/0021.md)
22   | [Overlay Network Data Synchronization](./overlays/0022.md)
23   | [Confederacy Host Interconnect Protocol (CHIP)](./overlays/0023.md)
24   | [Overlay Network Lookup Services](./overlays/0024.md)
25   | [Confederacy Lookup Availability Protocol (CLAP)](./overlays/0025.md)
26   | [Universal Hash Resolution Protocol](./overlays/0026.md)
27   | [Direct Payment Protocol (DPP)](./payments/0027.md)
28   | [Paymail Payment Destinations](./payments/0028.md)
29   | [Simple Authenticated BSV P2PKH Payment Protocol](./payments/0029.md)
30   | [Transaction Extended Format (EF)](./transactions/0030.md)
31   | [Authrite Mutual Authentication](./peer-to-peer/0031.md)
32   | [BIP32 Key Derivation Scheme](./key-derivation/0032.md)
33   | [PeerServ Message Relay Interface](./peer-to-peer/0033.md)
34   | [PeerServ Host Interconnect Protocol](./peer-to-peer/0034.md)
35   | [Layered Key-Value Store for Wallets and Overlay Services](./overlays/0035.md)
36   | [Format for Bitcoin Outpoints](./outpoints/0036.md)
37   | [Basket and Custom Instructions Extension for Bitcoin Outpoints](./outpoints/0037.md)
38   | [User Wallet Data Format](./outpoints/0038.md)
39   | [User Wallet Data Format Encryption Extension](./outpoints/0039.md)
40   | [User Wallet Data Synchronization](./outpoints/0040.md)
41   | [PacketPay HTTP Payment Mechanism](./payments/0041.md)
42   | [BSV Key Derivation Scheme (BKDS)](./key-derivation/0042.md)
43   | [Security Levels, Protocol IDs, Key IDs and Counterparties](./key-derivation/0043.md)
44   | [Admin-reserved and Prohibited Key Derivation Protocols](./key-derivation/0044.md)
45   | [Definition of UTXOs as Bitcoin Tokens](./tokens/0045.md)
46   | [Wallet Transaction Output Tracking (Output Baskets)](./wallet/0046.md)
47   | [Bare Multi-Signature](./scripts/0047.md)
48   | [Pay to Push Drop](./scripts/0048.md)
49   | [Users should never see an address](./opinions/0049.md)
50   | [Submitting Received Payments to a Wallet](./wallet/0050.md)
51   | [List of user experiences](./opinions/0051.md)
52   | [Identity Certificates](./peer-to-peer/0052.md)
53   | [Certificate Creation and Revelation](./wallet/0053.md)
54   | [Hybrid Payment Mode for DPP](./payments/0054.md)
55   | [HTTPS Transport Mechanism for DPP](./payments/0055.md)
56   | [Unified Abstract Wallet-to-Application Messaging Layer](./wallet/0056.md)
57   | [Legitimate Uses for mAPI](./opinions/0057.md)
58   | [Merkle Path JSON format](./transactions/0058.md)
59   | [Security and Scalability Benefits of UTXO-based Overlay Networks](./opinions/0059.md)
60   | [Simplifying State Machine Event Chains in Bitcoin](./state-machines/0060.md)
61   | [Compound Merkle Path Format](./transactions/0061.md)
62   | [Background Evaluation Extended Format (BEEF) Transactions](./transactions/0062.md)
63   | [Genealogical Identity Protocol](./peer-to-peer/0063.md)
64   | [Overlay Network Transaction History Tracking](./overlays/0064.md)
65   | [Transaction Labels and List Actions](./wallet/0065.md)
66   | [Output Basket Removal and Certificate Deletion](./wallet/0066.md)
67   | [Simplified Payment Verification](./transactions/0067.md)
68   | [Publishing Trust Anchor Details at an Internet Domain](./peer-to-peer/0068.md)
69   | [Revealing Key Linkages](./key-derivation/0069.md)
70   | [Paymail BEEF Transaction](./payments/0070.md)
71   | [Merkle Path Binary Format](./transactions/0071.md)
72   | [Protecting BRC-69 Key Linkage Information in Transit](./key-derivation/0072.md)
73   | [Group Permissions for App Access](./wallet/0073.md)
74   | [BSV Unified Merkle Path (BUMP) Format](./transactions/0074.md)
75   | [Mnemonic For Master Private Key](./key-derivation/0075.md)
76   | [Graph Aware Sync Protocol](./transactions/0076.md)
77   | [Message Signature Creation and Verification](./peer-to-peer/0077.md)
78   | [Serialization Format for Portable Encrypted Messages](./peer-to-peer/0078.md)
79   | [Token Exchange Protocol for UTXO-based Overlay Networks](./tokens/0079.md)
80   | [Improving on MLD for BSV Multicast Services](./opinions/0080.md)
81   | [Private Overlays with P2PKH Transactions](./overlays/0081.md)
82   | [Defining a Scalable IPv6 Multicast Protocol for Blockchain Transaction Broadcast and Update Delivery](./peer-to-peer/0082.md)
83   | [Scalable Transaction Processing in the BSV Network](./transactions/0083.md)
84   | [Linked Key Derivation Scheme](./key-derivation/0084.md)
85   | [Proven Identity Key Exchange (PIKE)](./peer-to-peer/0085.md)
86   | [Bidirectionally Authenticated Derivation of Privacy Restricted Type 42 Keys](./key-derivation/0086.md)
87   | [Standardized Naming Conventions for BRC-22 Topic Managers and BRC-24 Lookup Services](./overlays/0087.md)
88   | [Overlay Services Synchronization Architecture](./overlays/0088.md)
89   | [Web 3.0 Standard (at a high level)](./opinions/0089.md)
90   | [Thoughts on the Mandala Network](./opinions/0090.md)
91   | [Outputs, Overlays, and Scripts in the Mandala Network](./opinions/0091.md)
93   | [Limitations of BRC-69 Key Linkage Revelation](./key-derivation/0093.md)
94   | [Verifiable Revelation of Shared Secrets Using Schnorr Protocol](./key-derivation/0094.md)
95   | [Atomic BEEF Transactions](./transactions/0095.md)
96   | [BEEF V2 Txid Only Extension](./transactions/0096.md)
97   | [Extensible Proof-Type Format for Specific Key Linkage Claims](./wallet/0097.md)
98   | [P Protocols: Allowing future wallet protocol permission schemes](./wallet/0098.md)
99   | [P Baskets: Allowing Future Wallet Basket and Digital Asset Permission Schemes](./wallet/0099.md)
100  | [Unified, Vendor-Neutral, Unchanging, and Open BSV Blockchain Standard Wallet-to-Application Interface](./wallet/0100.md)
101  | [Diverse Facilitators and URL Protocols for SHIP and SLAP Overlay Advertisements](./overlays/0101.md)
102  | [The deployment-info.json Specification](./apps/0102.md)
103  | [Peer-to-Peer Mutual Authentication and Certificate Exchange Protocol](./peer-to-peer/0103.md)
104  | [HTTP Transport for BRC-103 Mutual Authentication](./peer-to-peer/0104.md)
105  | [HTTP Service Monetization Framework](./payments/0105.md)
106  | [Bitcoin Script ASM Format](./scripts/0106.md)
107  | [Enhanced Mandala Token Protocol](./tokens/0107.md)
108  | [Identity-Linked Token Protocol](./tokens/0108.md)
109  | [PCW-1 : Peer Cash Wallet Protocol](./wallet/0109.md)
110  | [Zero-Friction, Mobile-First Onboarding for MetaNet-Enabled Apps](./opinions/0110.md)
111  | [P Labels: Allowing Future Wallet Action Label Permission Schemes](./wallet/0111.md)
112  | [Balance Baskets: Backwards-Compatible Basket Balance Queries](./wallet/0112.md)
113  | [Merkle Proof Token](./tokens/0113.md)
114  | [Time Labels: Backwards-Compatible Action Timestamp Filters for List Actions](./wallet/0114.md)
115  | [Identity-Linked Deterministic Token Verification Framework](./tokens/0115.md)
116  | [Wallet Permissions and Counterparty Trust](./wallet/0116.md)
117  | [Proof-of-Indexing Hash-to-Mint Tokens](./tokens/0117.md)
118  | [Multipart Body Transport for BRC-105 Payments](./payments/0118.md)
119  | [SubTree Unified Merkle Path (STUMP) Format](./transactions/0119.md)
120  | [x402 Stateless Settlement-Gated HTTP Protocol](./payments/0120.md)
121  | [Simple 402 Payments](./payments/0121.md)
122  | [Auditable Real-time Inference Architecture (ARIA)](./apps/0122.md)
123  | [Basket Permission Scheme Registry and Governance](./wallet/0123.md)
124  | [Multicast Transaction Frame Format](./transactions/0124.md)
125  | [PeerPay URI Scheme for BRC-29 Payments](./payments/0125.md)
126  | [Multicast Transaction NACK Retransmission Protocol](./transactions/0126.md)
127  | [Multicast Subtree Group Announcement Frame Format](./transactions/0127.md)
128  | [Multicast Extended Transaction Frame Format](./transactions/0128.md)
129  | [IPv6 Multicast Group Address Assignments](./transactions/0129.md)
130  | [Multicast Transaction Frame Fragmentation](./transactions/0130.md)
131  | [Multicast Block Announcement Frame Format](./transactions/0131.md)
132  | [Multicast Subtree Data Frame Format](./transactions/0132.md)
133  | [Multicast Coinbase Transaction Frame Format](./transactions/0133.md)
134  | [Multicast Anchor Transaction Frame Format](./transactions/0134.md)
135  | [Multicast Block Header Frame Format](./transactions/0135.md)
136  | [Block-Anchored Overlay Synchronization via Block-Aligned Sparse Merkle Trees (BASM)](./overlays/0136.md)
137  | [Device-Aware Wallet Onboarding and Fallback Login for BRC-100 Applications](./opinions/0137.md)
138  | [Single-Use Signed Proofs for Request Authentication](./peer-to-peer/0138.md)
139  | [Multicast Shard Manifest Announcement Protocol](./transactions/0139.md)
140  | [Threshold Key Sharing and Backup via Shamir's Secret Sharing Scheme](./key-derivation/0140.md)
141  | [Fountain-Coded Air-Gap Transport for Arbitrary Payloads](./peer-to-peer/0141.md)
142  | [Multicast Transaction Bundle Frame Format](./transactions/0142.md)
143  | [Subtree Data Frame Format](./transactions/0143.md)
144  | [Block Frame Format](./transactions/0144.md)
145  | [Registry-Free Typed Content Anchor with On-Chain Code Provenance](./apps/0145.md)
147  | [1Sat Ordinals Basket Profile for BRC-46 / BRC-100](./tokens/0147.md)
148  | [Multicast Shard Domain Partitioning and the BEEF Object Plane](./transactions/0148.md)
149  | [Multicast BEEF Object Frame Format](./transactions/0149.md)
150  | [1Sat Provenance Remittance for Basket `1sat`](./tokens/0150.md)
151  | [BRC-100 Risk Assessment and Best Integration Practices](./opinions/0151.md)
152  | [Best Practices for Regulated Tokens in a BRC-100 Ecosystem](./opinions/0152.md)
153  | [Action Reference Labels for BRC-100 Wallets](./wallet/0153.md)
154  | [Pluggable Backup Services for BRC-140 Share Vaults](./wallet/0154.md)
155  | [Pull-Based Receive Discovery](./wallet/0155.md)
157  | [Entropy-Rooted Backup and Recovery with Mnemonics and Backup Shares](./key-derivation/0157.md)
158  | [Outpoint BEEF](./transactions/0158.md)
159  | [1Sat Ordinals — Single-Satoshi Tokens and Origin Tracking](./tokens/0159.md)
160  | [1Sat Ordinals — Inscription Envelopes](./tokens/0160.md)
161  | [BSV-21 Fungible Tokens (JSON / Legacy)](./tokens/0161.md)
162  | [1Color](./tokens/0162.md)
163  | [BSV-21 Basket Profile for BRC-46 / BRC-100](./tokens/0163.md)
164  | [Output Identity Tags for BRC-100 Wallets](./wallet/0164.md)
165  | [P1Sat Permission Scheme for Basket `1sat`](./tokens/0165.md)
166  | [P2PKH Payments for HTTP 402](./payments/0166.md)
167  | [Chunked, Hashed, Interleaved Resolution Protocol (CHIRP)](./overlays/0167.md)
168  | [Verifiable Time Allocation](./apps/0168.md)
169  | [Universal Handle Addressing and Resolution for the Metanet](./peer-to-peer/0169.md)
170  | [Locked Content Header (LCH) — Licensed, Micropayment-Enabled Content](./apps/0170.md)
171  | [Fixed-Width State in a Covenant's Own Locking Script](./state-machines/0171.md)
172  | [Giving an AI Agent Control of a Delivery Vehicle Without Giving It a Wallet](./state-machines/0172.md)
173  | [Bitcoin Script to and from Bitcoin BASIC — a compiler and a decompiler](./scripts/0173.md)
174  | [Consensus-Unique Name Tokens — Identity Binding and Verified Resolution](./tokens/0174.md)
175  | [1Color Offline Peer-to-Peer Payments](./payments/0175.md)
176  | [BSV-21 — Validity Proofs](./tokens/0176.md)
177  | [Wallet-Enforced Expiry for `noSend` Actions](./wallet/0177.md)
178  | [Race-Settled Collection Markets for Overlay Lookups and Message Boxes](./overlays/0178.md)
179  | [Signed Capability Manifest for Wallet and Tool-Server Method Exposure](./wallet/0179.md)
180  | [Overlay Service Discovery at an Internet Domain](./overlays/0180.md)
181  | [Wallet-Enforced Autonomous-Agent Spend Policy](./wallet/0181.md)
182  | [Pairwise Authentication](./peer-to-peer/0182.md)
183  | [A Framework for Strict and Federated Overlays](./overlays/0183.md)
184  | [Optional Metadata Registries and Their Stewardship](./wallet/0184.md)
185  | [Wallet Substrate Discovery, Selection, and Encrypted Mobile Connections](./wallet/0185.md)
186  | [Thoughts on UTXO-Driven Applications and Private Overlays](./opinions/0186.md)
187  | [Thoughts on Declarative Stewardship](./opinions/0187.md)
188  | [User Management Protocol (UMP)](./wallet/0188.md)
189  | [Identity, Certificates, Discovery, and Personal Trust in Applications](./wallet/0189.md)
190  | [Access Gates for Metanet Rooms](./apps/0190.md)
191  | [Thoughts on Identity, Privacy and Recovery on the Metanet](./opinions/0191.md)
192  | [Application Output Knowledge and Source Adapters](./apps/0192.md)
193  | [Incremental Lookup and Resumable Live Results](./overlays/0193.md)
194  | [Overlay Capabilities and Non-Final Proposal Sessions](./overlays/0194.md)
195  | [Private Overlay Data and Recoverable Paid Lookup](./overlays/0195.md)
196  | [STEAK with POTATOES](./overlays/0196.md)
197  | [Accumulating Right-of-Sale Listings and Purchase Orders](./tokens/0197.md)
198  | [LCH Acquisition through Private Overlays and Listing Covenants](./apps/0198.md)
199  | [SHIP and SLAP Root-Host Output Eviction Coordination](./overlays/0199.md)
200  | [Operating Practices for Identity Certifiers](./peer-to-peer/0200.md)
201  | [Social Account Certificate Types and Issuance Profile](./peer-to-peer/0201.md)
202  | [Identity-Key Decentralized Identifiers](./peer-to-peer/0202.md)
203  | [BRC-52 Encrypted Certificate Profile for Verifiable Credential Interoperability](./peer-to-peer/0203.md)
204  | [Agent Allowances](./wallet/0204.md)
205  | [Extensible Wallet Version Strings and Account Labels](./wallet/0205.md)
206  | [Wallet-Native Rabin Signatures as a BRC-98 Module](./wallet/0206.md)
207  | [1Color Wallet Module](./wallet/0207.md)
208  | [Vault Sub-Accounts](./wallet/0208.md)
209  | [1Color Minimal Resource Profile](./wallet/0209.md)
210  | [Derived Collectibles](./apps/0210.md)
211  | [Signed On-Chain Reachability Manifest](./overlays/0211.md)
212  | [Compact Wallet Feature Flags in `getVersion`](./wallet/0212.md)
213  | [Native UTXO-Chain Coins in a BRC-100 Wallet](./wallet/0213.md)
214  | [Wallet Asset Profiles](./wallet/0214.md)
215  | [Block-Height Deadline Covenant Templates (OP_PUSH_TX)](./scripts/0215.md)
216  | [Dead-Man Timed Reveal of a Sealed Secret](./apps/0216.md)
217  | [Authenticated 1Sat Inscription](./tokens/0217.md)
218  | [Chat-Native Command Grammar for the Metanet](./apps/0218.md)
219  | [Wallet Permission Prompt Liveness Contract](./wallet/0219.md)
220  | [NotaryHash — Privacy-Preserving Signed-Hash Notarization with SPV-Verifiable Certificates](./apps/0220.md)
221  | [Deterministic, Order-Independent Coin Selection for Privacy Wallets](./wallet/0221.md)
222  | [Consent Envelope: Verifiable Multi-Party Document Signing with On-Chain Signing Order](./apps/0222.md)
223  | [Multicast Topic Interest Protocol](./transactions/0223.md)
224  | [Block Media Format (BMF) — Composable On-Chain Audio/Video](./apps/0224.md)
225  | [Animated-QR Air-Gap Transport for Arbitrary Payloads (TKQR1)](./peer-to-peer/0225.md)
226  | [Miner-Enforced Resale-Royalty Covenant Tokens (OP_PUSH_TX)](./tokens/0226.md)
227  | [Frictionless On-Chain Onboarding via Pre-Funded Claimable Tokens](./apps/0227.md)
228  | [Unlinkable Payments under the Identity Paradigm](./payments/0228.md)
229  | [Wallet-Native Elliptic Curve Point Multiplication as a BRC-98 Module](./wallet/0229.md)
230  | [Wallet-Native Sigma-Protocol Proofs as a BRC-98 Module](./wallet/0230.md)
231  | [Binary Encoding for the Message Relay Interface](./peer-to-peer/0231.md)
232  | [Unsolicited Transaction Delivery to a BRC-169 Mailbox](./peer-to-peer/0232.md)
233  | [Subject BEEF](./transactions/0233.md)
234  | [A Shared Schedule for Reducing Free Blockchain Index Coverage](./opinions/0234.md)
235  | [Paymail Public Profile Lookup](./payments/0235.md)
237  | [Payment Evidence Statements for BREAD and BEEF](./transactions/0237.md)
238  | [Deterministic, Recoverable Derivation Values for BRC-29 Payments](./payments/0238.md)
239  | [Canonical JSON for Signed Objects](./peer-to-peer/0239.md)
240  | [Merkle Path Verification Rules for SPV Verifiers](./transactions/0240.md)
241  | [Connected App Catalogs](./apps/0241.md)
242  | [Safety Labels for Connected Apps](./apps/0242.md)
243  | [Recommendations from People You Know](./apps/0243.md)
244  | [Pinned Builds for Connected Apps](./apps/0244.md)
245  | [Opening What a Wallet Holds with Connected Apps](./apps/0245.md)
246  | [Session Upgrade: BRC-33 Messages over WebRTPay](./peer-to-peer/0246.md)
247  | [Identity-Key Issuer Attestation](./peer-to-peer/0247.md)
248  | [Offline Issuer Identity Packages](./peer-to-peer/0248.md)
249  | [Vault Account Holding Across Devices](./wallet/0249.md)
250  | [Device Login and Recovery](./wallet/0250.md)
251  | [Bitcoin Native Tokens (BNT): Definition and Wallet Duties](./tokens/0251.md)
252  | [Short Proofs for Bitcoin Native Tokens](./tokens/0252.md)
253  | [Issuer-Permissioned Tokens (IPT): Countersigned Tokens and Items](./tokens/0253.md)
254  | [Market Offers and Direct Swaps for Wallet Assets](./tokens/0254.md)
255  | [Bitcoin Native Tokens (BNT): Compact Format](./tokens/0255.md)
256  | [Cross-Chain Atomic Swaps Between Wallets](./payments/0256.md)
257  | [Proving Service for Bitcoin Native Tokens, 1Sat Ordinals and BSV-21](./overlays/0257.md)
258  | [Shareable References and a URI Scheme for the Metanet](./peer-to-peer/0258.md)
259  | [Address-Bound Ownership Proof with Bitcoin Signed Message](./peer-to-peer/0259.md)
260  | [Quantum-Migration Outputs: A Hidden Hash-Based Key and a Hybrid Spend](./scripts/0260.md)
261  | [Domain-Separated Signing Preimages for Structured Records](./peer-to-peer/0261.md)
262  | [What Bitcoin Owes the Person Who Wasn’t There](./opinions/0262.md)
263  | [Wallet Version Strings with Capability Flags](./wallet/0263.md)
264  | [Quantum-Resistant Wallet Hygiene](./wallet/0264.md)
265  | [Everett Payment and Invoice Code (EPIC)](./payments/0265.md)
266  | [Ephemeral Session Keys](./peer-to-peer/0266.md)
267  | [V Address Encoding for the R1 Comb Vault](./scripts/0267.md)
268  | [Vault-to-Vault Payment Protocol](./payments/0268.md)
269  | [V Address Encoding for the Post-Quantum Wallet Vault](./scripts/0269.md)
270  | [Vault-to-Vault Payments to Post-Quantum Wallet Outputs](./payments/0270.md)
282  | [Vault-to-Vault Payments Version 2: Companion Outputs and Compact Messages](./payments/0282.md)
283  | [Internet Postage](./transactions/0283.md)
284  | [BEEF over IP](./peer-to-peer/0284.md)
285  | [Certified Addresses on BSV](./peer-to-peer/0285.md)
286  | [IP over BEEF](./transactions/0286.md)
287  | [Payment Channel for Metered Service](./payments/0287.md)
288  | [Virtual Networks](./overlays/0288.md)
300  | [Sponsored Onboarding and Wallet Choice](./apps/0300.md)
325  | [User-Initiated Browser Permission Requests for Wallet Discovery](./wallet/0325.md)
326  | [Wallet Failure Presentation](./wallet/0326.md)
369  | [Keyed Content and Conditional Key Release](./peer-to-peer/0369.md)
370  | [Sealed 1Sat Ordinal Reveal](./tokens/0370.md)


<br/>

## 📝 License

Everything in this repository is subject to the [Apache License 2.0](LICENSE). Copyright 2023-2026 BSV Association is recorded in [NOTICE](NOTICE). The patent statement is in [PATENTS](PATENTS).

### Terms and Conditions

[Terms and Conditions](https://files.gitbook.com/v0/b/gitbook-x-prod.appspot.com/o/spaces%2FfVclCmeRPossA1a4BKh5%2Fuploads%2FjrLiRFSSc78VORRVpyOT%2FTerms%20of%20Use%20BSVA%20Blockchain.pdf?alt=media&token=95fa409e-2017-4503-9b38-f4951b4960df)
