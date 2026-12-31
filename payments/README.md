# Payments

This directory contains standards relating to protocols for exchanging payments in various contexts.

Current orientation:

- [BRC-105](./0105.md) is the main BSV-native HTTP monetization framework in this repository.
- [BRC-118](./0118.md) extends BRC-105 with multipart transport and does not deprecate header transport.
- [BRC-120](./0120.md) assigns a BRC identifier to the frozen external x402 v1.0 specification rather than restating that spec inline.
- [BRC-121](./0121.md) defines a smaller BSV-specific 402 payment profile.
- [BRC-166](./0166.md) is an ecosystem-independent, publicly-verifiable plain-P2PKH 402 profile: any BSV holder can pay without a wallet-ecosystem stack (no BRC-100/29/42 or BEEF), and settlement is verifiable from public chain data alone.
- [BRC-175](./0175.md) lets a wallet accept 1Color token payments offline, using overlay admission attestations as evidence and settling later.
- [BRC-228](./0228.md) is a sender-side profile of BRC-29 that remits a per-payment ephemeral key instead of the originator's long-term identity key.
- [BRC-238](./0238.md) is a sender-side profile of BRC-29 in which both parties can recompute the derivation prefix and suffix, so a recipient can recover a payment whose remittance was lost.
- [BRC-235](./0235.md) adds two Paymail capabilities that resolve `handle@domain` to a self-signed identity profile and back, for BRC-29 payments; a host may serve them without any legacy Paymail capability.
- [BRC-268](./0268.md) proposes vault-to-vault payments. Today a vault spends only into its owner's default basket. Under BRC-268 the recipient hands the sender a finished vault output as a V address, and the sender pays it from its vault.
- [BRC-270](./0270.md) extends BRC-268 to Post-Quantum Wallet vault outputs, whose V address (BRC-269) carries only the two key commitments.
- [BRC-282](./0282.md) extends BRC-268 and BRC-270 with signed marker and record outputs, so a restore finds the payment on the chain, and with compact messages that fit a QR code or a Bluetooth link.

HTTP `402 Payment Required` remains a reserved status code in RFC 9110; these BRCs define ecosystem conventions layered on top of that reserved code.

BRC | Standard
-----|------------------
27   | [Direct Payment Protocol (DPP)](./0027.md)
28   | [Paymail Payment Destinations](./0028.md)
29   | [Simple Authenticated BSV P2PKH Payment Protocol](./0029.md)
41   | [PacketPay HTTP Payment Mechanism](./0041.md)
54   | [Hybrid Payment Mode for DPP](./0054.md)
55   | [HTTPS Transport Mechanism for DPP](./0055.md)
70   | [Paymail BEEF Transaction](./0070.md)
105  | [HTTP Service Monetization Framework](./0105.md)
118  | [Multipart Body Transport for BRC-105 Payments](./0118.md)
120  | [x402 Stateless Settlement-Gated HTTP Protocol](./0120.md)
121  | [Simple 402 Payments](./0121.md)
125  | [PeerPay URI Scheme for BRC-29 Payments](./0125.md)
166  | [P2PKH Payments for HTTP 402](./0166.md)
175  | [1Color Offline Peer-to-Peer Payments](./0175.md)
228  | [Unlinkable Payments under the Identity Paradigm](./0228.md)
235  | [Paymail Public Profile Lookup](./0235.md)
238  | [Deterministic, Recoverable Derivation Values for BRC-29 Payments](./0238.md)
256  | [Cross-Chain Atomic Swaps Between Wallets](./0256.md)
265  | [Everett Payment and Invoice Code (EPIC)](./0265.md)
268  | [Vault-to-Vault Payment Protocol](./0268.md)
270  | [Vault-to-Vault Payments to Post-Quantum Wallet Outputs](./0270.md)
282  | [Vault-to-Vault Payments Version 2: Companion Outputs and Compact Messages](./0282.md)
287  | [Payment Channel for Metered Service](./0287.md)
