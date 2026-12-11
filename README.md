# Affinidi SSI

SSI package provides libraries and tools for implementing Self-Sovereign Identity (SSI), a fundamental concept of managing digital identities in a decentralised manner.

It supports various [Decentralised Identifier (DID)](https://www.w3.org/TR/did-1.0/) methods to represent an entity's identity in the decentralised ecosystem. It leverages different key management solutions and standards for generating and managing cryptographic keys associated with the digital wallet.

> **IMPORTANT:**
> This project does not collect or process any personal data. However, when used as part of a broader system or application that handles personally identifiable information (PII), users are responsible for ensuring that any such use complies with applicable privacy laws and data protection obligations.

## Table of Contents

- [Core Concepts](#core-concepts)
- [Supported DID Methods](#supported-did-methods)
- [Supported Key Management](#supported-key-management)
- [Credential Data Models](#credential-data-models)
- [Requirements](#requirements)
- [WebAssembly Compatibility](#webassembly-compatibility)
- [Installation](#installation)
- [Usage](#usage)
- [DID Manager](#did-manager)
- [Ed25519/X25519 Key Derivation](#ed25519x25519-key-derivation)
- [Support & feedback](#support--feedback)
- [Contributing](#contributing)

## Core Concepts

SSI introduces several key concepts:

- **Decentralised Identifier (DID):** A globally unique identifier that enables secure interactions. The DID is the cornerstone of Self-Sovereign Identity (SSI), a concept that aims to put individuals or entities in control of their digital identities. DID has different methods to prove control of digital identity.

- **Verifiable Credential (VC):** A digital representation of a claim created by the issuer about the subject (e.g., Individual). VC is cryptographically signed and verifiable.

- **Verifiable Presentation (VP):** A collection of one or more Verifiable Credentials (VCs) that an individual shares with the verifier to prove specific claims. VP is cryptographically signed and verifiable.

- **Data Model:** A standard data structure defined by W3C for consistency and interoperability.

- **Wallet:** A digital wallet to manage cryptographic keys supporting different algorithms for signing and verifying VC and VP.

## Supported DID Methods

The package supports the following DID methods to prove control of an entity's digital identity:

- **did:key** - a self-contained and portable Decentralised Identifier (DID).

- **did:peer** - a Decentralised Identifier (DID) method designed for secured peer-to-peer communication.

- **did:web** - relies on Domain Name System (DNS) and HTTPS to prove control of an identity through domain name ownership.

- **did:webvh** - an enhancement of the existing **did:web** DID method that adds **Verifiable History** through a cryptographically linked chain of all DID Document versions, containing digital signatures from authorised controllers. Currently, only [resolution](https://identity.foundation/didwebvh/v1.0/#read-resolve) is supported.

Each DID method provides different ways to store and manage DID documents containing information associated with the DID, such as service endpoints and public keys for encrypting and verifying data.

Refer to [this example](https://github.com/affinidi/affinidi-ssi-dart/tree/main/example/code_snippets/universal_did_resolver.dart) to resolve a DID Document using one of the supported methods.

## Supported Key Management

This package supports the following key management solutions for securely managing keys associated with the digital wallet:

- **BIP32** - a standard for creating Hierarchical Deterministic (HD) wallets and generating multiple keys from a single seed. Supports **secp256k1** key type only.

- **BIP32 ED25519** - adapts the BIP32 standard to work with the ED25519 elliptic curve cryptography. Supports **ed25519** key type only.

- **Persistent Wallet** - A Non-Hierarchical Deterministic wallet that supports **secp256k1**, **ed25519**, **p256**, **p384**, **p521**, and **ml-dsa-44** key types.

Refer to [these examples](https://github.com/affinidi/affinidi-ssi-dart/tree/main/example/code_snippets/wallet) to learn how to create different wallets.

## Data Integrity Context Requirements

### Ordering and Mixing Guidance

When using `VcDataModelV1` the first `@context` entry MUST be `https://www.w3.org/2018/credentials/v1`. Do not prepend other contexts before it.

For Data Integrity proofs with `VcDataModelV1`, include either:

- `https://w3id.org/security/data-integrity/v2` or `https://w3id.org/security/data-integrity/v1`, after the VC v1 context; OR
- Switch entirely to the new `VcDataModelV2` implementation.

Place application or schema contexts after the required standard contexts.

When issuing Data Integrity proofs (RDFC or JCS cryptosuites) for Verifiable Credentials using this package, the credential's `@context` MUST include either:

- `https://www.w3.org/ns/credentials/v2` (which implicitly includes the Data Integrity definitions), OR
- `https://w3id.org/security/data-integrity/v2` (or the legacy `https://w3id.org/security/data-integrity/v1`), in addition to any other application-specific contexts.

If neither the VC v2 context nor a Data Integrity context is present, issuance will throw an `SsiException` with code `invalid_context`.

This enforcement helps ensure canonicalization security and aligns with W3C Data Integrity specifications.

## Credential Data Models

The package supports the following Credential Models to create Verifiable Credentials (VCs) and Verifiable Presentations (VPs).

- **LD Model V1** - follows the W3C Data Model V1 for [Verifiable Credential (VC)](https://www.w3.org/TR/vc-data-model-1.0/) and [Verifiable Presentation (VP)](https://www.w3.org/TR/vc-data-model-1.0/#presentations-0).

- **LD Model V2** - follows the W3C Data Model V2 for [Verifiable Credential (VC)](https://www.w3.org/TR/vc-data-model-2.0/) and [Verifiable Presentation (VP)](https://www.w3.org/TR/vc-data-model-2.0/#verifiable-presentations).

Each implementation of the data models enables you to create a Verifiable Credential and Verifiable Presentation that has:

- Mutable and Immutable fields.

- Mutable and Immutable data.

The Suite Data Model is the final form of the VC that encapsulates the signed VC, including additional attributes like the disclosures for SD-JWT VC and the JWT Header for JWT VC. The Suite Service provides the functions for parsing, serialising, and issuing a VC for a specific format.

### JWT Credential Support

- **JWT VCs** support V1 data model only (`JwtVcDataModelV1` with `VpDataModelV1`)
- **SD-JWT VCs** support V2 data model only (`SdJwtDataModelV2` with `VpDataModelV2`)

Refer to [these examples](https://github.com/affinidi/affinidi-ssi-dart/tree/main/example/code_snippets/credentials) to learn how to create and verify credentials using different models.

## Requirements

- Dart SDK version ^3.10.0

## WebAssembly Compatibility

Package operations support WebAssembly through `dart2wasm`, including Ed25519
key generation, signing and verification, SLIP-0010 key derivation, and
Ed25519/X25519 encryption.

## Installation

Run:

```bash
dart pub add ssi
```

or manually, add the package into your `pubspec.yaml` file:

```yaml
dependencies:
  ssi: ^<version_number>
```

and then run the command below to install the package:

```bash
dart pub get
```

Visit the pub.dev install page of the Affinidi's SSI package for more information.

## Usage

After successfully installing the package, import it into your code.

```dart
import 'dart:math';
import 'dart:typed_data';
import 'package:base_codecs/base_codecs.dart';
import 'package:ssi/ssi.dart';

void main() async {
  // A fresh random seed for this run. A real wallet seed is generated once
  // and kept secret: every key in the wallet is derived from it.
  final random = Random.secure();
  final seed = Uint8List.fromList(
    List<int>.generate(32, (_) => random.nextInt(256)),
  );

  final keyId = "m/44'/60'/0'/0'/0'";
  final wallet = Bip32Wallet.fromSeed(seed);

  print("Signing and verifying from root key");
  final data = Uint8List.fromList([1, 2, 3]);
  print('data to sign: ${hexEncode(data)}');
  final signature = await wallet.sign(data, keyId: keyId);
  print('signature: ${hexEncode(signature)}');
  final isRootSignatureValid =
      await wallet.verify(data, signature: signature, keyId: keyId);
  print('check if root signature is valid: $isRootSignatureValid');

  // generate DID document
  final key = await wallet.generateKey(keyId: keyId);
  final did = DidKey.getDid(key.publicKey);
  print('DID from public key: $did');
  final doc = DidKey.generateDocument(key.publicKey);
  print('DID document from public key: $doc');

}
```

For more sample usage, go to the [example folder](https://github.com/affinidi/affinidi-ssi-dart/tree/main/example).

## DID Manager

The DID Manager manages the relationship between DID methods and key pairs from the Wallet. It assigns wallet-generated key pairs to specific purposes (e.g. authentication, assertion, key agreement) and generates the DID Document accordingly.

The introduction of the DID Manager simplifies DID management by shifting DID-related operations from the Wallet to the DID Manager, including signing and verifying data using the keys mapped in the DID document.

Each DID method extends the base class [`DidManager`](https://github.com/affinidi/affinidi-ssi-dart/blob/main/lib/src/did/did_manager/did_manager.dart) to inherit the functionality to manage the supported DIDs.

## Ed25519/X25519 Key Derivation

If you select an Ed25519 key (Edwards curve) for your DID or wallet, the Dart SSI package will use this curve for digital signatures. However, for key agreement purposes, the package automatically derives an X25519 key from the Ed25519 key.

When generating a DID Document with the Dart SSI package using an Ed25519 key, the resulting document will include both:

- **Ed25519** for signing (digital signatures).
- **X25519** for encryption/ECDH (key agreement) derived from Ed25519 as needed.

The Dart SSI package handles both the key derivation and DID Document construction automatically, so you don't need to convert keys or add verification methods manually. Be aware that it uses the same key material in different forms for signing and encryption operations.

## ML-DSA-44 Post-Quantum Support (Experimental)

> **Experimental (W3C Data Integrity Specification Only):** The W3C Data Integrity cryptosuites for ML-DSA-44 (`mldsa44-jcs-2024` and `mldsa44-rdfc-2024`) follow the [W3C vc-di-quantum-resistant draft](https://w3c.github.io/vc-di-eddsa/). This specification is not yet finalised; key formats, multicodec prefixes, and proof serialisation may change before standardisation.
>
> **Note:** The ML-DSA-44 signature algorithm itself (FIPS 204) is NIST-approved and this package provides a proper, certified implementation. The "experimental" designation refers solely to the W3C Data Integrity specification's draft status.

The package includes support for **ML-DSA-44** (CRYSTALS-Dilithium, FIPS 204), a NIST-approved post-quantum digital signature algorithm, through two W3C Data Integrity cryptosuites:

- **`mldsa44-jcs-2024`** — JCS (RFC 8785) canonicalisation. Works entirely offline; no JSON-LD network access required.
- **`mldsa44-rdfc-2024`** — RDFC (RDF Dataset Canonicalization) canonicalisation. Requires valid JSON-LD contexts.

Key facts:

- **Key type:** `KeyType.mldsa44` in `PersistentWallet` and `MlDsa44KeyPair`
- **Signature scheme:** `SignatureScheme.mldsa44`
- **Public key:** 1312 bytes; serialised as a `Multikey` with multicodec prefix `0x9024`
- **Proof value:** encoded in base64url-no-pad (`u` multibase prefix)
- **No `keyAgreement` relationship** — ML-DSA is a signature-only algorithm
- **Proof generators:** `DataIntegrityMldsaJcsGenerator`, `DataIntegrityMldsaRdfcGenerator`
- **Proof verifiers:** `DataIntegrityMldsaJcsVerifier`, `DataIntegrityMldsaRdfcVerifier`

### Seed guidance for ML-DSA-44 keys

Prefer **`MlDsa44KeyPair.generate()`** (or `PersistentWallet.generateKey` with `KeyType.mldsa44`) for production keys. That draws fresh entropy and persists the key blob.

If you use **`MlDsa44KeyPair.fromSeed`** for deterministic recovery:

- Pass a **new, independent** seed of at least **32 bytes** from a CSPRNG (or another high-entropy secret dedicated to ML-DSA).
- **Do not** reuse Ed25519, BIP32, or other classical wallet seed bytes. A PQ key derived from the same material as a classical key is still compromised if that classical seed is recovered (including by a cryptographically relevant quantum computer).
- Deriving ML-DSA from a classical seed does **not** retroactively protect the classical key; it only allows reproducible PQ key management from that seed.

Treat any `fromSeed` input like private key material.

Refer to the [ML-DSA-44 issue/verify example](https://github.com/affinidi/affinidi-ssi-dart/tree/main/example/code_snippets/credentials/vc/mldsa44_issue_verify.dart) for a working end-to-end demonstration.


## Support & feedback

If you face any issues or have suggestions, please don't hesitate to contact us using [this link](https://share.hsforms.com/1i-4HKZRXSsmENzXtPdIG4g8oa2v).

### Reporting technical issues

If you have a technical issue with the Affinidi SSI's codebase, you can also create an issue directly in GitHub.

1. Ensure the bug was not already reported by searching on GitHub under
   [Issues](https://github.com/affinidi/affinidi-ssi-dart/issues).

2. If you're unable to find an open issue addressing the problem,
   [open a new one](https://github.com/affinidi/affinidi-ssi-dart/issues/new).
   Be sure to include a **title and clear description**, as much relevant information as possible,
   and a **code sample** or an **executable test case** demonstrating the expected behaviour that is not occurring.

## Contributing

Want to contribute?

Head over to our [CONTRIBUTING](https://github.com/affinidi/affinidi-ssi-dart/blob/main/CONTRIBUTING.md) guidelines.
