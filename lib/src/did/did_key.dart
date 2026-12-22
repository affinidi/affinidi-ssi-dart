import 'dart:typed_data';

import 'package:base_codecs/base_codecs.dart';

import '../credentials/models/field_types/context.dart';
import '../exceptions/ssi_exception.dart';
import '../exceptions/ssi_exception_type.dart';
import '../key_pair/mldsa_key_pair.dart' show MlDsaParameterSet;
import '../key_pair/public_key.dart';
import '../types.dart';
import '../utility.dart';
import 'did_document/index.dart';
import 'public_key_utils.dart';

/// Builds a DID document for Ed25519 keys.
///
/// This function creates a DID document with both verification and key agreement methods
/// by converting the Ed25519 public key to an X25519 key.
///
/// [context] - The context list for the DID document
/// [id] - The DID identifier
/// [keyPart] - The key part of the DID
///
/// Returns a [DidDocument]
///
/// Throws [SsiException] if the conversion fails.
DidDocument _buildEDDoc(List<String> context, String id, String keyPart) {
  final Uint8List x25519PubKey;
  try {
    x25519PubKey = ed25519PublicToX25519Public(
      base58Bitcoin.decode(keyPart).sublist(2),
    );
    // ignore: avoid_catching_errors
  } on ArgumentError catch (error) {
    throw SsiException(
      message: 'Invalid Ed25519 key in $id: ${error.message}',
      code: SsiExceptionType.invalidDidKey.code,
    );
  }
  final x25519PubKeyMultiBase = toMultiBase(
    toMultikey(x25519PubKey, KeyType.x25519),
  );

  final verificationKeyId = '$id#z$keyPart';
  final agreementKeyId = '$id#$x25519PubKeyMultiBase';

  final verification = VerificationMethodMultibase(
    id: verificationKeyId,
    controller: id,
    type: 'Ed25519VerificationKey2020',
    publicKeyMultibase: 'z$keyPart',
  );
  final keyAgreement = VerificationMethodMultibase(
    id: agreementKeyId,
    controller: id,
    type: 'X25519KeyAgreementKey2020',
    publicKeyMultibase: x25519PubKeyMultiBase,
  );

  return DidDocument.create(
    context: JsonLdContext.fromJson(context),
    id: id,
    verificationMethod: [verification, keyAgreement],
    assertionMethod: [verificationKeyId],
    keyAgreement: [agreementKeyId],
    authentication: [verificationKeyId],
    capabilityDelegation: [verificationKeyId],
    capabilityInvocation: [verificationKeyId],
  );
}

/// Builds a DID document for X25519 keys.
///
/// This function creates a DID document with a key agreement method
/// for X25519 keys.
///
/// [context] - The context list for the DID document
/// [id] - The DID identifier
/// [keyPart] - The key part of the DID
///
/// Returns a [DidDocument].
DidDocument _buildXDoc(List<String> context, String id, String keyPart) {
  var verificationKeyId = '$id#z$keyPart';
  final verification = VerificationMethodMultibase(
    id: verificationKeyId,
    controller: id,
    type: 'X25519KeyAgreementKey2020',
    publicKeyMultibase: 'z$keyPart',
  );
  return DidDocument.create(
    context: JsonLdContext.fromJson(context),
    id: id,
    verificationMethod: [verification],
    keyAgreement: [verificationKeyId],
  );
}

/// Builds a DID document for other key types.
///
/// This function creates a DID document with a verification method
/// for various key types like P256, Secp256k1, etc.
///
/// [context] - The context list for the DID document
/// [id] - The DID identifier
/// [keyPart] - The key part of the DID
/// [type] - The key type
///
/// Returns a [DidDocument].
DidDocument _buildOtherDoc(
  List<String> context,
  String id,
  String keyPart,
  String type,
) {
  var verificationKeyId = '$id#z$keyPart';
  final verification = VerificationMethodMultibase(
    id: verificationKeyId,
    controller: id,
    type: type,
    publicKeyMultibase: 'z$keyPart',
  );
  return DidDocument.create(
    context: JsonLdContext.fromJson(context),
    id: id,
    verificationMethod: [verification],
    assertionMethod: [verificationKeyId],
    authentication: [verificationKeyId],
    capabilityDelegation: [verificationKeyId],
    capabilityInvocation: [verificationKeyId],
    keyAgreement: [verificationKeyId],
  );
}

/// Builds a DID document for ML-DSA (44, 65 or 87) keys.
///
/// ML-DSA is signature-only, so the document carries no key agreement
/// relationship. The verification method is a `Multikey`.
///
/// [keyPart] must already have been validated with [_decodeMlDsaMultikey];
/// it is not decoded again here.
DidDocument _buildMlDsaDoc(List<String> context, String id, String keyPart) {
  final verificationKeyId = '$id#z$keyPart';
  final verification = VerificationMethodMultibase(
    id: verificationKeyId,
    controller: id,
    type: 'Multikey',
    publicKeyMultibase: 'z$keyPart',
  );
  return DidDocument.create(
    context: JsonLdContext.fromJson(context),
    id: id,
    verificationMethod: [verification],
    assertionMethod: [verificationKeyId],
    authentication: [verificationKeyId],
    capabilityDelegation: [verificationKeyId],
    capabilityInvocation: [verificationKeyId],
  );
}

/// Returns the multikey bytes of [keyPart] when it is a well-formed ML-DSA
/// public key (multicodec prefix and exact key length for its parameter set),
/// otherwise `null`.
Uint8List? _decodeMlDsaMultikey(String keyPart) {
  // The shortest ML-DSA key (ML-DSA-44) encodes to well over 1000 characters;
  // skip decoding anything shorter.
  if (keyPart.length < 1000 || keyPart.length > _maxKeyPartLength) return null;
  final Uint8List bytes;
  try {
    bytes = base58Bitcoin.decode(keyPart);
    // ignore: avoid_catching_errors
  } on ArgumentError {
    return null;
  } on FormatException {
    return null;
  }
  for (final set in MlDsaParameterSet.all) {
    final indicator = keyIndicators[set.keyType]!.indicator;
    if (bytes.length == indicator.length + set.publicKeyBytes &&
        bytes[0] == indicator[0] &&
        bytes[1] == indicator[1]) {
      return bytes;
    }
  }
  return null;
}

/// Longest key part of any supported did:key: ML-DSA-87 (2592 byte key plus a
/// 2 byte multicodec prefix) encodes to about 3543 base58 characters.
const _maxKeyPartLength = 3600;

/// A utility class for working with the "did:key" method.
///
/// This class provides methods to create and resolve DIDs using the "did:key" method.
class DidKey {
  /// Creates a DID document from a list of key pairs.

  static const _context = [
    'https://www.w3.org/ns/did/v1',
    'https://w3id.org/security/suites/ed25519-2020/v1',
    'https://w3id.org/security/suites/x25519-2020/v1',
  ];

  static const _contextMultikey = [
    'https://www.w3.org/ns/did/v1',
    'https://w3id.org/security/multikey/v1',
  ];

  static const _context2 = [
    'https://www.w3.org/ns/did/v1',
    'https://ns.did.ai/suites/multikey-2021/v1/',
  ];

  /// This method derives a key DID from a given public key
  ///
  /// [publicKey] The public key used to derive the DID
  ///
  /// Returns the DID as [String].
  ///
  /// Throws [SsiException] if the public key is invalid
  static String getDid(PublicKey publicKey) {
    final multiKey = toMultikey(publicKey.bytes, publicKey.type);
    final multibase = toMultiBase(multiKey);
    return '$_commonDidKeyPrefix$multibase';
  }

  /// This method takes a public key and creates a DID document
  ///
  /// [publicKey] The public key used to create the DID
  ///
  /// Returns a [DidDocument].
  ///
  /// Throws [SsiException] if the public key is invalid
  static DidDocument generateDocument(PublicKey publicKey) {
    final multiKey = toMultikey(publicKey.bytes, publicKey.type);
    final multibase = toMultiBase(multiKey);
    final did = '$_commonDidKeyPrefix$multibase';
    return _buildDoc(multibase, did);
  }

  /// Resolves a DID string to a DID document.
  ///
  /// Supports the following key types:
  /// - Ed25519
  /// - X25519
  /// - P256
  /// - Secp256k1
  /// - P384
  /// - P521
  /// - ML-DSA-44, ML-DSA-65 and ML-DSA-87 (signature only, no key agreement)
  ///
  /// [did] - The DID string to resolve
  ///
  /// Returns a [DidDocument]
  ///
  /// Throws [SsiException] if the Did is invalid.
  static DidDocument resolve(String did) {
    if (!did.startsWith('did:key')) {
      throw SsiException(
        message: 'Expected DID to start with `did:key`, got `$did` instead.',
        code: SsiExceptionType.invalidDidKey.code,
      );
    }
    final splited = did.split(':');
    if (splited.length != 3) {
      throw SsiException(
        message: 'malformed DID: `$did`',
        code: SsiExceptionType.invalidDidKey.code,
      );
    }

    var multibase = splited[2];
    final multibaseIndicator = multibase[0];

    if (multibaseIndicator != 'z') {
      throw SsiException(
        message: 'Only base58 (multibase `z`) encoding is supported.',
        code: SsiExceptionType.invalidDidKey.code,
      );
    }

    return _buildDoc(multibase, did);
  }

  static DidDocument _buildDoc(String multibase, String id) {
    final keyPart = multibase.substring(1);
    // The DID can come from an untrusted JWT `kid`; refuse oversized input
    // before any base58 decoding, which is quadratic in its length.
    if (keyPart.length > _maxKeyPartLength) {
      throw SsiException(
        message: 'did:key is too long to be a supported key.',
        code: SsiExceptionType.invalidDidKey.code,
      );
    }
    if (_decodeMlDsaMultikey(keyPart) != null) {
      return _buildMlDsaDoc(_contextMultikey, id, keyPart);
    }
    if (keyPart.startsWith('6Mk')) {
      return _buildEDDoc(_context, id, keyPart);
    } else if (keyPart.startsWith('6LS')) {
      return _buildXDoc(_context, id, keyPart);
    } else if (keyPart.startsWith('Dn')) {
      return _buildOtherDoc(_context2, id, keyPart, 'P256Key2021');
    } else if (keyPart.startsWith('Q3s')) {
      return _buildOtherDoc(_context2, id, keyPart, 'Secp256k1Key2021');
    } else if (keyPart.startsWith('82')) {
      return _buildOtherDoc(_context2, id, keyPart, 'P384Key2021');
    } else if (keyPart.startsWith('2J9')) {
      return _buildOtherDoc(_context2, id, keyPart, 'P521Key2021');
    }
    throw SsiException(
      message:
          'Unsupported key type. Only Ed25519 and X25519 are fully supported.',
      code: SsiExceptionType.invalidDidKey.code,
    );
  }

  static const _commonDidKeyPrefix = 'did:key:';
}
