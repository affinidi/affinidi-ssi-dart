import 'dart:typed_data';

import 'package:dart_jsonwebtoken/dart_jsonwebtoken.dart';

import '../exceptions/ssi_exception.dart';
import '../exceptions/ssi_exception_type.dart';
import '../key_pair/ed25519_verifier.dart';
import '../types.dart';
import '../util/base64_util.dart';
import 'did_document/index.dart';
import 'did_manager/verification_relationship.dart';
import 'did_resolver.dart';
import 'public_key_utils.dart';
import 'universal_did_resolver.dart';
import 'verification_relationship_scope.dart';
import 'verifier.dart';

/// A verifier for DID documents.
///
/// This class provides methods to verify signatures using a specified signature scheme
/// and a JSON Web Key (JWK) containing public key information.
class DidVerifier implements Verifier {
  /// The signature scheme to use for verification.
  final SignatureScheme _algorithm;

  /// The key ID used for verification.
  final String _kId;

  /// The JSON Web Key (JWK) containing the public key information.
  final Map<String, dynamic> _jwk;

  /// Gets the JWK used by this verifier.
  ///
  /// Returns an unmodifiable copy of the JWK containing the public key information.
  Map<String, dynamic> get jwk => Map.unmodifiable(_jwk);

  /// Creates a [DidVerifier] instance with the specified algorithm, key ID, and JWK.
  DidVerifier._(this._algorithm, this._kId, this._jwk);

  /// Creates a new [DidVerifier] instance.
  ///
  /// [algorithm] - The signature scheme to use for verification.
  /// [issuerDid] - The DID of the issuer.
  /// [kid] - The key ID to use for verification.
  /// [didResolver] - Optional DID resolver instance. If not provided, uses the default UniversalDIDResolver.
  /// [relationship] - Optional verification relationship the key must hold.
  ///   When set, the key must be listed under that relationship in the DID
  ///   document (for example [VerificationRelationship.assertionMethod] for a
  ///   key that signs credentials). When `null`, any verification method of
  ///   the DID document is accepted, unless a proof verifier in the library
  ///   requires one for the current verification.
  ///
  /// Returns a new [DidVerifier] instance.
  ///
  /// Throws [SsiException] if there is an error resolving the DID document,
  /// or if the key is not listed under [relationship].
  static Future<DidVerifier> create({
    required SignatureScheme algorithm,
    required String issuerDid,
    String? kid,
    DidResolver? didResolver,
    VerificationRelationship? relationship,
  }) async {
    relationship ??= requiredRelationshipInScope;
    final resolver = didResolver ?? UniversalDIDResolver.defaultResolver;
    final didDocument = await resolver.resolveDid(issuerDid);
    final kidToUse = kid ?? didDocument.assertionMethod.firstOrNull?.id;

    if (kidToUse == null) {
      throw SsiException(
        message:
            'No key ID provided and no assertion method found in DID Document for $issuerDid',
        code: SsiExceptionType.invalidDidDocument.code,
      );
    }

    final fragment = kidToUse.contains('#')
        ? kidToUse.split('#').last
        : kidToUse;
    bool matchesKid(VerificationMethod method) =>
        method.id == kidToUse || method.id.endsWith('#$fragment');

    final verificationMethod = didDocument.verificationMethod.firstWhere(
      matchesKid,
      orElse: () => throw SsiException(
        message:
            'Verification method with id $kidToUse not found in DID Document for $issuerDid',
        code: SsiExceptionType.invalidDidDocument.code,
      ),
    );

    final jwk = verificationMethod.asJwk();
    final jwkMap = Map<String, dynamic>.from(jwk.toJson());

    // The key must be listed under [relationship]: by the same verification
    // method id, or as another verification method with the same public key
    // (did:peer:2, for example, lists one key once per purpose).
    bool holdsSameKey(VerificationMethod method) {
      try {
        return areJwksEqual(
          Map<String, dynamic>.from(method.asJwk().toJson()),
          jwkMap,
        );
      } catch (_) {
        return false;
      }
    }

    if (relationship != null &&
        !_relationshipMethods(
          didDocument,
          relationship,
        ).any((method) => matchesKid(method) || holdsSameKey(method))) {
      throw SsiException(
        message:
            'Verification method $kidToUse is not authorized for ${relationship.name} in DID Document for $issuerDid',
        code: SsiExceptionType.invalidDidDocument.code,
      );
    }

    if (!_isAlgorithmCompatibleWithJwk(jwkMap, algorithm.alg ?? '')) {
      throw SsiException(
        message:
            'Algorithm ${algorithm.alg} is not compatible with the key type in the verification method',
        code: SsiExceptionType.invalidDidDocument.code,
      );
    }

    return DidVerifier._(algorithm, kidToUse, jwkMap);
  }

  static List<VerificationMethod> _relationshipMethods(
    DidDocument didDocument,
    VerificationRelationship relationship,
  ) => switch (relationship) {
    VerificationRelationship.authentication => didDocument.authentication,
    VerificationRelationship.assertionMethod => didDocument.assertionMethod,
    VerificationRelationship.capabilityInvocation =>
      didDocument.capabilityInvocation,
    VerificationRelationship.capabilityDelegation =>
      didDocument.capabilityDelegation,
    VerificationRelationship.keyAgreement => didDocument.keyAgreement,
  };

  @override
  bool isAllowedAlgorithm(String algorithm) {
    return _isAlgorithmCompatibleWithJwk(_jwk, algorithm);
  }

  static bool _isAlgorithmCompatibleWithJwk(
    Map<String, dynamic> jwk,
    String algorithm,
  ) {
    if (jwk['kty'] == 'OKP' && jwk['crv'] == 'Ed25519') {
      return algorithm == 'EdDSA' || algorithm == 'Ed25519';
    }

    try {
      final jwtKey = JWTKey.fromJWK(jwk);
      return _isKeyCompatibleWithAlgorithm(jwtKey, algorithm);
    } catch (_) {
      return false;
    }
  }

  static bool _isKeyCompatibleWithAlgorithm(JWTKey key, String algorithm) {
    if (key is RSAPublicKey) {
      return [
        'RS256',
        'RS384',
        'RS512',
        'PS256',
        'PS384',
        'PS512',
      ].contains(algorithm);
    }
    if (key is ECPublicKey) {
      return ['ES256', 'ES384', 'ES512', 'ES256K'].contains(algorithm);
    }
    if (key is EdDSAPublicKey) {
      return algorithm == 'EdDSA';
    }
    if (key is SecretKey) {
      return ['HS256', 'HS384', 'HS512'].contains(algorithm);
    }
    return false;
  }

  @override
  bool verify(Uint8List data, Uint8List signature) {
    try {
      if (!_jwk.containsKey('kid')) {
        _jwk['kid'] = _kId;
      }

      if ((_jwk['kty'] == 'OKP' && _jwk['crv'] == 'Ed25519') ||
          (_jwk['alg'] == 'Ed25519')) {
        final publicKeyBytes = base64UrlNoPadDecode(_jwk['x']);
        return verifyEd25519Signature(publicKeyBytes, data, signature);
      }

      if (_jwk['crv'] == 'P-256K') {
        _jwk['crv'] = 'secp256k1';
      }

      final jwtKey = JWTKey.fromJWK(_jwk);

      return _verifyWithJWTKey(jwtKey, data, signature);
    } catch (_) {
      return false;
    }
  }

  bool _verifyWithJWTKey(JWTKey key, Uint8List data, Uint8List signature) {
    try {
      final algName = _algorithm.alg;
      if (algName == null) {
        return false;
      }
      final algorithm = JWTAlgorithm.fromName(algName);
      return algorithm.verify(key, data, signature);
    } catch (_) {
      return false;
    }
  }
}
