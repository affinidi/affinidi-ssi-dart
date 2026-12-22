import 'dart:typed_data';

import 'package:dart_jsonwebtoken/dart_jsonwebtoken.dart';
import 'package:meta/meta.dart';

import '../exceptions/ssi_exception.dart';
import '../exceptions/ssi_exception_type.dart';
import '../key_pair/ed25519_verifier.dart';
import '../key_pair/mldsa_key_pair.dart'
    show MlDsaParameterSet, verifyMlDsaSignature;
import '../types.dart';
import '../util/base64_util.dart';
import 'did_document/index.dart';
import 'did_manager/verification_relationship.dart';
import 'did_resolver.dart';
import 'public_key_utils.dart';
import 'universal_did_resolver.dart';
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
  /// [kid] - The key ID to use for verification. When omitted, the first
  ///   key listed under [relationship] is used, or under assertionMethod when
  ///   [relationship] is `null`.
  /// [didResolver] - Optional DID resolver instance. If not provided, uses the default UniversalDIDResolver.
  /// [relationship] - The verification relationship the key must hold: the
  ///   key must be listed under it in the DID document, for example
  ///   [VerificationRelationship.assertionMethod] for a key that signs
  ///   credentials or [VerificationRelationship.authentication] for a key
  ///   that signs presentations or proves control of the DID.
  ///
  /// **When [relationship] is `null`, any verification method of the DID
  /// document is accepted**, including keys the DID controller authorised
  /// only for key agreement or for another purpose. Pass the relationship
  /// that matches what the signature is meant to prove whenever the
  /// signature comes from untrusted input. The library's own credential and
  /// presentation verifiers always pass one.
  ///
  /// Returns a new [DidVerifier] instance.
  ///
  /// Throws [SsiException] if there is an error resolving the DID document,
  /// if the key is not listed under [relationship], or if [issuerDid] or
  /// [kid] carries a query (see [findVerificationMethod]).
  static Future<DidVerifier> create({
    required SignatureScheme algorithm,
    required String issuerDid,
    String? kid,
    DidResolver? didResolver,
    VerificationRelationship? relationship,
  }) async {
    refuseDidUrlQuery(issuerDid, kid);
    final resolver = didResolver ?? UniversalDIDResolver.defaultResolver;
    final didDocument = await resolver.resolveDid(issuerDid);
    final defaultRelationship =
        relationship ?? VerificationRelationship.assertionMethod;
    final kidToUse =
        kid ??
        _relationshipMethods(didDocument, defaultRelationship).firstOrNull?.id;

    if (kidToUse == null) {
      throw SsiException(
        message:
            'No key ID provided and no ${defaultRelationship.name} method found in DID Document for $issuerDid',
        code: SsiExceptionType.invalidDidDocument.code,
      );
    }

    final verificationMethod = findVerificationMethod(
      didDocument,
      issuerDid: issuerDid,
      kid: kidToUse,
      relationship: relationship,
    );

    final jwk = verificationMethod.asJwk();
    final jwkMap = Map<String, dynamic>.from(jwk.toJson());

    if (!_isAlgorithmCompatibleWithJwk(jwkMap, algorithm.alg ?? '')) {
      throw SsiException(
        message:
            'Algorithm ${algorithm.alg} is not compatible with the key type in the verification method',
        code: SsiExceptionType.invalidDidDocument.code,
      );
    }

    return DidVerifier._(algorithm, kidToUse, jwkMap);
  }

  /// Finds the verification method [kid] in [didDocument], the resolved
  /// document of [issuerDid], and checks that it holds [relationship] when
  /// one is given.
  ///
  /// Ids are compared in full after resolving relative ids (`#key-1`)
  /// against the document id, so a key of another DID that happens to share
  /// a fragment does not match. A key also holds [relationship] when the
  /// relationship lists another verification method with the same public
  /// key (did:peer:2, for example, lists one key once per purpose).
  ///
  /// When [relationship] is `null`, any verification method of the document
  /// is returned; see [create].
  ///
  /// [issuerDid] and [kid] must not carry a query: a query such as
  /// `?versionId=` makes a resolver return an earlier version of the DID
  /// document, so a key rotated out since could still sign as the issuer.
  ///
  /// Throws [SsiException] with code
  /// [SsiExceptionType.invalidDidDocument] if the key is not found, does
  /// not hold [relationship], or [issuerDid] or [kid] carries a query.
  @internal
  static VerificationMethod findVerificationMethod(
    DidDocument didDocument, {
    required String issuerDid,
    required String kid,
    VerificationRelationship? relationship,
  }) {
    refuseDidUrlQuery(issuerDid, kid);
    final documentId = didDocument.id.isEmpty ? issuerDid : didDocument.id;
    var wanted = _absoluteId(kid, documentId);
    // A key named through the issuer DID belongs to the resolved document
    // even when the document spells its own id differently.
    if (documentId != issuerDid && wanted.startsWith('$issuerDid#')) {
      wanted = '$documentId${wanted.substring(issuerDid.length)}';
    }
    bool matchesKid(VerificationMethod method) =>
        _absoluteId(method.id, documentId) == wanted;

    final verificationMethod = didDocument.verificationMethod.firstWhere(
      matchesKid,
      orElse: () => throw SsiException(
        message:
            'Verification method with id $kid not found in DID Document for $issuerDid',
        code: SsiExceptionType.invalidDidDocument.code,
      ),
    );

    if (relationship == null) return verificationMethod;

    // Key types without JWK comparison, such as ML-DSA, read as unequal
    // JWKs, so the multikey comparison runs whenever the JWKs do not match.
    bool holdsSameKey(VerificationMethod method) =>
        (_sameJwk(method, verificationMethod) ?? false) ||
        _sameMultiKey(method, verificationMethod);

    if (!_relationshipMethods(
      didDocument,
      relationship,
    ).any((method) => matchesKid(method) || holdsSameKey(method))) {
      throw SsiException(
        message:
            'Verification method $kid is not authorized for ${relationship.name} in DID Document for $issuerDid',
        code: SsiExceptionType.invalidDidDocument.code,
      );
    }
    return verificationMethod;
  }

  /// Throws [SsiException] with code [SsiExceptionType.invalidDidDocument]
  /// if [issuerDid] or [kid] carries a query; see [findVerificationMethod].
  @internal
  static void refuseDidUrlQuery(String issuerDid, String? kid) {
    for (final didUrl in [issuerDid, ?kid]) {
      if (didUrl.contains('?')) {
        throw SsiException(
          message:
              'DID URL $didUrl has a query; signatures are verified only '
              'against the current DID document',
          code: SsiExceptionType.invalidDidDocument.code,
        );
      }
    }
  }

  /// The absolute form of verification method [id] within the DID document
  /// [documentId]: `#key-1` and `key-1` become `<documentId>#key-1`.
  static String _absoluteId(String id, String documentId) {
    if (id.startsWith('#')) return '$documentId$id';
    if (id.startsWith('did:')) return id;
    return '$documentId#$id';
  }

  /// Whether [first] and [second] hold the same public key as JWKs, or
  /// `null` if either cannot be read as a JWK.
  static bool? _sameJwk(VerificationMethod first, VerificationMethod second) {
    try {
      return areJwksEqual(
        Map<String, dynamic>.from(first.asJwk().toJson()),
        Map<String, dynamic>.from(second.asJwk().toJson()),
      );
    } catch (_) {
      return null;
    }
  }

  /// Whether [first] and [second] hold the same multikey, for keys without
  /// a JWK form such as ML-DSA.
  static bool _sameMultiKey(
    VerificationMethod first,
    VerificationMethod second,
  ) {
    try {
      final firstKey = first.asMultiKey();
      final secondKey = second.asMultiKey();
      if (firstKey.length != secondKey.length) return false;
      for (var index = 0; index < firstKey.length; index++) {
        if (firstKey[index] != secondKey[index]) return false;
      }
      return true;
    } catch (_) {
      return false;
    }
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

  /// The ML-DSA parameter set of [jwk] when it is an AKP key as produced by
  /// `multiKeyToJwk` (`kty` `AKP`, `alg` `ML-DSA-xx`, public key in `pub`),
  /// otherwise `null`.
  static MlDsaParameterSet? _mlDsaParameterSet(Map<String, dynamic> jwk) =>
      jwk['kty'] == 'AKP' && jwk['pub'] is String && jwk['alg'] is String
      ? MlDsaParameterSet.forAlg(jwk['alg'] as String)
      : null;

  static bool _isAlgorithmCompatibleWithJwk(
    Map<String, dynamic> jwk,
    String algorithm,
  ) {
    if (jwk['kty'] == 'OKP' && jwk['crv'] == 'Ed25519') {
      return algorithm == 'EdDSA' || algorithm == 'Ed25519';
    }

    final mlDsa = _mlDsaParameterSet(jwk);
    if (mlDsa != null) {
      return algorithm == mlDsa.name;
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

      final mlDsa = _mlDsaParameterSet(_jwk);
      if (mlDsa != null) {
        // JOSE ML-DSA (AKP key type): the signature scheme must be the key's
        // own parameter set, so neither a classical scheme nor another ML-DSA
        // level can ever be checked against this key.
        if (_algorithm != mlDsa.scheme) return false;
        return verifyMlDsaSignature(
          mlDsa,
          base64UrlNoPadDecode(_jwk['pub'] as String),
          data,
          signature,
        );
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
