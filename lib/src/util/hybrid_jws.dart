import 'dart:convert';
import 'dart:typed_data';

import '../did/did_manager/verification_relationship.dart';
import '../did/did_resolver.dart';
import '../did/did_signer.dart';
import '../did/did_verifier.dart';
import '../key_pair/mldsa_key_pair.dart';
import '../types.dart';
import 'base64_util.dart';

/// One signature that [HybridJws.verify] accepted.
class HybridJwsSigner {
  /// The JOSE `alg` of the signature, for example `Ed25519` or `ML-DSA-65`.
  final String alg;

  /// The DID URL of the signing key (`kid`).
  final String kid;

  /// Whether the signature uses a post-quantum algorithm.
  final bool isPostQuantum;

  /// Creates a [HybridJwsSigner].
  const HybridJwsSigner({
    required this.alg,
    required this.kid,
    required this.isPostQuantum,
  });
}

/// The outcome of [HybridJws.verify].
class HybridJwsVerification {
  /// Whether the JWS satisfied the hybrid policy.
  final bool isValid;

  /// The raw payload bytes; only set when [isValid] is `true`.
  final Uint8List? payload;

  /// The accepted signatures; only populated when [isValid] is `true`.
  final List<HybridJwsSigner> signers;

  /// Why verification failed; `null` when [isValid] is `true`.
  final String? error;

  /// Creates a [HybridJwsVerification].
  const HybridJwsVerification._({
    required this.isValid,
    this.payload,
    this.signers = const [],
    this.error,
  });

  /// The payload decoded as a JSON object, or `null` if not [isValid] or the
  /// payload is not a JSON object.
  Map<String, dynamic>? get payloadJson {
    final bytes = payload;
    if (bytes == null) return null;
    try {
      final decoded = jsonDecode(utf8.decode(bytes));
      return decoded is Map<String, dynamic> ? decoded : null;
    } catch (_) {
      return null;
    }
  }
}

/// Hybrid (classical + post-quantum) JWS using the General JWS JSON
/// Serialization (RFC 7515 section 7.2).
///
/// The payload is signed twice, once with a classical key (Ed25519, ECDSA)
/// and once with an ML-DSA key. Each signature is an ordinary JWS signature
/// over `BASE64URL(protected) '.' BASE64URL(payload)` and is verified with its
/// own key from the DID document, so no composite key or new algorithm
/// identifier is involved.
///
/// [verify] requires **all** signatures to be valid and requires at least one
/// classical and at least one post-quantum signature. A JWS from which the
/// post-quantum signature was stripped (a downgrade attack) is rejected, and
/// so is one that carries only a post-quantum signature, because a hybrid
/// policy that accepts either defeats its purpose.
///
/// The IETF composite-signature drafts for JOSE bind both algorithms into a
/// single signature; that design is not implemented here because its
/// algorithm identifiers are still changing between draft revisions.
class HybridJws {
  HybridJws._();

  /// Signs [payload] with [classicalSigner] and [postQuantumSigner].
  ///
  /// Returns the General JWS JSON Serialization as a map with `payload` and
  /// `signatures`. [extraProtectedHeader] is added to both protected headers;
  /// `alg` and `kid` are always set from the signers.
  ///
  /// Throws [ArgumentError] if [classicalSigner] uses an ML-DSA scheme, if
  /// [postQuantumSigner] does not, or if a signer uses RSA.
  static Future<Map<String, dynamic>> sign({
    required Uint8List payload,
    required DidSigner classicalSigner,
    required DidSigner postQuantumSigner,
    Map<String, dynamic>? extraProtectedHeader,
  }) async {
    if (_isPostQuantum(classicalSigner.signatureScheme)) {
      throw ArgumentError.value(
        classicalSigner.signatureScheme.alg,
        'classicalSigner',
        'must use a classical signature scheme',
      );
    }
    if (!_isPostQuantum(postQuantumSigner.signatureScheme)) {
      throw ArgumentError.value(
        postQuantumSigner.signatureScheme.alg,
        'postQuantumSigner',
        'must use an ML-DSA signature scheme',
      );
    }
    if (classicalSigner.signatureScheme == SignatureScheme.rsa_pkcs1_sha256) {
      throw ArgumentError.value(
        classicalSigner.signatureScheme.alg,
        'classicalSigner',
        'RSA is not supported',
      );
    }

    final encodedPayload = base64UrlNoPadEncode(payload);
    final signatures = <Map<String, dynamic>>[];
    for (final signer in [classicalSigner, postQuantumSigner]) {
      final header = <String, dynamic>{
        ...?extraProtectedHeader,
        'alg': signer.signatureScheme.alg,
        'kid': signer.didKeyId,
      };
      final encodedHeader = base64UrlNoPadEncode(
        utf8.encode(jsonEncode(header)),
      );
      final signingInput = ascii.encode('$encodedHeader.$encodedPayload');
      signatures.add({
        'protected': encodedHeader,
        'signature': base64UrlNoPadEncode(await signer.sign(signingInput)),
      });
    }
    return {'payload': encodedPayload, 'signatures': signatures};
  }

  /// Signs a JSON object [payload]; see [sign].
  static Future<Map<String, dynamic>> signJson({
    required Map<String, dynamic> payload,
    required DidSigner classicalSigner,
    required DidSigner postQuantumSigner,
    Map<String, dynamic>? extraProtectedHeader,
  }) => sign(
    payload: Uint8List.fromList(utf8.encode(jsonEncode(payload))),
    classicalSigner: classicalSigner,
    postQuantumSigner: postQuantumSigner,
    extraProtectedHeader: extraProtectedHeader,
  );

  /// Verifies a hybrid [jws] in General JWS JSON Serialization.
  ///
  /// [expectedDids] are the DIDs the caller trusts to have signed: every
  /// signature's `kid` must belong to one of them. This binds both signatures
  /// to the expected identity. Without it, an attacker who can forge only the
  /// classical signature of a victim could pair it with a valid ML-DSA
  /// signature from a key they control and both signatures would verify. A
  /// did:key holds a single key, so a hybrid identity made of two did:keys
  /// needs both of its DIDs in the set.
  ///
  /// [didResolver] resolves the signers' DIDs (default: the universal
  /// resolver). [relationship] is the verification relationship every signing
  /// key must hold; pass the one matching what the signature proves, for
  /// example [VerificationRelationship.authentication] for a verifier
  /// authenticating a request. [allowedAlgorithms] restricts the accepted JOSE
  /// `alg` values (default: every supported non-RSA algorithm).
  ///
  /// Never throws for malformed or hostile input; check
  /// [HybridJwsVerification.isValid].
  static Future<HybridJwsVerification> verify(
    Map<String, dynamic> jws, {
    required Set<String> expectedDids,
    DidResolver? didResolver,
    VerificationRelationship? relationship,
    Set<String>? allowedAlgorithms,
  }) async {
    try {
      return await _verify(
        jws,
        expectedDids,
        didResolver,
        relationship,
        allowedAlgorithms,
      );
    } catch (e) {
      return HybridJwsVerification._(isValid: false, error: 'Invalid JWS: $e');
    }
  }

  static Future<HybridJwsVerification> _verify(
    Map<String, dynamic> jws,
    Set<String> expectedDids,
    DidResolver? didResolver,
    VerificationRelationship? relationship,
    Set<String>? allowedAlgorithms,
  ) async {
    HybridJwsVerification fail(String message) =>
        HybridJwsVerification._(isValid: false, error: message);

    final encodedPayload = jws['payload'];
    final rawSignatures = jws['signatures'];
    if (encodedPayload is! String || rawSignatures is! List) {
      return fail('payload and signatures are required');
    }
    if (rawSignatures.length < 2) {
      return fail('a hybrid JWS needs at least two signatures');
    }

    final accepted = <HybridJwsSigner>[];
    for (final raw in rawSignatures) {
      if (raw is! Map<String, dynamic>) return fail('malformed signature');
      final encodedHeader = raw['protected'];
      final encodedSignature = raw['signature'];
      if (encodedHeader is! String || encodedSignature is! String) {
        return fail('signature needs protected header and signature');
      }
      // Unprotected headers are not covered by the signature and are ignored.
      final header = jsonDecode(
        utf8.decode(base64UrlNoPadDecode(encodedHeader)),
      );
      if (header is! Map<String, dynamic>) return fail('malformed header');
      final alg = header['alg'];
      final kid = header['kid'];
      if (alg is! String || kid is! String) {
        return fail('protected header needs alg and kid');
      }
      if (allowedAlgorithms != null && !allowedAlgorithms.contains(alg)) {
        return fail('algorithm $alg is not allowed');
      }

      // Throws ArgumentError for `none`, symmetric and unknown algorithms.
      final scheme = SignatureScheme.fromAlg(alg);
      if (scheme == SignatureScheme.rsa_pkcs1_sha256) {
        return fail('algorithm $alg is not supported');
      }
      final did = Uri.parse(kid).removeFragment().toString();
      if (!expectedDids.contains(did)) {
        return fail('signer $did is not an expected signer');
      }

      final verifier = await DidVerifier.create(
        algorithm: scheme,
        issuerDid: did,
        kid: kid,
        didResolver: didResolver,
        relationship: relationship,
      );
      if (!verifier.isAllowedAlgorithm(alg)) {
        return fail('key $kid does not allow algorithm $alg');
      }
      final signingInput = ascii.encode('$encodedHeader.$encodedPayload');
      if (!verifier.verify(
        Uint8List.fromList(signingInput),
        base64UrlNoPadDecode(encodedSignature),
      )) {
        return fail('signature by $kid ($alg) is invalid');
      }
      accepted.add(
        HybridJwsSigner(
          alg: alg,
          kid: kid,
          isPostQuantum: _isPostQuantum(scheme),
        ),
      );
    }

    if (!accepted.any((s) => s.isPostQuantum)) {
      return fail('no valid post-quantum signature');
    }
    if (!accepted.any((s) => !s.isPostQuantum)) {
      return fail('no valid classical signature');
    }
    return HybridJwsVerification._(
      isValid: true,
      payload: base64UrlNoPadDecode(encodedPayload),
      signers: List.unmodifiable(accepted),
    );
  }

  static bool _isPostQuantum(SignatureScheme scheme) =>
      MlDsaParameterSet.forScheme(scheme) != null;
}
