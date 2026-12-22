import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';
import 'package:selective_disclosure_jwt/selective_disclosure_jwt.dart';

import '../../did/did_manager/verification_relationship.dart';
import '../../did/did_resolver.dart';
import '../../did/did_signer.dart';
import '../../did/public_key_utils.dart';
import '../../exceptions/ssi_exception.dart';
import '../../exceptions/ssi_exception_type.dart';
import '../../types.dart';
import '../../util/numeric_date.dart';
import '../models/parsed_vc.dart';
import '../models/sdjwt_signer_adapter.dart';
import '../models/v2/vc_data_model_v2.dart';
import '../parsers/sdjwt_parser.dart';
import '../suites/vc_suite.dart';
import 'enveloped_vc_suite.dart';
import 'sdjwt_did_verifier.dart';
import 'sdjwt_key_binding_options.dart';

/// Suite for working with W3C VC Data Model v2 credentials in SD-JWT format.
///
/// Provides methods to parse, validate, and issue Verifiable Credentials
/// represented as Selective Disclosure JWT (SD-JWT) according to the
/// W3C Data Model v2 specification.
final class SdJwtDm2Suite
    with SdJwtParser
    implements
        VerifiableCredentialSuite<String, VcDataModelV2, SdJwtDataModelV2> {
  /// Checks if the SD-JWT payload represents a valid VC Data Model v2 structure.
  ///
  /// [data] - The SD-JWT structure to validate.
  ///
  /// Returns true if the payload contains a context array with the required
  /// VC Data Model v2 context URL.
  @override
  bool hasValidPayload(SdJwt data) {
    final context = data.payload[VcDataModelV2Key.context.key];
    return (context is List) && context.contains(dmV2ContextUrl);
  }

  /// Determines if the provided input can be parsed by this suite.
  ///
  /// [input] - The data to check for parseability.
  ///
  /// Returns true if the input is a String and can be decoded as an SD-JWT.
  @override
  bool canParse(Object input) {
    if (input is! String) return false;
    return canDecode(input);
  }

  /// Parses the input string into an SD-JWT data model.
  ///
  /// [input] - The string to parse as an SD-JWT credential.
  ///
  /// Returns a parsed SD-JWT credential model.
  ///
  /// Throws [SsiException] if the input is not a String.
  @override
  SdJwtDataModelV2 parse(Object input) {
    if (input is! String) {
      throw SsiException(
        message: 'Only String is supported',
        code: SsiExceptionType.invalidEncoding.code,
      );
    }

    return SdJwtDataModelV2.fromSdJwt(decode(input));
  }

  /// Attempts to parse the [input] and returns the result if successful, null otherwise.
  ///
  /// This method combines validation and parsing in one step to avoid redundant operations.
  @override
  SdJwtDataModelV2? tryParse(Object input) {
    if (!canParse(input)) return null;

    try {
      return parse(input);
    } catch (e) {
      return null;
    }
  }

  @override
  Map<String, dynamic> present(SdJwtDataModelV2 input) =>
      EnvelopedVcDm2Suite().present(input);

  /// Issues a new SD-JWT credential by signing the VC with the provided signer.
  ///
  /// [unsignedData] - The credential to be issued.
  /// [signer] - The DID signer used to sign the credential.
  /// [disclosureFrame] - (optional) Defines which fields in the VC should be selectively disclosable.
  /// A map structure that specifies which parts of the credential should be
  /// made available for selective disclosure.
  /// [hasher] - (optional) Hasher implementation for generating disclosure digests.
  /// Defaults to SHA-256 algorithm for hashing if not specified.
  /// [holderPublicKey] - (optional) The holder's public key for binding the credential to the holder.
  /// Used for key binding to ensure the credential can only be presented
  /// by the intended holder.
  ///
  /// Returns a parsed SD-JWT credential with appropriate signatures and disclosures.
  ///
  /// Throws [SsiException] if the credential is invalid or if signing fails.
  Future<SdJwtDataModelV2> issue({
    required VcDataModelV2 unsignedData,
    required DidSigner signer,
    Map<String, dynamic>? disclosureFrame,
    Hasher<String, String>? hasher,
    SdPublicKey? holderPublicKey,
  }) async {
    final payload = unsignedData.toJson();

    if (signer.did != unsignedData.issuer.id.toString()) {
      throw SsiException(
        message: 'Issuer mismatch',
        code: SsiExceptionType.invalidJson.code,
      );
    }

    final jwtClaims = <String, dynamic>{};

    final validUntil = payload.remove(VcDataModelV2Key.validUntil.key);
    if (validUntil != null) {
      jwtClaims['exp'] =
          (DateTime.parse(validUntil as String).millisecondsSinceEpoch / 1000)
              .floor();
    }

    final validFrom = payload.remove(VcDataModelV2Key.validFrom.key);
    if (validFrom != null) {
      jwtClaims['nbf'] =
          (DateTime.parse(validFrom as String).millisecondsSinceEpoch / 1000)
              .floor();
    }

    jwtClaims['iat'] = (DateTime.now().millisecondsSinceEpoch / 1000).floor();
    jwtClaims.addAll(payload);

    disclosureFrame ??= _getDefaultDisclosureFrame(payload);

    // Validate that mandatory claims are not made selectively disclosable
    _validateMandatoryClaims(disclosureFrame, payload);

    final jwtSigner = _createSdJwtSigner(signer);
    final handler = SdJwtHandlerV1();

    try {
      final sdJwt = handler.sign(
        claims: jwtClaims,
        disclosureFrame: disclosureFrame,
        signer: jwtSigner,
        hasher: hasher ?? Base64EncodedOutputHasher.base64Sha256,
        holderPublicKey: holderPublicKey,
      );
      return SdJwtDataModelV2.fromSdJwt(await sdJwt);
    } catch (e, stacktrace) {
      Error.throwWithStackTrace(
        SsiException(
          message: 'Failed to issue SD-JWT credential: ${e.toString()}',
          code: SsiExceptionType.invalidVC.code,
          originalMessage: e.toString(),
        ),
        stacktrace,
      );
    }
  }

  /// Verifies the cryptographic integrity of the credential.
  ///
  /// [input] - The SD-JWT credential to verify.
  /// [didResolver] - Optional custom DID resolver for offline/test verification.
  ///
  /// Returns true only if:
  /// - the issuer-signed JWT carries a valid signature from a key that the
  ///   issuer DID lists under `assertionMethod`;
  /// - `exp` and `nbf`, when present, are numeric dates that hold at
  ///   `getNow()`;
  /// - when the credential is bound to a holder key (`cnf` claim), a key
  ///   binding JWT is attached and is valid for that key and for the
  ///   disclosures presented.
  ///
  /// The key binding JWT is checked for its type, signature, `sd_hash` and
  /// time claims: its `iat` may be at most [SdJwtKeyBindingOptions.maxAge]
  /// old and at most [SdJwtKeyBindingOptions.clockSkew] in the future (5
  /// minutes each by default). When
  /// [SdJwtKeyBindingOptions.expectedAudience] or
  /// [SdJwtKeyBindingOptions.expectedNonce] is set in [keyBinding], the key
  /// binding JWT's `aud` or `nonce` must equal it; pass the values of your
  /// own presentation request to stop a captured presentation from being
  /// replayed to another verifier or for another request. [keyBinding] has
  /// no effect on a credential without a key binding.
  ///
  /// Returns `false` for an expired or not yet valid credential, a bad
  /// issuer signature, or a missing or invalid key binding JWT.
  ///
  /// Throws [SsiException] for a non-numeric `exp` or `nbf`, a non-string
  /// `kid`, a header `jwk` that is not the issuer's key, a signing key the
  /// issuer does not list under `assertionMethod`, or a DID document that
  /// cannot be resolved. Throws [ArgumentError] for an unsupported `alg`,
  /// including `none` and symmetric algorithms, and for a negative
  /// [SdJwtKeyBindingOptions.clockSkew].
  @override
  Future<bool> verifyIntegrity(
    SdJwtDataModelV2 input, {
    DateTime Function() getNow = DateTime.now,
    DidResolver? didResolver,
    SdJwtKeyBindingOptions keyBinding = const SdJwtKeyBindingOptions(),
  }) async {
    if (keyBinding.clockSkew.isNegative) {
      // A negative skew would refuse every fresh key binding JWT and look
      // like a bad signature; report the misconfiguration instead.
      throw ArgumentError.value(
        keyBinding.clockSkew,
        'keyBinding.clockSkew',
        'must not be negative',
      );
    }
    final sdJwt = input.sdJwt;
    final alg = sdJwt.header['alg'];
    if (alg is! String) throw _invalidSdJwt('SD-JWT alg is missing');
    // Throws ArgumentError for `none`, symmetric and unknown algorithms.
    final algorithm = SignatureScheme.fromAlg(alg);

    final now = getNow();
    final exp = sdJwt.payload['exp'];
    final nbf = sdJwt.payload['nbf'];
    if ((exp != null && !isNumericDate(exp)) ||
        (nbf != null && !isNumericDate(nbf))) {
      throw _invalidSdJwt('SD-JWT exp or nbf is not a NumericDate');
    }
    if (exp != null && now.isAfter(fromNumericDate(exp as num))) {
      return false;
    }
    if (nbf != null && now.isBefore(fromNumericDate(nbf as num))) {
      return false;
    }

    final kid = sdJwt.header['kid'];
    if (kid != null && kid is! String) {
      throw _invalidSdJwt('SD-JWT kid is not a string');
    }

    final verifier = await SdJwtDidVerifier.create(
      algorithm: algorithm,
      kid: kid as String?,
      issuerDid: input.issuer.id.toString(),
      didResolver: didResolver,
      // Only a key the issuer lists for assertions may sign credentials.
      relationship: VerificationRelationship.assertionMethod,
    );

    // Validate header JWK if present (defense-in-depth)
    final headerJwk = sdJwt.header['jwk'];
    if (headerJwk != null &&
        (headerJwk is! Map<String, dynamic> ||
            !areJwksEqual(headerJwk, verifier.jwk))) {
      throw SsiException(
        message: 'Header JWK does not match the public key from DID document',
        code: SsiExceptionType.invalidVC.code,
      );
    }

    // Check the issuer signature here. selective_disclosure_jwt 1.1.1 marks
    // the JWS as verified without looking at the result of its signature
    // check, so its status cannot be relied on for this.
    if (!verifier.isAllowedAlgorithm(alg) ||
        !_verifyJwsSignature(sdJwt.jwsString, verifier)) {
      return false;
    }

    // A credential bound to a holder key (`cnf`) is only valid when
    // presented with a key binding JWT signed by that key. A key binding JWT
    // without `cnf` cannot be checked and is rejected too.
    final isHolderBound = sdJwt.payload.containsKey('cnf');
    final kbJwt = sdJwt.kbString;
    if (kbJwt == null || kbJwt.isEmpty) {
      // A holder checking its own credential may waive the key binding JWT.
      return !isHolderBound || !keyBinding.requireKeyBinding;
    }
    if (!isHolderBound) return false;

    return _verifyKeyBinding(sdJwt, kbJwt, now, keyBinding);
  }

  static SsiException _invalidSdJwt(String message) =>
      SsiException(message: message, code: SsiExceptionType.invalidVC.code);

  /// Asymmetric algorithms accepted for key binding JWTs.
  static const _kbAlgorithms = {
    'ES256',
    'ES384',
    'ES512',
    'ES256K',
    'EdDSA',
    'RS256',
    'RS384',
    'RS512',
    'PS256',
    'PS384',
    'PS512',
  };

  /// Verifies the key binding JWT [kbJwt] of [sdJwt] (SD-JWT §4.3, §7.3):
  /// `typ` is `kb+jwt`, the signature is by the `cnf.jwk` key, `iat` is a
  /// NumericDate at most [SdJwtKeyBindingOptions.clockSkew] in the future
  /// and at most [SdJwtKeyBindingOptions.maxAge] old, `exp` (if any) has not
  /// passed, `aud` and `nonce` equal the
  /// expected values in [options] when those are given, and `sd_hash` is the hash of the
  /// presented SD-JWT.
  ///
  /// This is done here rather than by selective_disclosure_jwt 1.1.1, which
  /// requires an `exp` that its own presentation code never sets and hashes
  /// the key binding JWT into `sd_hash`.
  static bool _verifyKeyBinding(
    SdJwt sdJwt,
    String kbJwt,
    DateTime now,
    SdJwtKeyBindingOptions options,
  ) {
    try {
      final parts = kbJwt.split('.');
      if (parts.length != 3) return false;
      final header = _decodeJsonObject(parts[0]);
      final claims = _decodeJsonObject(parts[1]);
      if (header == null || claims == null) return false;

      if (header['typ'] != 'kb+jwt') return false;
      final alg = header['alg'];
      if (alg is! String || !_kbAlgorithms.contains(alg)) return false;

      final cnf = sdJwt.payload['cnf'];
      final holderJwk = cnf is Map<String, dynamic> ? cnf['jwk'] : null;
      if (holderJwk is! Map<String, dynamic>) return false;

      final holderVerifier = SDKeyVerifier(
        SdPublicKey(holderJwk, SdJwtSignAlgorithm.fromString(alg)),
      );
      final signature = base64Url.decode(base64Url.normalize(parts[2]));
      if (!holderVerifier.verify(
        Uint8List.fromList(ascii.encode('${parts[0]}.${parts[1]}')),
        Uint8List.fromList(signature),
      )) {
        return false;
      }

      final iat = claims['iat'];
      if (!isNumericDate(iat)) return false;
      final issuedAt = fromNumericDate(iat as num);
      if (issuedAt.isAfter(now.add(options.clockSkew)) ||
          issuedAt.isBefore(now.subtract(options.maxAge))) {
        return false;
      }
      final expectedAudience = options.expectedAudience;
      if (expectedAudience != null && claims['aud'] != expectedAudience) {
        return false;
      }
      final expectedNonce = options.expectedNonce;
      if (expectedNonce != null && claims['nonce'] != expectedNonce) {
        return false;
      }
      final exp = claims['exp'];
      if (exp != null &&
          (!isNumericDate(exp) || now.isAfter(fromNumericDate(exp as num)))) {
        return false;
      }

      final sdAlg = sdJwt.payload['_sd_alg'] ?? 'sha-256';
      if (sdAlg != 'sha-256') return false;
      final serialized = sdJwt.serialized;
      final presented = serialized.endsWith(kbJwt)
          ? serialized.substring(0, serialized.length - kbJwt.length)
          : serialized;
      final expectedSdHash = base64Url
          .encode(sha256.convert(ascii.encode(presented)).bytes)
          .replaceAll('=', '');
      return claims['sd_hash'] == expectedSdHash;
    } catch (_) {
      return false;
    }
  }

  static Map<String, dynamic>? _decodeJsonObject(String segment) {
    final decoded = jsonDecode(
      utf8.decode(base64Url.decode(base64Url.normalize(segment))),
    );
    return decoded is Map<String, dynamic> ? decoded : null;
  }

  static bool _verifyJwsSignature(String jws, SdJwtDidVerifier verifier) {
    final parts = jws.split('.');
    if (parts.length != 3) return false;
    try {
      final signingInput = ascii.encode('${parts[0]}.${parts[1]}');
      final signature = base64Url.decode(base64Url.normalize(parts[2]));
      return verifier.verify(
        Uint8List.fromList(signingInput),
        Uint8List.fromList(signature),
      );
    } catch (_) {
      return false;
    }
  }

  /// Creates a default disclosure frame if none is provided.
  ///
  /// [payload] - The credential payload.
  ///
  /// Returns a disclosure frame that makes all credential subject fields
  /// selectively disclosable.
  Map<String, dynamic> _getDefaultDisclosureFrame(
    Map<String, dynamic> payload,
  ) {
    final credentialSubject = payload['credentialSubject'] as dynamic;
    if (credentialSubject != null &&
        credentialSubject is Map &&
        credentialSubject.isNotEmpty) {
      return {
        'credentialSubject': {'_sd': credentialSubject.keys.toList()},
      };
    } else {
      return {};
    }
  }
}

/// Validates that mandatory claims are not made selectively disclosable.
///
/// According to W3C VC Data Model v2 specification for SD-JWT credentials,
/// certain fields MUST be disclosed by default and MUST NOT be selectively disclosable:
/// - @context
/// - type
/// - credentialSchema (if present)
/// - credentialStatus (if present)
/// - issuer
///
/// [disclosureFrame] - The disclosure frame to validate.
/// [payload] - The credential payload.
///
/// Throws [SsiException] if any mandatory claim is found in the disclosure frame.
void _validateMandatoryClaims(
  Map<String, dynamic> disclosureFrame,
  Map<String, dynamic> payload,
) {
  // List of mandatory top-level claims that must not be selectively disclosable
  final mandatoryClaims = ['@context', 'type', 'issuer'];

  // Optional mandatory claims (only mandatory if present in the credential)
  final optionalMandatoryClaims = ['credentialSchema', 'credentialStatus'];

  // Check top-level _sd array
  if (disclosureFrame.containsKey('_sd')) {
    final sdArray = disclosureFrame['_sd'];
    if (sdArray is List) {
      // Check for mandatory claims in top-level _sd
      for (final claim in mandatoryClaims) {
        if (sdArray.contains(claim)) {
          throw SsiException(
            message:
                'Mandatory claim "$claim" MUST NOT be selectively disclosable',
            code: SsiExceptionType.invalidVC.code,
          );
        }
      }

      // Check for optional mandatory claims (only if they exist in payload)
      for (final claim in optionalMandatoryClaims) {
        if (payload.containsKey(claim) && sdArray.contains(claim)) {
          throw SsiException(
            message:
                'Mandatory claim "$claim" MUST NOT be selectively disclosable when present',
            code: SsiExceptionType.invalidVC.code,
          );
        }
      }
    }
  }

  // Check nested objects for mandatory claims
  // credentialSchema and credentialStatus must not have any fields selectively disclosed
  for (final mandatoryField in optionalMandatoryClaims) {
    if (disclosureFrame.containsKey(mandatoryField) &&
        payload.containsKey(mandatoryField)) {
      final fieldFrame = disclosureFrame[mandatoryField];
      if (fieldFrame is Map<String, dynamic> && fieldFrame.containsKey('_sd')) {
        throw SsiException(
          message:
              'Fields within mandatory claim "$mandatoryField" MUST NOT be selectively disclosable',
          code: SsiExceptionType.invalidVC.code,
        );
      }
    }
  }
}

/// Creates an SD-JWT signer from a DID signer.
///
/// [signer] - The DID signer to wrap.
///
/// Returns a Signer implementation for SD-JWT operations.
Signer _createSdJwtSigner(DidSigner signer) {
  return SdJwtSignerAdapter(signer);
}

String _numericDateToIso(Object value, String claim) {
  if (!isNumericDate(value)) {
    throw SsiException(
      message: 'Invalid JWT claim `$claim`: expected a NumericDate',
      code: SsiExceptionType.invalidVC.code,
    );
  }
  return fromNumericDate(value as num).toIso8601String();
}

/// Converts JWT standard claims back to VC Data Model v2 format.
///
/// [claims] - The JWT claims to convert.
///
/// Returns a map with JWT claims converted to VC format.
Map<String, dynamic> _convertJwtClaimsToVc(Map<String, dynamic> claims) {
  final vcClaims = Map<String, dynamic>.from(claims);

  final exp = vcClaims.remove('exp');
  if (exp != null) {
    vcClaims[VcDataModelV2Key.validUntil.key] = _numericDateToIso(exp, 'exp');
  }

  final nbf = vcClaims.remove('nbf');
  if (nbf != null) {
    vcClaims[VcDataModelV2Key.validFrom.key] = _numericDateToIso(nbf, 'nbf');
  }

  vcClaims.remove('iat');

  return vcClaims;
}

/// A [VcDataModelV2] backed by an SD-JWT credential structure.
///
/// Represents a Verifiable Credential in the W3C Data Model v2 format
/// issued and managed as a Selective Disclosure JWT (SD-JWT).
class SdJwtDataModelV2 extends VcDataModelV2
    implements ParsedVerifiableCredential<String> {
  /// The underlying [SdJwt] object representing the signed credential.
  final SdJwt sdJwt;

  /// Creates an [SdJwtDataModelV2] from a parsed [SdJwt] object.
  SdJwtDataModelV2.fromSdJwt(this.sdJwt)
    : super.clone(VcDataModelV2.fromJson(_convertJwtClaimsToVc(sdJwt.claims)));

  @override
  String get serialized => sdJwt.serialized;

  /// Returns the header section of the SD-JWT.
  Map<String, dynamic> get header => sdJwt.header;

  /// Returns the set of selective disclosure claims (disclosures).
  Set<Disclosure> get disclosures => Set.unmodifiable(sdJwt.disclosures);
}
