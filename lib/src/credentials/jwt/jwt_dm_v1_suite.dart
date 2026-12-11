import 'dart:convert';
import 'dart:developer' as developer;
import 'dart:typed_data';

import '../../did/did_manager/verification_relationship.dart';
import '../../did/did_resolver.dart';
import '../../did/did_signer.dart';
import '../../did/did_verifier.dart';
import '../../did/public_key_utils.dart';
import '../../exceptions/ssi_exception.dart';
import '../../exceptions/ssi_exception_type.dart';
import '../../types.dart';
import '../../util/base64_util.dart';
import '../../util/jwt_util.dart';
import '../../util/numeric_date.dart';
import '../credentials.dart';

part 'jwt_data_model_v1.dart';

/// Options for configuring JWT issuance or parsing.
class JwtOptions {}

/// Class to parse and convert JWT token strings into a [VerifiableCredential]
final class JwtDm1Suite
    with JwtParser
    implements
        VerifiableCredentialSuite<String, VcDataModelV1, JwtVcDataModelV1> {
  /// Checks if the [data] provided matches the right criteria to attempt a parse
  /// [data] must be a valid jwt string with a header a payload and a signature
  @override
  bool canParse(Object data) {
    if (data is! String) return false;

    return canDecode(data);
  }

  /// Attempts to parse [data] and return a [VerifiableCredential]
  /// It can throw in case the data cannot be converted to a valid [VerifiableCredential]
  @override
  JwtVcDataModelV1 parse(Object data) {
    if (data is! String) {
      throw SsiException(
        message: 'Only String is supported',
        code: SsiExceptionType.invalidEncoding.code,
      );
    }

    final jws = decode(data);
    return JwtVcDataModelV1.fromJws(jws);
  }

  /// Attempts to parse the [data] and returns the result if successful, null otherwise.
  ///
  /// This method combines validation and parsing in one step
  @override
  JwtVcDataModelV1? tryParse(Object data) {
    if (!canParse(data)) return null;

    try {
      return parse(data);
    } catch (e) {
      developer.log(
        'JWT VC parsing failed',
        level: 500, // FINE
        error: e,
      );
      return null;
    }
  }

  /// Issues a signed [JwtVcDataModelV1] from a [VcDataModelV1] using a DidSigner.
  ///
  /// Optionally takes options for JWT issuance configuration.
  Future<JwtVcDataModelV1> issue({
    required VcDataModelV1 unsignedData,
    required DidSigner signer,
  }) async {
    if (signer.did != unsignedData.issuer.id.toString()) {
      throw SsiException(
        message: 'Issuer mismatch',
        code: SsiExceptionType.invalidJson.code,
      );
    }

    final jwtUtil = JwtUtil(signer);
    final (header, payload) = JwtVcDataModelV1.vcToJws(
      unsignedData.toJson(),
      signer,
    );
    final result = await jwtUtil.signJwt(header, payload);
    final jws = Jws(
      header: header,
      payload: payload,
      signature: result.signature,
      serialized: result.serialized,
    );

    return JwtVcDataModelV1.fromJws(jws);
  }

  /// Verifies the issuer signature and `exp` of [input].
  ///
  /// Returns `false` for an expired token, an issuer that does not match the
  /// signing key's DID, or a bad signature.
  ///
  /// Throws [SsiException] for a malformed token (wrong number of segments,
  /// a header or payload that is not base64url JSON, a signature that is not
  /// base64url, a non-numeric `exp`), a
  /// header `jwk` that is not the issuer's key, a signing key the issuer does
  /// not list under `assertionMethod`, or a DID document that cannot be
  /// resolved. Throws [ArgumentError] for an unsupported `alg`, including
  /// `none` and symmetric algorithms.
  @override
  Future<bool> verifyIntegrity(
    JwtVcDataModelV1 input, {
    DateTime Function() getNow = DateTime.now,
    DidResolver? didResolver,
  }) async {
    final segments = input.serialized.split('.');

    if (segments.length != 3) throw _invalidJwt('Invalid JWT');

    var now = getNow();
    final exp = input.jws.payload['exp'];
    if (exp != null && !isNumericDate(exp)) {
      throw _invalidJwt('JWT exp is not a NumericDate');
    }
    if (exp != null && now.isAfter(fromNumericDate(exp as num))) {
      return false;
    }

    final encodedHeader = segments[0];
    final encodedPayload = segments[1];
    final encodedSignature = segments[2];

    final Object? decodedHeader;
    final Object? payload;
    final Uint8List signature;
    try {
      decodedHeader = jsonDecode(
        utf8.decode(base64UrlNoPadDecode(encodedHeader)),
      );
      // Decode the payload again instead of reading `input.jws.payload`:
      // parsing overwrites `vc.issuer` with `iss`, so the parsed payload
      // always shows the two agreeing. Only the raw token shows whether they
      // differ.
      payload = jsonDecode(utf8.decode(base64UrlNoPadDecode(encodedPayload)));
      signature = base64UrlNoPadDecode(encodedSignature);
    } on FormatException {
      throw _invalidJwt(
        'JWT header, payload or signature is not valid base64url',
      );
    }
    if (decodedHeader is! Map<String, dynamic> ||
        payload is! Map<String, dynamic>) {
      throw _invalidJwt('JWT header or payload is not a JSON object');
    }

    final toSign = ascii.encode('$encodedHeader.$encodedPayload');

    final kid = decodedHeader['kid'];
    if (kid is! String || Uri.tryParse(kid) == null) return false;
    // A query on the kid (for example `?versionTime=`) makes a resolver read
    // another version of the DID document, so a key that was rotated out could
    // sign as the current issuer. Only a plain DID URL is accepted.
    if (kid.contains('?')) return false;
    // One string, used both for the issuer comparison and for the resolver.
    final signingKeyDid = Uri.parse(kid).removeFragment().toString();

    // The object form of `iss` ({"id": ...}) is accepted because credentials
    // issued that way exist (see the Ed25519 fixture); anything else is not.
    final iss = payload['iss'];
    final issuerFromIss = _issuerId(iss);
    if (iss != null && issuerFromIss == null) return false;
    final vcClaim = payload['vc'];
    final embeddedIssuer = vcClaim is Map<String, dynamic>
        ? vcClaim['issuer']
        : null;
    final embeddedIssuerId = _issuerId(embeddedIssuer);
    if (embeddedIssuer != null && embeddedIssuerId == null) return false;
    final issuerIds = {issuerFromIss, embeddedIssuerId}..remove(null);
    if (issuerIds.length != 1 || issuerIds.single != signingKeyDid) {
      return false;
    }

    final alg = decodedHeader['alg'];
    if (alg is! String) throw _invalidJwt('JWT alg is missing');
    // Throws ArgumentError for `none`, symmetric and unknown algorithms.
    final algorithm = SignatureScheme.fromAlg(alg);

    final verifier = await DidVerifier.create(
      algorithm: algorithm,
      kid: kid,
      issuerDid: signingKeyDid,
      didResolver: didResolver,
      // Only a key the issuer lists for assertions may sign credentials.
      relationship: VerificationRelationship.assertionMethod,
    );

    // Validate header JWK if present (defense-in-depth)
    final headerJwk = decodedHeader['jwk'];
    if (headerJwk != null &&
        (headerJwk is! Map<String, dynamic> ||
            !areJwksEqual(headerJwk, verifier.jwk))) {
      throw SsiException(
        message: 'Header JWK does not match the public key from DID document',
        code: SsiExceptionType.invalidVC.code,
      );
    }

    return verifier.verify(toSign, signature);
  }

  static SsiException _invalidJwt(String message) =>
      SsiException(message: message, code: SsiExceptionType.invalidVC.code);

  static String? _issuerId(Object? issuer) => switch (issuer) {
    final String id => id,
    {'id': final String id} => id,
    _ => null,
  };

  @override
  String present(JwtVcDataModelV1 input) {
    return input.serialized;
  }
}
