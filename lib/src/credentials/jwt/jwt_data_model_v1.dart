part of 'jwt_dm_v1_suite.dart';

/// Allows creating a VcDataModel from a JWT token containing an VcDataModel version 1.1
/// Example: https://www.w3.org/TR/vc-data-model/#example-verifiable-credential-using-jwt-compact-serialization-non-normative
class JwtVcDataModelV1 extends VcDataModelV1
    implements ParsedVerifiableCredential<String> {
  /// The decoded JWS (JSON Web Signature) object.
  final Jws jws;

  /// Creates a [JwtVcDataModelV1] instance from a [Jws].
  JwtVcDataModelV1.fromJws(this.jws)
    : super.clone(VcDataModelV1.fromJson(jwtToJson(jws.payload)));

  @override
  String get serialized => jws.serialized;

  @override
  Map<String, dynamic> toJson() {
    return jws.payload['vc'] as Map<String, dynamic>;
  }

  /// Converts a VC JSON object to a pair of JWT header and payload.
  ///
  /// This prepares the data for signing as a JWT.
  static (Map<String, dynamic> header, Map<String, dynamic> payload) vcToJws(
    Map<String, dynamic> json,
    DidSigner signer,
  ) {
    final payload = <String, dynamic>{};
    final header = <String, dynamic>{
      'alg': signer.signatureScheme.alg,
      'kid': signer.didKeyId,
      'typ': 'JWT',
    };

    final exp = json.remove(_VC1.expirationDate.key);
    if (exp != null) {
      payload['exp'] =
          (DateTime.parse(exp as String).millisecondsSinceEpoch / 1000).floor();
    }

    final nbf = json.remove(_VC1.issuanceDate.key);
    if (nbf != null) {
      payload['nbf'] =
          (DateTime.parse(nbf as String).millisecondsSinceEpoch / 1000).floor();
    }

    final rawIssuer = json.remove(_VC1.issuer.key);
    if (rawIssuer is Map<String, dynamic>) {
      payload['iss'] = rawIssuer['id'] as String? ?? signer.did;
    } else {
      payload['iss'] = rawIssuer ?? signer.did;
    }

    final id = json.remove(_VC1.id.key);
    if (id != null) {
      payload['jti'] = id;
    }

    var credentialSubject = json['credentialSubject'];
    if (credentialSubject is Map && credentialSubject.containsKey('id')) {
      payload['sub'] = credentialSubject['id'];
    }

    payload['vc'] = json;

    return (header, payload);
  }

  /// Converts a JWT payload back into a VC JSON object.
  ///
  /// Throws [SsiException] if the `vc` claim is missing or not an object, or
  /// if a `sub` claim is given while `credentialSubject` is not an object.
  static Map<String, dynamic> jwtToJson(Map<String, dynamic> payload) {
    final json = payload['vc'];
    if (json is! Map<String, dynamic>) {
      throw SsiException(
        message: 'Invalid JWT claim `vc`: expected an object',
        code: SsiExceptionType.invalidVC.code,
      );
    }

    _jwtToJsonDate(payload, 'exp', json, _VC1.expirationDate.key);
    _jwtToJsonDate(payload, 'nbf', json, _VC1.issuanceDate.key);
    _jwtToJsonDynamic(payload, 'iss', json, _VC1.issuer.key);
    if (payload.containsKey('sub')) {
      final credentialSubject = json[_VC1.credentialSubject.key];
      if (credentialSubject is! Map<String, dynamic>) {
        throw SsiException(
          message:
              'Invalid JWT claim `sub`: credentialSubject is not an object',
          code: SsiExceptionType.invalidVC.code,
        );
      }
      credentialSubject['id'] = payload['sub'];
    }
    _jwtToJsonDynamic(payload, 'jti', json, _VC1.id.key);
    return json;
  }

  static void _jwtToJsonDynamic(
    Map<String, dynamic> payload,
    String payloadField,
    Map<String, dynamic> json,
    String jsonField,
  ) {
    if (payload[payloadField] != null) {
      json[jsonField] = payload[payloadField];
    }
  }

  static void _jwtToJsonDate(
    Map<String, dynamic> payload,
    String payloadField,
    Map<String, dynamic> json,
    String jsonField,
  ) {
    final value = payload[payloadField];
    if (value == null) return;
    if (!isNumericDate(value)) {
      throw SsiException(
        message: 'Invalid JWT claim `$payloadField`: expected a NumericDate',
        code: SsiExceptionType.invalidVC.code,
      );
    }
    json[jsonField] = fromNumericDate(value as num).toIso8601String();
  }
}

typedef _VC1 = VcDataModelV1Key;
