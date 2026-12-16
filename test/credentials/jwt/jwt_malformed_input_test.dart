import 'dart:convert';
import 'dart:typed_data';

import 'package:ssi/ssi.dart';
import 'package:test/test.dart';

import '../../test_utils.dart';

String _b64(Object json) =>
    base64Url.encode(utf8.encode(jsonEncode(json))).replaceAll('=', '');

void main() {
  final suite = JwtDm1Suite();
  late DidSigner signer;

  setUp(() async {
    signer = await initSigner(
      Uint8List.fromList(List.generate(32, (index) => index + 1)),
    );
  });

  /// Builds and signs a JWT VC with [payloadOverrides] applied.
  Future<String> signedJwt(Map<String, dynamic> payloadOverrides) async {
    final header = _b64({'alg': 'ES256K', 'kid': signer.keyId, 'typ': 'JWT'});
    final payload = _b64({
      'iss': signer.did,
      'sub': 'did:example:holder',
      'nbf': 1700000000,
      'vc': {
        '@context': [dmV1ContextUrl],
        'type': ['VerifiableCredential'],
        'issuer': signer.did,
        'credentialSubject': {'id': 'did:example:holder'},
      },
      ...payloadOverrides,
    });
    final signature = await signer.sign(ascii.encode('$header.$payload'));
    return '$header.$payload.${base64Url.encode(signature).replaceAll('=', '')}';
  }

  group('JWT parsing of malformed input', () {
    for (final (description, token) in [
      ('a header that is not base64url', '!!!.eyJhIjoxfQ.c2ln'),
      (
        'a header that is not JSON',
        '${base64Url.encode(utf8.encode('x'))}.eyJhIjoxfQ.c2ln',
      ),
      ('a header that is a JSON array', '${_b64([1])}.${_b64({'a': 1})}.c2ln'),
      (
        'a payload that is a JSON string',
        '${_b64({'alg': 'ES256K'})}.${_b64('x')}.c2ln',
      ),
    ]) {
      test('rejects $description with SsiException', () {
        expect(
          () => suite.parse(token),
          throwsA(
            isA<SsiException>().having(
              (e) => e.code,
              'code',
              SsiExceptionType.invalidEncoding.code,
            ),
          ),
        );
      });
    }
  });

  group('JWT vc and sub claims', () {
    for (final (description, overrides) in <(String, Map<String, dynamic>)>[
      ('a missing vc claim', {'vc': null}),
      ('a vc claim that is a string', {'vc': 'credential'}),
      (
        'a sub claim with a credentialSubject list',
        {
          'vc': {
            '@context': [dmV1ContextUrl],
            'type': ['VerifiableCredential'],
            'credentialSubject': [
              {'id': 'did:example:holder'},
            ],
          },
        },
      ),
    ]) {
      test('rejects $description with SsiException', () async {
        final token = await signedJwt(overrides);

        expect(() => suite.parse(token), throwsA(isA<SsiException>()));
        expect(suite.tryParse(token), isNull);
      });
    }
  });

  group('JWT exp claim', () {
    test('a non-numeric exp is rejected at parse with SsiException', () async {
      final token = await signedJwt({'exp': 'tomorrow'});

      expect(() => suite.parse(token), throwsA(isA<SsiException>()));
    });

    test('a past non-integer exp makes verification fail', () async {
      final token = await signedJwt({'exp': 1700000000.5});
      final vc = suite.parse(token);

      expect(await suite.verifyIntegrity(vc), isFalse);
    });

    test('a future non-integer exp verifies', () async {
      final token = await signedJwt({'exp': 4102444800.5}); // 2100-01-01
      final vc = suite.parse(token);

      expect(await suite.verifyIntegrity(vc), isTrue);
    });
  });
}
