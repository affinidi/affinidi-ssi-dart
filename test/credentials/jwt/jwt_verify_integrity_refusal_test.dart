import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';
import 'package:ssi/ssi.dart';
import 'package:test/test.dart';

import '../../test_utils.dart';

String _b64(Object json) =>
    base64Url.encode(utf8.encode(jsonEncode(json))).replaceAll('=', '');

String _b64Bytes(List<int> bytes) =>
    base64Url.encode(bytes).replaceAll('=', '');

/// A resolver whose DID document fetch times out.
class _UnreachableResolver implements DidResolver {
  @override
  Future<DidDocument> resolveDid(String did) async => throw SsiException(
    message: 'Timed out fetching $did',
    code: SsiExceptionType.unableToResolveDid.code,
  );
}

/// verifyIntegrity never accepts a refused token: it returns false or
/// throws, as it did before key purpose checks were added.
void main() {
  final suite = JwtDm1Suite();
  late DidSigner signer;

  setUp(() async {
    signer = await initSigner(
      Uint8List.fromList(List.generate(32, (index) => index + 1)),
    );
  });

  Map<String, dynamic> payload() => {
    'iss': signer.did,
    'sub': 'did:example:holder',
    'nbf': 1700000000,
    'vc': {
      '@context': [dmV1ContextUrl],
      'type': ['VerifiableCredential'],
      'issuer': signer.did,
      'credentialSubject': {'id': 'did:example:holder'},
    },
  };

  Map<String, dynamic> header([Map<String, dynamic> overrides = const {}]) =>
      {'alg': 'ES256K', 'kid': signer.keyId, 'typ': 'JWT', ...overrides}
        ..removeWhere((_, value) => value == null);

  /// A token with [headerJson], signed by the issuer key.
  Future<String> signedWith(Map<String, dynamic> headerJson) async {
    final encodedHeader = _b64(headerJson);
    final encodedPayload = _b64(payload());
    final signature = await signer.sign(
      ascii.encode('$encodedHeader.$encodedPayload'),
    );
    return '$encodedHeader.$encodedPayload.${_b64Bytes(signature)}';
  }

  Future<bool> verify(String token) =>
      suite.verifyIntegrity(suite.parse(token));

  test('a correctly signed token verifies', () async {
    expect(await verify(await signedWith(header())), isTrue);
  });

  final ssiError = throwsA(isA<SsiException>());

  test('alg none with an empty signature is refused', () async {
    final token = '${_b64(header({'alg': 'none'}))}.${_b64(payload())}.';
    await expectLater(verify(token), throwsArgumentError);
  });

  test('alg none with the issuer signature is refused', () async {
    await expectLater(
      verify(await signedWith(header({'alg': 'none'}))),
      throwsArgumentError,
    );
  });

  test('a DID resolution failure is thrown', () async {
    final token = await signedWith(header());
    await expectLater(
      suite.verifyIntegrity(
        suite.parse(token),
        didResolver: _UnreachableResolver(),
      ),
      throwsA(
        isA<SsiException>().having(
          (e) => e.code,
          'code',
          SsiExceptionType.unableToResolveDid.code,
        ),
      ),
    );
  });

  test('alg HS256 is refused', () async {
    final encodedHeader = _b64(header({'alg': 'HS256'}));
    final encodedPayload = _b64(payload());
    final mac = Hmac(
      sha256,
      utf8.encode('shared-secret'),
    ).convert(ascii.encode('$encodedHeader.$encodedPayload'));
    final token = '$encodedHeader.$encodedPayload.${_b64Bytes(mac.bytes)}';

    await expectLater(verify(token), throwsArgumentError);
  });

  test('an unknown alg is refused', () async {
    await expectLater(
      verify(await signedWith(header({'alg': 'XYZ512'}))),
      throwsArgumentError,
    );
  });

  test('an alg for another key type is refused', () async {
    await expectLater(
      verify(await signedWith(header({'alg': 'EdDSA'}))),
      ssiError,
    );
  });

  test('a missing alg is refused', () async {
    await expectLater(
      verify(await signedWith(header({'alg': null}))),
      ssiError,
    );
  });

  test('an alg that is not a string is refused', () async {
    await expectLater(verify(await signedWith(header({'alg': 256}))), ssiError);
  });

  test('a jwk that is a string is refused', () async {
    await expectLater(
      verify(await signedWith(header({'jwk': 'key'}))),
      ssiError,
    );
  });

  test('a jwk that is a list is refused', () async {
    await expectLater(
      verify(
        await signedWith(
          header({
            'jwk': [1, 2],
          }),
        ),
      ),
      ssiError,
    );
  });

  test('a signature that is not base64url is refused', () async {
    final token = '${_b64(header())}.${_b64(payload())}.%%%not-base64%%%';
    await expectLater(verify(token), ssiError);
  });

  test('a kid that is not a string returns false', () async {
    expect(await verify(await signedWith(header({'kid': 42}))), isFalse);
  });

  test('a kid naming a key not in the DID document is refused', () async {
    await expectLater(
      verify(await signedWith(header({'kid': '${signer.did}#no-such-key'}))),
      ssiError,
    );
  });
}
