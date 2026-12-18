import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';
import 'package:selective_disclosure_jwt/selective_disclosure_jwt.dart';
import 'package:ssi/ssi.dart';
import 'package:test/test.dart';

import '../../test_utils.dart';

String _b64(Object json) =>
    base64Url.encode(utf8.encode(jsonEncode(json))).replaceAll('=', '');

String _b64Bytes(List<int> bytes) =>
    base64Url.encode(bytes).replaceAll('=', '');

class _StaticResolver implements DidResolver {
  _StaticResolver(this.document);

  final DidDocument document;

  @override
  Future<DidDocument> resolveDid(String did) async {
    if (did != document.id) throw SsiException(message: did, code: 'test');
    return document;
  }
}

/// A resolver whose DID document fetch times out.
class _UnreachableResolver implements DidResolver {
  @override
  Future<DidDocument> resolveDid(String did) async => throw SsiException(
    message: 'Timed out fetching $did',
    code: SsiExceptionType.unableToResolveDid.code,
  );
}

void main() {
  final suite = SdJwtDm2Suite();
  late DidSigner issuer;

  setUp(() async {
    issuer = await initSigner(
      Uint8List.fromList(List.generate(32, (i) => i + 1)),
    );
  });

  VcDataModelV2 unsigned(String issuerDid) => VcDataModelV2.fromMutable(
    MutableVcDataModelV2.fromJson({
      '@context': [dmV2ContextUrl],
      'id': 'urn:uuid:sdjwt-refusal-test',
      'type': ['VerifiableCredential', 'TestCredential'],
      'validFrom': '2023-01-01T12:00:00Z',
      'credentialSubject': {'email': 'holder@example.com'},
    })..issuer = Issuer.uri(issuerDid),
  );

  /// Replaces the issuer-signed JWT of [serialized] with a JWT made of
  /// [header], the original payload and a signature by [issuer] (or
  /// [signature] when given), keeping the disclosures.
  Future<String> resign(
    String serialized,
    Map<String, dynamic> header, {
    String? signature,
  }) async {
    final [_, payload, _] = serialized.split('~').first.split('.');
    final encodedHeader = _b64(header);
    final sig =
        signature ??
        _b64Bytes(await issuer.sign(ascii.encode('$encodedHeader.$payload')));
    return '$encodedHeader.$payload.$sig'
        '${serialized.substring(serialized.indexOf('~'))}';
  }

  group('SD-JWT issuer JWT refusals', () {
    late SdJwtDataModelV2 issued;
    late Map<String, dynamic> header;

    setUp(() async {
      issued = await suite.issue(
        unsignedData: unsigned(issuer.did),
        signer: issuer,
      );
      header = Map<String, dynamic>.from(issued.sdJwt.header);
    });

    Future<bool> verify(String token) =>
        suite.verifyIntegrity(suite.parse(token));

    test('the issued credential verifies', () async {
      expect(await verify(await resign(issued.serialized, header)), isTrue);
    });

    test('alg none with an empty signature is refused at parse', () async {
      final token = await resign(issued.serialized, {
        ...header,
        'alg': 'none',
      }, signature: '');
      expect(() => suite.parse(token), throwsA(isA<Exception>()));
    });

    test('alg none with the issuer signature is refused', () async {
      final token = await resign(issued.serialized, {...header, 'alg': 'none'});
      await expectLater(verify(token), throwsArgumentError);
    });

    test('alg HS256 is refused', () async {
      final [_, payload, _] = issued.serialized.split('~').first.split('.');
      final encodedHeader = _b64({...header, 'alg': 'HS256'});
      final mac = Hmac(
        sha256,
        utf8.encode('shared-secret'),
      ).convert(ascii.encode('$encodedHeader.$payload'));
      final token = await resign(issued.serialized, {
        ...header,
        'alg': 'HS256',
      }, signature: _b64Bytes(mac.bytes));
      await expectLater(verify(token), throwsArgumentError);
    });

    test('a DID resolution failure is thrown', () async {
      final token = await resign(issued.serialized, header);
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

    test('an unknown alg is refused', () async {
      final token = await resign(issued.serialized, {
        ...header,
        'alg': 'XYZ512',
      });
      await expectLater(verify(token), throwsArgumentError);
    });

    test('a jwk that is a string is refused', () async {
      final token = await resign(issued.serialized, {...header, 'jwk': 'key'});
      await expectLater(verify(token), throwsA(isA<SsiException>()));
    });
  });

  group('SD-JWT disclosures', () {
    late SdJwtDataModelV2 issued;
    late String issuerJwt;
    late List<String> disclosures;

    setUp(() async {
      issued = await suite.issue(
        unsignedData: unsigned(issuer.did),
        signer: issuer,
      );
      final parts = issued.serialized.split('~');
      issuerJwt = parts.first;
      disclosures = parts.skip(1).where((part) => part.isNotEmpty).toList();
    });

    String present(List<String> parts) => [issuerJwt, ...parts, ''].join('~');

    List<dynamic> decodeDisclosure(String disclosure) =>
        jsonDecode(
              utf8.decode(base64Url.decode(base64Url.normalize(disclosure))),
            )
            as List<dynamic>;

    test('the issued credential discloses its claim', () async {
      final parsed = suite.parse(present(disclosures));
      expect(await suite.verifyIntegrity(parsed), isTrue);
      expect(
        parsed.credentialSubject.first.toJson()['email'],
        'holder@example.com',
      );
    });

    test('an altered disclosure value is not disclosed', () async {
      final [salt, name, _] = decodeDisclosure(disclosures.first);
      final altered = _b64([salt, name, 'attacker@example.com']);

      final parsed = suite.parse(present([altered, ...disclosures.skip(1)]));
      expect(parsed.credentialSubject.first.toJson()['email'], isNull);
    });

    test('an appended disclosure with no digest is not disclosed', () async {
      final parsed = suite.parse(
        present([
          ...disclosures,
          _b64(['c2FsdA', 'role', 'admin']),
        ]),
      );
      expect(parsed.credentialSubject.first.toJson()['role'], isNull);
      expect(
        parsed.credentialSubject.first.toJson()['email'],
        'holder@example.com',
      );
    });

    test('a duplicate disclosure is refused at parse', () {
      expect(
        () => suite.parse(present([...disclosures, disclosures.first])),
        throwsA(isA<Exception>()),
      );
    });
  });

  group('SD-JWT issuer key purpose', () {
    const did = 'did:web:issuer.example.com';
    const authVmId = '$did#auth-key';
    const assertVmId = '$did#assert-key';

    final authKey = Ed25519KeyPair.fromSeed(Uint8List(32)..fillRange(0, 32, 1));
    final assertKey = Ed25519KeyPair.fromSeed(
      Uint8List(32)..fillRange(0, 32, 2),
    );
    final resolver = _StaticResolver(
      DidWeb.generateDocument(
        did: did,
        verificationMethodIds: [authVmId, assertVmId],
        publicKeys: [authKey.publicKey, assertKey.publicKey],
        relationships: {
          VerificationRelationship.authentication: [authVmId],
          VerificationRelationship.assertionMethod: [assertVmId],
        },
        serviceEndpoints: [],
      ),
    );

    Future<SdJwtDataModelV2> issueWith(Ed25519KeyPair key, String vmId) =>
        suite.issue(
          unsignedData: unsigned(did),
          signer: DidSigner(
            did: did,
            didKeyId: vmId,
            keyPair: key,
            signatureScheme: SignatureScheme.ed25519,
          ),
        );

    test('a credential signed with an assertion key verifies', () async {
      final issued = await issueWith(assertKey, assertVmId);
      expect(
        await suite.verifyIntegrity(issued, didResolver: resolver),
        isTrue,
      );
    });

    test('a credential signed with an authentication-only key is '
        'refused', () async {
      final issued = await issueWith(authKey, authVmId);
      await expectLater(
        suite.verifyIntegrity(issued, didResolver: resolver),
        throwsA(
          isA<SsiException>().having(
            (e) => e.code,
            'code',
            SsiExceptionType.invalidDidDocument.code,
          ),
        ),
      );
    });
  });

  group('SD-JWT key binding JWT', () {
    const audience = 'https://verifier.example.com';
    const nonce = 'n-0S6_WzA2Mj';
    final now = DateTime.utc(2026, 1, 1, 12);
    DateTime getNow() => now;

    late P256KeyPair holderKey;
    late SdPublicKey holderPublicKey;
    late SdJwtDataModelV2 bound;

    setUp(() async {
      (holderKey, _) = P256KeyPair.generate();
      final holderDoc = DidKey.generateDocument(holderKey.publicKey);
      holderPublicKey = SdPublicKey(
        Map<String, dynamic>.from(
          holderDoc.verificationMethod.first.asJwk().toJson(),
        ),
        SdJwtSignAlgorithm.es256,
      );
      bound = await suite.issue(
        unsignedData: unsigned(issuer.did),
        signer: issuer,
        holderPublicKey: holderPublicKey,
      );
    });

    int seconds(DateTime time) => time.millisecondsSinceEpoch ~/ 1000;

    /// Presents [credential] with a key binding JWT signed by the holder key.
    /// [claims] and [header] override the defaults; a `null` value removes
    /// the claim.
    Future<SdJwtDataModelV2> present(
      SdJwtDataModelV2 credential, {
      Map<String, dynamic> claims = const {},
      Map<String, dynamic> header = const {},
    }) async {
      final presented = credential.serialized;
      expect(presented, endsWith('~'));
      final sdHash = _b64Bytes(sha256.convert(ascii.encode(presented)).bytes);
      final encodedHeader = _b64(
        {'alg': 'ES256', 'typ': 'kb+jwt', ...header}
          ..removeWhere((_, value) => value == null),
      );
      final encodedClaims = _b64(
        {
          'iat': seconds(now),
          'aud': audience,
          'nonce': nonce,
          'sd_hash': sdHash,
          ...claims,
        }..removeWhere((_, value) => value == null),
      );
      final signature = await holderKey.sign(
        ascii.encode('$encodedHeader.$encodedClaims'),
        signatureScheme: SignatureScheme.ecdsa_p256_sha256,
      );
      return suite.parse(
        '$presented$encodedHeader.$encodedClaims.${_b64Bytes(signature)}',
      );
    }

    test('a fresh key binding JWT verifies', () async {
      expect(
        await suite.verifyIntegrity(await present(bound), getNow: getNow),
        isTrue,
      );
    });

    test('a holder-bound credential without a key binding JWT is rejected '
        'by default', () async {
      expect(
        await suite.verifyIntegrity(suite.parse(bound.serialized)),
        isFalse,
      );
    });

    test('a holder can check its own credential without a key binding JWT '
        'when it is not required', () async {
      const holderCheck = SdJwtKeyBindingOptions(requireKeyBinding: false);
      expect(
        await suite.verifyIntegrity(
          suite.parse(bound.serialized),
          keyBinding: holderCheck,
        ),
        isTrue,
      );

      // A key binding JWT that is present is still checked.
      final old = await present(
        bound,
        claims: {'iat': seconds(now.subtract(const Duration(minutes: 6)))},
      );
      expect(
        await suite.verifyIntegrity(
          old,
          getNow: getNow,
          keyBinding: holderCheck,
        ),
        isFalse,
      );
    });

    test('an iat older than the default maximum age is rejected', () async {
      final old = await present(
        bound,
        claims: {'iat': seconds(now.subtract(const Duration(minutes: 6)))},
      );
      expect(await suite.verifyIntegrity(old, getNow: getNow), isFalse);
    });

    test('an iat within a longer configured maximum age verifies', () async {
      final old = await present(
        bound,
        claims: {'iat': seconds(now.subtract(const Duration(minutes: 6)))},
      );
      expect(
        await suite.verifyIntegrity(
          old,
          getNow: getNow,
          keyBinding: const SdJwtKeyBindingOptions(
            maxAge: Duration(minutes: 10),
          ),
        ),
        isTrue,
      );
    });

    test(
      'an iat further ahead than the default clock skew is rejected',
      () async {
        final future = await present(
          bound,
          claims: {'iat': seconds(now.add(const Duration(minutes: 10)))},
        );
        expect(await suite.verifyIntegrity(future, getNow: getNow), isFalse);
      },
    );

    test('an iat exactly the clock skew ahead verifies', () async {
      const skew = Duration(minutes: 2);
      final atEdge = await present(
        bound,
        claims: {'iat': seconds(now.add(skew))},
      );
      expect(
        await suite.verifyIntegrity(
          atEdge,
          getNow: getNow,
          keyBinding: const SdJwtKeyBindingOptions(clockSkew: skew),
        ),
        isTrue,
      );
    });

    test('an iat one second past the clock skew is rejected', () async {
      const skew = Duration(minutes: 2);
      final pastEdge = await present(
        bound,
        claims: {'iat': seconds(now.add(skew + const Duration(seconds: 1)))},
      );
      expect(
        await suite.verifyIntegrity(
          pastEdge,
          getNow: getNow,
          keyBinding: const SdJwtKeyBindingOptions(clockSkew: skew),
        ),
        isFalse,
      );
    });

    test('a negative clock skew throws ArgumentError', () async {
      final fresh = await present(bound);
      await expectLater(
        suite.verifyIntegrity(
          fresh,
          getNow: getNow,
          keyBinding: const SdJwtKeyBindingOptions(
            clockSkew: Duration(minutes: -1),
          ),
        ),
        throwsArgumentError,
      );
    });

    test('an iat in the future is rejected with a zero clock skew', () async {
      final ahead = await present(
        bound,
        claims: {'iat': seconds(now.add(const Duration(minutes: 1)))},
      );
      expect(
        await suite.verifyIntegrity(
          ahead,
          getNow: getNow,
          keyBinding: const SdJwtKeyBindingOptions(clockSkew: Duration.zero),
        ),
        isFalse,
      );
    });

    test('an iat in the future within a larger clock skew verifies', () async {
      final ahead = await present(
        bound,
        claims: {'iat': seconds(now.add(const Duration(minutes: 10)))},
      );
      expect(
        await suite.verifyIntegrity(
          ahead,
          getNow: getNow,
          keyBinding: const SdJwtKeyBindingOptions(
            clockSkew: Duration(minutes: 15),
          ),
        ),
        isTrue,
      );
    });

    test('a missing iat is rejected', () async {
      final noIat = await present(bound, claims: {'iat': null});
      expect(await suite.verifyIntegrity(noIat, getNow: getNow), isFalse);
    });

    test('a matching expected aud and nonce verify', () async {
      expect(
        await suite.verifyIntegrity(
          await present(bound),
          getNow: getNow,
          keyBinding: const SdJwtKeyBindingOptions(
            expectedAudience: audience,
            expectedNonce: nonce,
          ),
        ),
        isTrue,
      );
    });

    test('a wrong aud is rejected when an aud is expected', () async {
      expect(
        await suite.verifyIntegrity(
          await present(bound, claims: {'aud': 'https://other.example.com'}),
          getNow: getNow,
          keyBinding: const SdJwtKeyBindingOptions(expectedAudience: audience),
        ),
        isFalse,
      );
    });

    test('a missing aud is rejected when an aud is expected', () async {
      expect(
        await suite.verifyIntegrity(
          await present(bound, claims: {'aud': null}),
          getNow: getNow,
          keyBinding: const SdJwtKeyBindingOptions(expectedAudience: audience),
        ),
        isFalse,
      );
    });

    test('a wrong nonce is rejected when a nonce is expected', () async {
      expect(
        await suite.verifyIntegrity(
          await present(bound, claims: {'nonce': 'replayed'}),
          getNow: getNow,
          keyBinding: const SdJwtKeyBindingOptions(expectedNonce: nonce),
        ),
        isFalse,
      );
    });

    test('a missing nonce is rejected when a nonce is expected', () async {
      expect(
        await suite.verifyIntegrity(
          await present(bound, claims: {'nonce': null}),
          getNow: getNow,
          keyBinding: const SdJwtKeyBindingOptions(expectedNonce: nonce),
        ),
        isFalse,
      );
    });

    test('an sd_hash that does not match is rejected', () async {
      final wrongHash = _b64Bytes(
        sha256.convert(utf8.encode('something else')).bytes,
      );
      expect(
        await suite.verifyIntegrity(
          await present(bound, claims: {'sd_hash': wrongHash}),
          getNow: getNow,
        ),
        isFalse,
      );
    });

    test('a typ other than kb+jwt is rejected', () async {
      expect(
        await suite.verifyIntegrity(
          await present(bound, header: {'typ': 'JWT'}),
          getNow: getNow,
        ),
        isFalse,
      );
    });

    group('through VcIntegrityVerifier', () {
      Future<bool> verifyWith(
        SdJwtKeyBindingOptions options, {
        Map<String, dynamic> claims = const {},
      }) async {
        final presented = await present(
          bound,
          claims: {'iat': seconds(DateTime.now()), ...claims},
        );
        final result = await VcIntegrityVerifier(
          sdJwtKeyBinding: options,
        ).verify(presented);
        return result.isValid;
      }

      const expected = SdJwtKeyBindingOptions(
        expectedAudience: audience,
        expectedNonce: nonce,
      );

      test('a matching aud and nonce verify', () async {
        expect(await verifyWith(expected), isTrue);
      });

      test('a wrong aud is rejected', () async {
        expect(
          await verifyWith(
            expected,
            claims: {'aud': 'https://other.example.com'},
          ),
          isFalse,
        );
      });

      test('a wrong nonce is rejected', () async {
        expect(
          await verifyWith(expected, claims: {'nonce': 'replayed'}),
          isFalse,
        );
      });

      test('a configured maximum age is applied', () async {
        expect(
          await verifyWith(
            const SdJwtKeyBindingOptions(maxAge: Duration(minutes: 1)),
            claims: {
              'iat': seconds(
                DateTime.now().subtract(const Duration(minutes: 2)),
              ),
            },
          ),
          isFalse,
        );
      });
    });

    group('inside a presentation', () {
      /// Verifies a presentation by the issuer holding [credential].
      Future<VerificationResult> verifyPresentation(
        SdJwtDataModelV2 credential,
        SdJwtKeyBindingOptions options,
      ) async {
        final presentation = await LdVpDm2Suite().issue(
          unsignedData: VpDataModelV2.fromMutable(
            MutableVpDataModelV2(
              context: MutableJsonLdContext.fromJson([dmV2ContextUrl]),
              id: Uri.parse('urn:uuid:sdjwt-presentation-test'),
              type: {'VerifiablePresentation'},
              holder: MutableHolder.uri(issuer.did),
              verifiableCredential: [credential],
            ),
          ),
          proofGenerator: Secp256k1Signature2019Generator(signer: issuer),
        );
        return UniversalPresentationVerifier(
          sdJwtKeyBinding: options,
        ).verify(presentation);
      }

      Future<SdJwtDataModelV2> presentNow({
        Map<String, dynamic> claims = const {},
      }) => present(bound, claims: {'iat': seconds(DateTime.now()), ...claims});

      const expected = SdJwtKeyBindingOptions(
        expectedAudience: audience,
        expectedNonce: nonce,
      );

      test('a matching aud and nonce verify', () async {
        final result = await verifyPresentation(await presentNow(), expected);
        expect(result.errors, isEmpty);
        expect(result.isValid, isTrue);
      });

      test('a wrong nonce is rejected', () async {
        final result = await verifyPresentation(
          await presentNow(claims: {'nonce': 'replayed'}),
          expected,
        );
        expect(result.isValid, isFalse);
      });

      test('a wrong aud is rejected', () async {
        final result = await verifyPresentation(
          await presentNow(claims: {'aud': 'https://other.example.com'}),
          expected,
        );
        expect(result.isValid, isFalse);
      });
    });

    test('a key binding JWT on a credential without cnf is rejected', () async {
      final unbound = await suite.issue(
        unsignedData: unsigned(issuer.did),
        signer: issuer,
      );
      expect(unbound.sdJwt.payload, isNot(contains('cnf')));
      expect(
        await suite.verifyIntegrity(await present(unbound), getNow: getNow),
        isFalse,
      );
    });
  });
}
