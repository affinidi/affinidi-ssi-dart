import 'dart:typed_data';

import 'package:ssi/ssi.dart';
import 'package:test/test.dart';

class _FixedResolver implements DidResolver {
  final DidDocument document;
  _FixedResolver(this.document);

  @override
  Future<DidDocument> resolveDid(String did) async => document;
}

void main() {
  group('DidVerifier with ML-DSA-44 (JOSE AKP key)', () {
    late MlDsa44KeyPair keyPair;
    late DidDocument document;
    late String did;
    late String kid;

    setUp(() {
      (keyPair, _) = MlDsa44KeyPair.generate();
      document = DidKey.generateDocument(keyPair.publicKey);
      did = document.id;
      kid = document.verificationMethod.first.id;
    });

    Future<DidVerifier> verifierFor({
      SignatureScheme algorithm = SignatureScheme.mldsa44,
    }) => DidVerifier.create(
      algorithm: algorithm,
      issuerDid: did,
      kid: kid,
      didResolver: _FixedResolver(document),
    );

    test('only allows the ML-DSA-44 JOSE algorithm', () async {
      final verifier = await verifierFor();

      expect(verifier.isAllowedAlgorithm('ML-DSA-44'), isTrue);
      expect(verifier.isAllowedAlgorithm('EdDSA'), isFalse);
      expect(verifier.isAllowedAlgorithm('ES256K'), isFalse);
      expect(verifier.isAllowedAlgorithm('ES256'), isFalse);
      expect(verifier.isAllowedAlgorithm('none'), isFalse);
    });

    test('accepts a valid signature', () async {
      final verifier = await verifierFor();
      final data = Uint8List.fromList('header.payload'.codeUnits);
      final signature = await keyPair.sign(data);

      expect(signature.length, mlDsa44SignatureBytes);
      expect(verifier.verify(data, signature), isTrue);
    });

    test('rejects tampered data', () async {
      final verifier = await verifierFor();
      final data = Uint8List.fromList('header.payload'.codeUnits);
      final signature = await keyPair.sign(data);

      final tampered = Uint8List.fromList('header.payloaX'.codeUnits);
      expect(verifier.verify(tampered, signature), isFalse);
    });

    test('rejects a tampered signature', () async {
      final verifier = await verifierFor();
      final data = Uint8List.fromList('header.payload'.codeUnits);
      final signature = Uint8List.fromList(await keyPair.sign(data));
      signature[0] ^= 0x01;

      expect(verifier.verify(data, signature), isFalse);
    });

    test('rejects a signature from a different key', () async {
      final verifier = await verifierFor();
      final (otherKey, _) = MlDsa44KeyPair.generate();
      final data = Uint8List.fromList('header.payload'.codeUnits);

      expect(verifier.verify(data, await otherKey.sign(data)), isFalse);
    });

    test('rejects signatures of the wrong length without throwing', () async {
      final verifier = await verifierFor();
      final data = Uint8List.fromList('header.payload'.codeUnits);

      expect(verifier.verify(data, Uint8List(0)), isFalse);
      expect(verifier.verify(data, Uint8List(64)), isFalse);
      expect(
        verifier.verify(data, Uint8List(mlDsa44SignatureBytes + 1)),
        isFalse,
      );
    });
  });

  group('did:key with ML-DSA-44', () {
    test(
      'generateDocument and resolve produce the same signature-only doc',
      () {
        final (keyPair, _) = MlDsa44KeyPair.generate();
        final generated = DidKey.generateDocument(keyPair.publicKey);
        final resolved = DidKey.resolve(generated.id);

        expect(resolved.id, generated.id);
        expect(resolved.verificationMethod, hasLength(1));
        expect(resolved.verificationMethod.first.type, 'Multikey');
        expect(resolved.authentication, hasLength(1));
        expect(resolved.assertionMethod, hasLength(1));
        expect(resolved.keyAgreement, isEmpty);
      },
    );

    test('multikey round-trips to the original public key', () {
      final (keyPair, _) = MlDsa44KeyPair.generate();
      final document = DidKey.generateDocument(keyPair.publicKey);

      final multikey = document.verificationMethod.first.asMultiKey();
      expect(multikey.sublist(0, 2), [0x90, 0x24]);
      expect(multikey.sublist(2), keyPair.publicKey.bytes);
    });

    test('verifies a signature through the default did:key resolver', () async {
      final (keyPair, _) = MlDsa44KeyPair.generate();
      final document = DidKey.generateDocument(keyPair.publicKey);
      final data = Uint8List.fromList('header.payload'.codeUnits);
      final signature = await keyPair.sign(data);

      final verifier = await DidVerifier.create(
        algorithm: SignatureScheme.mldsa44,
        issuerDid: document.id,
        kid: document.verificationMethod.first.id,
        relationship: VerificationRelationship.authentication,
      );

      expect(verifier.verify(data, signature), isTrue);
      expect(verifier.isAllowedAlgorithm('ML-DSA-44'), isTrue);
      expect(verifier.isAllowedAlgorithm('ES256K'), isFalse);
    });

    test('rejects a classical scheme against an ML-DSA-44 key', () async {
      final (keyPair, _) = MlDsa44KeyPair.generate();
      final document = DidKey.generateDocument(keyPair.publicKey);

      await expectLater(
        DidVerifier.create(
          algorithm: SignatureScheme.ed25519,
          issuerDid: document.id,
          kid: document.verificationMethod.first.id,
        ),
        throwsA(isA<SsiException>()),
      );
    });

    test('rejects a truncated ML-DSA-44 did:key', () {
      final (keyPair, _) = MlDsa44KeyPair.generate();
      final did = DidKey.generateDocument(keyPair.publicKey).id;

      expect(
        () => DidKey.resolve(did.substring(0, did.length - 10)),
        throwsA(isA<SsiException>()),
      );
    });
  });

  group('verifyMlDsa44Signature', () {
    test('returns false for malformed key or signature', () {
      final data = Uint8List.fromList([1, 2, 3]);

      expect(
        verifyMlDsa44Signature(Uint8List(10), data, Uint8List(2420)),
        isFalse,
      );
      expect(
        verifyMlDsa44Signature(Uint8List(1312), data, Uint8List(10)),
        isFalse,
      );
    });
  });

  group('hostile input', () {
    test('an AKP key with a non-string alg is rejected with SsiException', () {
      // The JWK is rejected when the DID document is parsed, so a verifier
      // never sees it.
      final (keyPair, _) = MlDsa44KeyPair.generate();
      final jwk = Map<String, dynamic>.from(
        DidKey.generateDocument(
          keyPair.publicKey,
        ).verificationMethod.first.asJwk().toJson(),
      )..['alg'] = 123;

      expect(() => Jwk.fromJson(jwk), throwsA(isA<SsiException>()));
    });

    test('an oversized did:key is refused for every key type', () {
      for (final prefix in ['6Mk', '6LS', 'Dn', 'Q3s', '82', '2J9', '1']) {
        final did = 'did:key:z$prefix${'1' * 20000}';
        expect(() => DidKey.resolve(did), throwsA(isA<SsiException>()));
      }
    });
  });
}
