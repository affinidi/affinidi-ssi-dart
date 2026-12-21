import 'dart:typed_data';

import 'package:ssi/ssi.dart';
import 'package:test/test.dart';

class _StaticResolver implements DidResolver {
  _StaticResolver(this.document);

  final DidDocument document;

  @override
  Future<DidDocument> resolveDid(String did) async {
    if (did != document.id) throw SsiException(message: did, code: 'test');
    return document;
  }
}

class _UnreachableResolver implements DidResolver {
  @override
  Future<DidDocument> resolveDid(String did) async => throw SsiException(
    message: 'Timed out fetching the DID document',
    code: SsiExceptionType.unableToResolveDid.code,
  );
}

/// ecdsa-jcs-2019 looks up the signing key before it hashes, to tell P-256
/// from P-384. A proof naming a key the DID document lacks must still be
/// refused like in the other suites, not make verify() throw.
void main() {
  const did = 'did:web:ecdsa-jcs-signer.example.com';
  const vmId = '$did#key-1';
  final keyPair = P256KeyPair.fromSeed(Uint8List(32)..fillRange(0, 32, 1));
  final resolver = _StaticResolver(
    DidWeb.generateDocument(
      did: did,
      verificationMethodIds: [vmId],
      publicKeys: [keyPair.publicKey],
      relationships: {
        VerificationRelationship.assertionMethod: [vmId],
      },
      serviceEndpoints: [],
    ),
  );

  Future<Map<String, dynamic>> sign() async {
    final unsigned = <String, dynamic>{
      'type': 'https://example.com/document/1.0',
      'issuer': did,
    };
    final proof = await DataIntegrityEcdsaJcsGenerator(
      signer: DidSigner(
        did: did,
        didKeyId: vmId,
        keyPair: keyPair,
        signatureScheme: SignatureScheme.ecdsa_p256_sha256,
      ),
    ).generate(unsigned);
    return {...unsigned, 'proof': proof.toJson()};
  }

  Map<String, dynamic> withVerificationMethod(
    Map<String, dynamic> signed,
    String verificationMethod,
  ) => {
    ...signed,
    'proof': {
      ...signed['proof'] as Map<String, dynamic>,
      'verificationMethod': verificationMethod,
    },
  };

  test('verifies the proof as signed', () async {
    final result = await DataIntegrityEcdsaJcsVerifier(
      verifierDid: did,
      didResolver: resolver,
    ).verify(await sign());

    expect(result.isValid, isTrue, reason: result.errors.join(', '));
  });

  test('refuses a proof naming a key the DID document lacks', () async {
    final forged = withVerificationMethod(await sign(), '$did#key-2');

    final result = await DataIntegrityEcdsaJcsVerifier(
      verifierDid: did,
      didResolver: resolver,
    ).verify(forged);

    expect(result.isValid, isFalse);
    expect(result.errors.single, contains('$did#key-2'));
  });

  test('still rethrows a DID resolution failure', () async {
    await expectLater(
      DataIntegrityEcdsaJcsVerifier(
        verifierDid: did,
        didResolver: _UnreachableResolver(),
      ).verify(await sign()),
      throwsA(
        isA<SsiException>().having(
          (e) => e.code,
          'code',
          SsiExceptionType.unableToResolveDid.code,
        ),
      ),
    );
  });
}
