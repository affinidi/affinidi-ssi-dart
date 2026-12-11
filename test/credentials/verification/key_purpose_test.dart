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

/// An issuer DID with one key authorised only for authentication and one
/// key authorised only for assertions.
void main() {
  const did = 'did:web:issuer.example.com';
  const authVmId = '$did#auth-key';
  const assertVmId = '$did#assert-key';

  final authKey = Ed25519KeyPair.fromSeed(Uint8List(32)..fillRange(0, 32, 1));
  final assertKey = Ed25519KeyPair.fromSeed(Uint8List(32)..fillRange(0, 32, 2));

  final document = DidWeb.generateDocument(
    did: did,
    verificationMethodIds: [authVmId, assertVmId],
    publicKeys: [authKey.publicKey, assertKey.publicKey],
    relationships: {
      VerificationRelationship.authentication: [authVmId],
      VerificationRelationship.assertionMethod: [assertVmId],
    },
    serviceEndpoints: [],
  );
  final resolver = _StaticResolver(document);

  DidSigner signerFor(Ed25519KeyPair keyPair, String vmId) => DidSigner(
    did: did,
    didKeyId: vmId,
    keyPair: keyPair,
    signatureScheme: SignatureScheme.ed25519,
  );

  group('DidVerifier.create with a relationship', () {
    test('accepts a key listed under the relationship', () async {
      final verifier = await DidVerifier.create(
        algorithm: SignatureScheme.ed25519,
        issuerDid: did,
        kid: assertVmId,
        didResolver: resolver,
        relationship: VerificationRelationship.assertionMethod,
      );
      expect(verifier, isNotNull);
    });

    test('rejects a key not listed under the relationship', () async {
      await expectLater(
        DidVerifier.create(
          algorithm: SignatureScheme.ed25519,
          issuerDid: did,
          kid: authVmId,
          didResolver: resolver,
          relationship: VerificationRelationship.assertionMethod,
        ),
        throwsA(isA<SsiException>()),
      );
    });

    test('accepts any verification method without a relationship', () async {
      final verifier = await DidVerifier.create(
        algorithm: SignatureScheme.ed25519,
        issuerDid: did,
        kid: authVmId,
        didResolver: resolver,
      );
      expect(verifier, isNotNull);
    });
  });

  group('JWT VC', () {
    Future<JwtVcDataModelV1> issue(Ed25519KeyPair keyPair, String vmId) =>
        JwtDm1Suite().issue(
          unsignedData: VcDataModelV1.fromJson({
            '@context': [dmV1ContextUrl],
            'type': ['VerifiableCredential'],
            'issuer': did,
            'issuanceDate': '2024-01-01T00:00:00Z',
            'credentialSubject': {'id': 'did:example:holder'},
          }),
          signer: signerFor(keyPair, vmId),
        );

    test('verifies when signed by an assertionMethod key', () async {
      final vc = await issue(assertKey, assertVmId);
      expect(
        await JwtDm1Suite().verifyIntegrity(vc, didResolver: resolver),
        isTrue,
      );
    });

    test('is rejected when signed by an authentication-only key', () async {
      final vc = await issue(authKey, authVmId);
      await expectLater(
        JwtDm1Suite().verifyIntegrity(vc, didResolver: resolver),
        throwsA(isA<SsiException>()),
      );
    });
  });

  group('Data Integrity proof', () {
    Future<Map<String, dynamic>> issue(
      Ed25519KeyPair keyPair,
      String vmId, {
      ProofPurpose proofPurpose = ProofPurpose.assertionMethod,
    }) async {
      final vc = await LdVcDm2Suite().issue(
        unsignedData: VcDataModelV2.fromJson({
          '@context': [dmV2ContextUrl],
          'type': ['VerifiableCredential'],
          'issuer': did,
          'credentialSubject': {'id': 'did:example:holder'},
        }),
        proofGenerator: DataIntegrityEddsaJcsGenerator(
          signer: signerFor(keyPair, vmId),
          proofPurpose: proofPurpose,
        ),
      );
      return vc.toJson();
    }

    Future<VerificationResult> verify(Map<String, dynamic> document) =>
        DataIntegrityEddsaJcsVerifier(
          verifierDid: did,
          didResolver: resolver,
        ).verify(document);

    test('verifies when signed by an assertionMethod key', () async {
      final result = await verify(await issue(assertKey, assertVmId));
      expect(result.isValid, isTrue, reason: result.errors.join(', '));
    });

    test('is rejected when signed by an authentication-only key', () async {
      final result = await verify(await issue(authKey, authVmId));
      expect(result.isValid, isFalse);
    });

    test('is rejected when a credential proof is not for assertions', () async {
      final result = await verify(
        await issue(
          authKey,
          authVmId,
          proofPurpose: ProofPurpose.authentication,
        ),
      );
      expect(result.isValid, isFalse);
      expect(result.errors.join(' '), contains('invalid proof purpose'));
    });
  });
}
