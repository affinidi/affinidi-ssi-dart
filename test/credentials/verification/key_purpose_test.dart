import 'dart:async';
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

/// A subclass that overrides `verifySignature` with the signature it has
/// always had, as code outside the library may do.
class _CountingEddsaJcsVerifier extends DataIntegrityEddsaJcsVerifier {
  _CountingEddsaJcsVerifier({required super.verifierDid, super.didResolver});

  int calls = 0;

  @override
  Future<bool> verifySignature(
    String proofValue,
    String issuerDid,
    Uri verificationMethod,
    Uint8List hash,
  ) {
    calls++;
    return super.verifySignature(
      proofValue,
      issuerDid,
      verificationMethod,
      hash,
    );
  }
}

/// A subclass whose `verifySignature` does its own check and accepts any
/// signature, or calls `super` outside the zone it is called in.
class _OverridingEddsaJcsVerifier extends DataIntegrityEddsaJcsVerifier {
  _OverridingEddsaJcsVerifier({
    required super.verifierDid,
    super.didResolver,
    required this.mode,
  });

  final String mode;

  @override
  Future<bool> verifySignature(
    String proofValue,
    String issuerDid,
    Uri verificationMethod,
    Uint8List hash,
  ) async {
    if (mode == 'accept-all') return true;
    return Zone.root.run(
      () => super.verifySignature(
        proofValue,
        issuerDid,
        verificationMethod,
        hash,
      ),
    );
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

    test('a subclass overriding verifySignature is called and still enforces '
        'the key purpose', () async {
      final verifier = _CountingEddsaJcsVerifier(
        verifierDid: did,
        didResolver: resolver,
      );

      final valid = await verifier.verify(await issue(assertKey, assertVmId));
      expect(valid.isValid, isTrue, reason: valid.errors.join(', '));

      // The authentication-only key is refused before verifySignature runs.
      final refused = await verifier.verify(await issue(authKey, authVmId));
      expect(refused.isValid, isFalse);
      expect(verifier.calls, 1);
    });

    for (final mode in ['accept-all', 'root-zone']) {
      test('the key purpose holds whatever an override does ($mode)', () async {
        final verifier = _OverridingEddsaJcsVerifier(
          verifierDid: did,
          didResolver: resolver,
          mode: mode,
        );

        final valid = await verifier.verify(await issue(assertKey, assertVmId));
        expect(valid.isValid, isTrue, reason: valid.errors.join(', '));

        final refused = await verifier.verify(await issue(authKey, authVmId));
        expect(refused.isValid, isFalse);
        expect(
          refused.errors.join(' '),
          contains('not authorized for assertionMethod'),
        );
      });
    }

    test('is rejected when a credential proof is not for assertions', () async {
      final result = await verify(
        await issue(
          authKey,
          authVmId,
          proofPurpose: ProofPurpose.authentication,
        ),
      );
      expect(result.isValid, isFalse);
      expect(
        result.errors.join(' '),
        contains('invalid proof purpose, expected assertionMethod'),
      );
    });

    // The signer writes the document type, so a credential that also calls
    // itself a presentation must not get the presentation proof purpose.
    Future<Map<String, dynamic>> signRaw(
      Map<String, dynamic> document,
      Ed25519KeyPair keyPair,
      String vmId,
      ProofPurpose proofPurpose,
    ) async {
      final proof = await DataIntegrityEddsaJcsGenerator(
        signer: signerFor(keyPair, vmId),
        proofPurpose: proofPurpose,
      ).generate(document);
      return {...document, 'proof': proof.toJson()};
    }

    test('rejects a credential typed as a presentation and signed by an '
        'authentication-only key', () async {
      final document = await signRaw(
        {
          '@context': [dmV2ContextUrl],
          'type': ['VerifiableCredential', 'VerifiablePresentation'],
          'issuer': did,
          'credentialSubject': {'id': 'did:example:holder'},
        },
        authKey,
        authVmId,
        ProofPurpose.authentication,
      );

      final direct = await verify(document);
      expect(direct.isValid, isFalse);

      final viaCredentialContext = await DataIntegrityEddsaJcsVerifier(
        verifierDid: did,
        didResolver: resolver,
        verifiesPresentation: false,
      ).verify(document);
      expect(viaCredentialContext.isValid, isFalse);

      final viaPresentationContext = await DataIntegrityEddsaJcsVerifier(
        verifierDid: did,
        didResolver: resolver,
        verifiesPresentation: true,
      ).verify(document);
      expect(viaPresentationContext.isValid, isFalse);
    });

    test('refuses an issuer and key that name an earlier DID document '
        'version', () async {
      const versioned = '$did?versionId=1';
      final document = {
        '@context': [dmV2ContextUrl],
        'type': ['VerifiableCredential'],
        'issuer': versioned,
        'credentialSubject': {'id': 'did:example:holder'},
      };
      final proof = await DataIntegrityEddsaJcsGenerator(
        signer: DidSigner(
          did: versioned,
          didKeyId: '$versioned#assert-key',
          keyPair: assertKey,
          signatureScheme: SignatureScheme.ed25519,
        ),
      ).generate(document);

      final result = await DataIntegrityEddsaJcsVerifier(
        verifierDid: versioned,
        didResolver: resolver,
      ).verify({...document, 'proof': proof.toJson()});

      expect(result.isValid, isFalse);
      expect(result.errors.join(' '), contains('has a query'));
    });

    test('a presentation suite verifier refuses a credential', () async {
      final document = await signRaw(
        {
          '@context': [dmV2ContextUrl],
          'type': ['VerifiableCredential'],
          'issuer': did,
          'credentialSubject': {'id': 'did:example:holder'},
        },
        authKey,
        authVmId,
        ProofPurpose.authentication,
      );
      final result = await DataIntegrityEddsaJcsVerifier(
        verifierDid: did,
        didResolver: resolver,
        verifiesPresentation: true,
      ).verify(document);
      expect(result.isValid, isFalse);
    });

    test(
      'a presentation proof purpose must match the key relationship',
      () async {
        final presentation = {
          '@context': [dmV2ContextUrl],
          'type': ['VerifiablePresentation'],
          'holder': did,
        };
        Future<VerificationResult> verifyVp(Map<String, dynamic> document) =>
            DataIntegrityEddsaJcsVerifier(
              verifierDid: did,
              didResolver: resolver,
              verifiesPresentation: true,
            ).verify(document);

        final byAuthentication = await verifyVp(
          await signRaw(
            presentation,
            authKey,
            authVmId,
            ProofPurpose.authentication,
          ),
        );
        expect(
          byAuthentication.isValid,
          isTrue,
          reason: byAuthentication.errors.join(', '),
        );

        final byAssertion = await verifyVp(
          await signRaw(
            presentation,
            assertKey,
            assertVmId,
            ProofPurpose.assertionMethod,
          ),
        );
        // Presentations signed with the generator's default purpose keep
        // verifying, as long as the key is an assertionMethod key.
        expect(
          byAssertion.isValid,
          isTrue,
          reason: byAssertion.errors.join(', '),
        );

        final assertionByAuthKey = await verifyVp(
          await signRaw(
            presentation,
            authKey,
            authVmId,
            ProofPurpose.assertionMethod,
          ),
        );
        expect(assertionByAuthKey.isValid, isFalse);

        final authenticationByAssertKey = await verifyVp(
          await signRaw(
            presentation,
            assertKey,
            assertVmId,
            ProofPurpose.authentication,
          ),
        );
        expect(authenticationByAssertKey.isValid, isFalse);
      },
    );
  });

  group('EcdsaSecp256k1Signature2019 proof', () {
    const k1Did = 'did:web:k1.example.com';
    const k1AuthVmId = '$k1Did#auth-key';
    const k1AssertVmId = '$k1Did#assert-key';

    final (k1AuthKey, _) = Secp256k1KeyPair.generate();
    final (k1AssertKey, _) = Secp256k1KeyPair.generate();

    final k1Resolver = _StaticResolver(
      DidWeb.generateDocument(
        did: k1Did,
        verificationMethodIds: [k1AuthVmId, k1AssertVmId],
        publicKeys: [k1AuthKey.publicKey, k1AssertKey.publicKey],
        relationships: {
          VerificationRelationship.authentication: [k1AuthVmId],
          VerificationRelationship.assertionMethod: [k1AssertVmId],
        },
        serviceEndpoints: [],
      ),
    );

    Future<Map<String, dynamic>> issue(
      Secp256k1KeyPair keyPair,
      String vmId,
    ) async {
      final vc = await LdVcDm1Suite().issue(
        unsignedData: VcDataModelV1.fromJson({
          '@context': [dmV1ContextUrl],
          'type': ['VerifiableCredential'],
          'issuer': k1Did,
          'issuanceDate': '2024-01-01T00:00:00Z',
          'credentialSubject': {'id': 'did:example:holder'},
        }),
        proofGenerator: Secp256k1Signature2019Generator(
          signer: DidSigner(
            did: k1Did,
            didKeyId: vmId,
            keyPair: keyPair,
            signatureScheme: SignatureScheme.ecdsa_secp256k1_sha256,
          ),
        ),
      );
      return vc.toJson();
    }

    Future<VerificationResult> verify(
      Map<String, dynamic> document, {
      String issuerDid = k1Did,
    }) => Secp256k1Signature2019Verifier(
      issuerDid: issuerDid,
      didResolver: k1Resolver,
      verifiesPresentation: false,
    ).verify(document);

    test('verifies when signed by an assertionMethod key', () async {
      final result = await verify(await issue(k1AssertKey, k1AssertVmId));
      expect(result.isValid, isTrue, reason: result.errors.join(', '));
    });

    test('is rejected when signed by an authentication-only key', () async {
      final result = await verify(await issue(k1AuthKey, k1AuthVmId));
      expect(result.isValid, isFalse);
      expect(result.errors.join(' '), contains('not authorized'));
    });

    test('returns an invalid result for a key missing from the DID '
        'document', () async {
      final result = await verify(
        await issue(k1AssertKey, '$k1Did#missing-key'),
      );
      expect(result.isValid, isFalse);
      expect(result.errors.join(' '), contains('not found'));
    });

    test(
      'rejects a verificationMethod of another DID than the issuer',
      () async {
        final result = await verify(
          await issue(k1AssertKey, k1AssertVmId),
          issuerDid: 'did:web:other.example.com',
        );
        expect(result.isValid, isFalse);
        expect(
          result.errors.join(' '),
          contains('issuer DID does not match proof.verificationMethod DID'),
        );
      },
    );
  });

  group('ML-DSA-44 proof', () {
    const pqDid = 'did:example:mldsa-purpose';
    const pqAuthVmId = '$pqDid#auth-key';
    const pqAssertVmId = '$pqDid#assert-key';

    late MlDsa44KeyPair pqAuthKey;
    late MlDsa44KeyPair pqAssertKey;
    late DidResolver pqResolver;

    EmbeddedVerificationMethod methodFor(String id, MlDsa44KeyPair keyPair) =>
        VerificationMethodMultibase(
          id: id,
          type: 'Multikey',
          controller: pqDid,
          publicKeyMultibase: toMultiBase(
            toMultikey(keyPair.publicKey.bytes, KeyType.mldsa44),
            base: MultiBase.base64UrlNoPad,
          ),
        );

    setUpAll(() async {
      (pqAuthKey, _) = await MlDsa44KeyPair.fromSeed(
        Uint8List(32)..fillRange(0, 32, 3),
      );
      (pqAssertKey, _) = await MlDsa44KeyPair.fromSeed(
        Uint8List(32)..fillRange(0, 32, 4),
      );
      final authMethod = methodFor(pqAuthVmId, pqAuthKey);
      final assertMethod = methodFor(pqAssertVmId, pqAssertKey);
      pqResolver = _StaticResolver(
        DidDocument.create(
          id: pqDid,
          verificationMethod: [authMethod, assertMethod],
          authentication: [authMethod],
          assertionMethod: [assertMethod],
        ),
      );
    });

    DidSigner pqSignerFor(MlDsa44KeyPair keyPair, String vmId) => DidSigner(
      did: pqDid,
      didKeyId: vmId,
      keyPair: keyPair,
      signatureScheme: SignatureScheme.mldsa44,
    );

    final credential = {
      '@context': [dmV2ContextUrl],
      'type': ['VerifiableCredential'],
      'issuer': pqDid,
      'credentialSubject': {'id': 'did:example:holder'},
    };

    for (final cryptosuite in ['mldsa44-rdfc-2024', 'mldsa44-jcs-2024']) {
      final isJcs = cryptosuite.contains('jcs');

      Future<Map<String, dynamic>> sign(
        MlDsa44KeyPair keyPair,
        String vmId,
      ) async {
        final signer = pqSignerFor(keyPair, vmId);
        final EmbeddedProofGenerator generator = isJcs
            ? DataIntegrityMldsaJcsGenerator(signer: signer)
            : DataIntegrityMldsaRdfcGenerator(signer: signer);
        final proof = await generator.generate(credential);
        return {...credential, 'proof': proof.toJson()};
      }

      Future<VerificationResult> verify(Map<String, dynamic> document) => isJcs
          ? DataIntegrityMldsaJcsVerifier(
              verifierDid: pqDid,
              didResolver: pqResolver,
              verifiesPresentation: false,
            ).verify(document)
          : DataIntegrityMldsaRdfcVerifier(
              issuerDid: pqDid,
              didResolver: pqResolver,
              verifiesPresentation: false,
            ).verify(document);

      test(
        '$cryptosuite verifies when signed by an assertionMethod key',
        () async {
          final result = await verify(await sign(pqAssertKey, pqAssertVmId));
          expect(result.isValid, isTrue, reason: result.errors.join(', '));
        },
      );

      test('$cryptosuite is rejected when signed by an authentication-only '
          'key', () async {
        final result = await verify(await sign(pqAuthKey, pqAuthVmId));
        expect(result.isValid, isFalse);
      });
    }
  });
}
