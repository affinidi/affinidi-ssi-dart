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

/// A signed document that is neither a credential nor a presentation, such
/// as a request a party signs for `authentication` or `capabilityInvocation`.
void main() {
  const did = 'did:web:requester.example.com';
  const authVmId = '$did#auth-key';
  const assertVmId = '$did#assert-key';
  const invokeVmId = '$did#invoke-key';
  const delegateVmId = '$did#delegate-key';

  final authKey = Ed25519KeyPair.fromSeed(Uint8List(32)..fillRange(0, 32, 1));
  final assertKey = Ed25519KeyPair.fromSeed(Uint8List(32)..fillRange(0, 32, 2));
  final invokeKey = Ed25519KeyPair.fromSeed(Uint8List(32)..fillRange(0, 32, 3));
  final delegateKey = Ed25519KeyPair.fromSeed(
    Uint8List(32)..fillRange(0, 32, 4),
  );

  final document = DidWeb.generateDocument(
    did: did,
    verificationMethodIds: [authVmId, assertVmId, invokeVmId, delegateVmId],
    publicKeys: [
      authKey.publicKey,
      assertKey.publicKey,
      invokeKey.publicKey,
      delegateKey.publicKey,
    ],
    relationships: {
      VerificationRelationship.authentication: [authVmId],
      VerificationRelationship.assertionMethod: [assertVmId],
      VerificationRelationship.capabilityInvocation: [invokeVmId],
      VerificationRelationship.capabilityDelegation: [delegateVmId],
    },
    serviceEndpoints: [],
  );
  final resolver = _StaticResolver(document);

  Future<Map<String, dynamic>> sign(
    Ed25519KeyPair keyPair,
    String vmId,
    ProofPurpose proofPurpose, {
    Object type = 'https://example.com/tasks/request/1.0',
  }) async {
    final unsigned = <String, dynamic>{
      'id': 'urn:uuid:5f1b6c1e-6a40-4d8e-9a43-0f5a3c2d7b11',
      'type': type,
      'issuer': did,
      'payload': {'action': 'list'},
    };
    final proof = await DataIntegrityEddsaJcsGenerator(
      signer: DidSigner(
        did: did,
        didKeyId: vmId,
        keyPair: keyPair,
        signatureScheme: SignatureScheme.ed25519,
      ),
      proofPurpose: proofPurpose,
    ).generate(unsigned);
    return {...unsigned, 'proof': proof.toJson()};
  }

  Future<VerificationResult> verify(
    Map<String, dynamic> signed, {
    ProofPurpose? expectedProofPurpose,
    bool? verifiesPresentation,
  }) => DataIntegrityEddsaJcsVerifier(
    verifierDid: did,
    didResolver: resolver,
    verifiesPresentation: verifiesPresentation,
    expectedProofPurpose: expectedProofPurpose,
  ).verify(signed);

  test(
    'an authentication proof verifies when authentication is expected',
    () async {
      final result = await verify(
        await sign(authKey, authVmId, ProofPurpose.authentication),
        expectedProofPurpose: ProofPurpose.authentication,
      );
      expect(result.isValid, isTrue, reason: result.errors.join(', '));
    },
  );

  test('a capabilityInvocation proof verifies when capabilityInvocation is '
      'expected', () async {
    final result = await verify(
      await sign(invokeKey, invokeVmId, ProofPurpose.capabilityInvocation),
      expectedProofPurpose: ProofPurpose.capabilityInvocation,
    );
    expect(result.isValid, isTrue, reason: result.errors.join(', '));
  });

  test('a proof claiming another purpose is refused', () async {
    final result = await verify(
      await sign(assertKey, assertVmId, ProofPurpose.assertionMethod),
      expectedProofPurpose: ProofPurpose.authentication,
    );
    expect(result.isValid, isFalse);
    expect(
      result.errors.join(' '),
      contains('invalid proof purpose, expected authentication'),
    );
  });

  test('a key not listed under the expected relationship is refused', () async {
    final result = await verify(
      await sign(assertKey, assertVmId, ProofPurpose.authentication),
      expectedProofPurpose: ProofPurpose.authentication,
    );
    expect(result.isValid, isFalse);
    expect(
      result.errors.join(' '),
      contains('not authorized for authentication'),
    );
  });

  test('keyAgreement is never accepted', () async {
    final result = await verify(
      await sign(authKey, authVmId, ProofPurpose.keyAgreement),
      expectedProofPurpose: ProofPurpose.keyAgreement,
    );
    expect(result.isValid, isFalse);
    expect(
      result.errors.join(' '),
      contains('keyAgreement does not authorise a signature'),
    );
  });

  group('without an expected purpose', () {
    test('an authentication proof on such a document is refused, as '
        'before', () async {
      final result = await verify(
        await sign(authKey, authVmId, ProofPurpose.authentication),
      );
      expect(result.isValid, isFalse);
      expect(
        result.errors.join(' '),
        contains('invalid proof purpose, expected assertionMethod'),
      );
    });

    test('an assertionMethod proof still verifies', () async {
      final result = await verify(
        await sign(assertKey, assertVmId, ProofPurpose.assertionMethod),
      );
      expect(result.isValid, isTrue, reason: result.errors.join(', '));
    });
  });

  group('on a credential or presentation, the expected purpose only '
      'narrows what its kind accepts', () {
    test('a credential is refused when authentication is expected', () async {
      final result = await verify(
        await sign(
          authKey,
          authVmId,
          ProofPurpose.authentication,
          type: ['VerifiableCredential'],
        ),
        expectedProofPurpose: ProofPurpose.authentication,
        verifiesPresentation: false,
      );
      expect(result.isValid, isFalse);
      expect(
        result.errors.join(' '),
        contains('a credential accepts only assertionMethod'),
      );
    });

    test('a credential verifies when assertionMethod is expected', () async {
      final result = await verify(
        await sign(
          assertKey,
          assertVmId,
          ProofPurpose.assertionMethod,
          type: ['VerifiableCredential'],
        ),
        expectedProofPurpose: ProofPurpose.assertionMethod,
      );
      expect(result.isValid, isTrue, reason: result.errors.join(', '));
    });

    test('a presentation is refused when capabilityInvocation is '
        'expected', () async {
      final result = await verify(
        await sign(
          invokeKey,
          invokeVmId,
          ProofPurpose.capabilityInvocation,
          type: ['VerifiablePresentation'],
        ),
        expectedProofPurpose: ProofPurpose.capabilityInvocation,
      );
      expect(result.isValid, isFalse);
      expect(
        result.errors.join(' '),
        contains(
          'a presentation accepts only authentication or assertionMethod',
        ),
      );
    });

    test('a presentation verifies when authentication is expected', () async {
      final result = await verify(
        await sign(
          authKey,
          authVmId,
          ProofPurpose.authentication,
          type: ['VerifiablePresentation'],
        ),
        expectedProofPurpose: ProofPurpose.authentication,
      );
      expect(result.isValid, isTrue, reason: result.errors.join(', '));
    });

    test('a verifier for presentations refuses capabilityInvocation even on '
        'a document not typed as one', () async {
      final result = await verify(
        await sign(invokeKey, invokeVmId, ProofPurpose.capabilityInvocation),
        expectedProofPurpose: ProofPurpose.capabilityInvocation,
        verifiesPresentation: true,
      );
      expect(result.isValid, isFalse);
      expect(
        result.errors.join(' '),
        contains(
          'a presentation accepts only authentication or assertionMethod',
        ),
      );
    });
  });

  test('a verifier for presentations still refuses a document typed as a '
      'credential, whatever purpose is expected', () async {
    final unsigned = <String, dynamic>{
      'type': ['VerifiableCredential'],
      'issuer': did,
    };
    final proof = await DataIntegrityEddsaJcsGenerator(
      signer: DidSigner(
        did: did,
        didKeyId: authVmId,
        keyPair: authKey,
        signatureScheme: SignatureScheme.ed25519,
      ),
      proofPurpose: ProofPurpose.authentication,
    ).generate(unsigned);
    final result = await DataIntegrityEddsaJcsVerifier(
      verifierDid: did,
      didResolver: resolver,
      verifiesPresentation: true,
      expectedProofPurpose: ProofPurpose.authentication,
    ).verify({...unsigned, 'proof': proof.toJson()});
    expect(result.isValid, isFalse);
    expect(
      result.errors.join(' '),
      contains(
        'document type does not match the kind of document being verified',
      ),
    );
  });

  group('capabilityDelegation', () {
    test('a capabilityDelegation proof verifies when capabilityDelegation is '
        'expected', () async {
      final result = await verify(
        await sign(
          delegateKey,
          delegateVmId,
          ProofPurpose.capabilityDelegation,
        ),
        expectedProofPurpose: ProofPurpose.capabilityDelegation,
      );
      expect(result.isValid, isTrue, reason: result.errors.join(', '));
    });

    test(
      'a capabilityInvocation key cannot sign for capabilityDelegation',
      () async {
        final result = await verify(
          await sign(invokeKey, invokeVmId, ProofPurpose.capabilityDelegation),
          expectedProofPurpose: ProofPurpose.capabilityDelegation,
        );
        expect(result.isValid, isFalse);
        expect(
          result.errors.join(' '),
          contains('not authorized for capabilityDelegation'),
        );
      },
    );
  });

  test('a presentation verifies when assertionMethod is expected', () async {
    final result = await verify(
      await sign(
        assertKey,
        assertVmId,
        ProofPurpose.assertionMethod,
        type: ['VerifiablePresentation'],
      ),
      expectedProofPurpose: ProofPurpose.assertionMethod,
      verifiesPresentation: true,
    );
    expect(result.isValid, isTrue, reason: result.errors.join(', '));
  });

  test('a verifier for anything but presentations accepts the expected '
      'purpose on a document that is not a credential', () async {
    final result = await verify(
      await sign(authKey, authVmId, ProofPurpose.authentication),
      expectedProofPurpose: ProofPurpose.authentication,
      verifiesPresentation: false,
    );
    expect(result.isValid, isTrue, reason: result.errors.join(', '));
  });

  group('Secp256k1Signature2019Verifier', () {
    const secpDid = 'did:web:secp-requester.example.com';
    const secpInvokeVmId = '$secpDid#invoke-key';
    final (secpKey, _) = Secp256k1KeyPair.generate();
    final secpResolver = _StaticResolver(
      DidWeb.generateDocument(
        did: secpDid,
        verificationMethodIds: [secpInvokeVmId],
        publicKeys: [secpKey.publicKey],
        relationships: {
          VerificationRelationship.capabilityInvocation: [secpInvokeVmId],
        },
        serviceEndpoints: [],
      ),
    );

    Future<VerificationResult> signAndVerify(
      ProofPurpose expectedProofPurpose,
    ) async {
      final unsigned = <String, dynamic>{
        '@context': {'@vocab': 'https://example.com/tasks#'},
        'type': 'Request',
        'issuer': secpDid,
        'action': 'list',
      };
      final proof = await Secp256k1Signature2019Generator(
        signer: DidSigner(
          did: secpDid,
          didKeyId: secpInvokeVmId,
          keyPair: secpKey,
          signatureScheme: SignatureScheme.ecdsa_secp256k1_sha256,
        ),
        proofPurpose: ProofPurpose.capabilityInvocation,
      ).generate(unsigned);
      return Secp256k1Signature2019Verifier(
        issuerDid: secpDid,
        didResolver: secpResolver,
        expectedProofPurpose: expectedProofPurpose,
      ).verify({...unsigned, 'proof': proof.toJson()});
    }

    test('verifies a capabilityInvocation proof when it is expected', () async {
      final result = await signAndVerify(ProofPurpose.capabilityInvocation);
      expect(result.isValid, isTrue, reason: result.errors.join(', '));
    });

    test('refuses it when another purpose is expected', () async {
      final result = await signAndVerify(ProofPurpose.authentication);
      expect(result.isValid, isFalse);
      expect(
        result.errors.join(' '),
        contains('invalid proof purpose, expected authentication'),
      );
    });
  });

  group('a type given as the full URL or with spaces counts the same', () {
    for (final (label, type) in [
      (
        'the full credential URL',
        'https://www.w3.org/2018/credentials#VerifiableCredential',
      ),
      ('the credential term with spaces', ' VerifiableCredential '),
    ]) {
      test('a credential typed with $label is refused when authentication is '
          'expected', () async {
        final result = await verify(
          await sign(
            authKey,
            authVmId,
            ProofPurpose.authentication,
            type: [type],
          ),
          expectedProofPurpose: ProofPurpose.authentication,
        );
        expect(result.isValid, isFalse);
        expect(
          result.errors.join(' '),
          contains('a credential accepts only assertionMethod'),
        );
      });

      test('a credential typed with $label verifies when assertionMethod is '
          'expected', () async {
        final result = await verify(
          await sign(
            assertKey,
            assertVmId,
            ProofPurpose.assertionMethod,
            type: [type],
          ),
          expectedProofPurpose: ProofPurpose.assertionMethod,
        );
        expect(result.isValid, isTrue, reason: result.errors.join(', '));
      });
    }

    for (final (label, type) in [
      (
        'the full presentation URL',
        'https://www.w3.org/2018/credentials#VerifiablePresentation',
      ),
      ('the presentation term with spaces', ' VerifiablePresentation '),
    ]) {
      test('a verifier for presentations accepts a presentation typed with '
          '$label when authentication is expected', () async {
        final result = await verify(
          await sign(
            authKey,
            authVmId,
            ProofPurpose.authentication,
            type: [type],
          ),
          expectedProofPurpose: ProofPurpose.authentication,
          verifiesPresentation: true,
        );
        expect(result.isValid, isTrue, reason: result.errors.join(', '));
      });
    }

    test('a verifier for anything but presentations refuses a document typed '
        'with the full presentation URL', () async {
      final result = await verify(
        await sign(
          authKey,
          authVmId,
          ProofPurpose.authentication,
          type: ['https://www.w3.org/2018/credentials#VerifiablePresentation'],
        ),
        expectedProofPurpose: ProofPurpose.authentication,
        verifiesPresentation: false,
      );
      expect(result.isValid, isFalse);
      expect(
        result.errors.join(' '),
        contains(
          'document type does not match the kind of document being verified',
        ),
      );
    });
  });

  group(
    'without an expected purpose, the type matches exactly, as in 4.5.0',
    () {
      const credentialUrl =
          'https://www.w3.org/2018/credentials#VerifiableCredential';
      const presentationUrl =
          'https://www.w3.org/2018/credentials#VerifiablePresentation';

      test('a document typed only with the full presentation URL gets the '
          'rules for anything but presentations', () async {
        final result = await verify(
          await sign(
            authKey,
            authVmId,
            ProofPurpose.authentication,
            type: [presentationUrl],
          ),
        );
        expect(result.isValid, isFalse);
        expect(
          result.errors.join(' '),
          contains('invalid proof purpose, expected assertionMethod'),
        );
      });

      for (final (label, type, verifiesPresentation) in [
        (
          'a credential that also names the full presentation URL',
          ['VerifiableCredential', presentationUrl],
          false,
        ),
        (
          'a credential that also names the presentation term with spaces',
          ['VerifiableCredential', ' VerifiablePresentation '],
          false,
        ),
        (
          'a credential that also names the full presentation URL, with no '
              'presentation flag',
          ['VerifiableCredential', presentationUrl],
          null,
        ),
      ]) {
        test('$label verifies with an assertionMethod proof', () async {
          final result = await verify(
            await sign(
              assertKey,
              assertVmId,
              ProofPurpose.assertionMethod,
              type: type,
            ),
            verifiesPresentation: verifiesPresentation,
          );
          expect(result.isValid, isTrue, reason: result.errors.join(', '));
        });
      }

      test('a presentation that also names the full credential URL verifies '
          'with an authentication proof', () async {
        final result = await verify(
          await sign(
            authKey,
            authVmId,
            ProofPurpose.authentication,
            type: ['VerifiablePresentation', credentialUrl],
          ),
          verifiesPresentation: true,
        );
        expect(result.isValid, isTrue, reason: result.errors.join(', '));
      });
    },
  );
}
