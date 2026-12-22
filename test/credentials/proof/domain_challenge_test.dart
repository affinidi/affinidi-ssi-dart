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

typedef _Sign =
    Future<Map<String, dynamic>> Function({
      String? challenge,
      List<String>? domain,
    });

typedef _Verify =
    Future<VerificationResult> Function(
      Map<String, dynamic> signed, {
      String? challenge,
      List<String>? domain,
    });

typedef _GeneratorFactory =
    EmbeddedProofGenerator Function(
      DidSigner signer, {
      String? challenge,
      List<String>? domain,
    });

typedef _VerifierFactory =
    EmbeddedProofVerifier Function(
      String did,
      DidResolver resolver, {
      String? challenge,
      List<String>? domain,
    });

const _did = 'did:web:signer.example.com';

/// A document for the JCS suites, which canonicalize plain JSON.
const _jsonDocument = <String, dynamic>{
  'type': 'https://example.com/document/1.0',
  'issuer': _did,
};

/// A document for Secp256k1Signature2019, which needs a JSON-LD context.
const _jsonLdDocument = <String, dynamic>{
  '@context': {'@vocab': 'https://example.com/document#'},
  'type': 'Document',
  'issuer': _did,
};

/// A credential for the Data Integrity RDFC suites, which require the
/// credentials v2 or a data integrity context.
const _credentialV2 = <String, dynamic>{
  '@context': ['https://www.w3.org/ns/credentials/v2'],
  'type': ['VerifiableCredential'],
  'issuer': _did,
  'credentialSubject': {'id': 'did:example:subject'},
};

/// VC Data Integrity "Verify Proof" steps 6 and 7: a verifier given a
/// domain or challenge refuses a proof that does not carry the same.
///
/// Every proof verifier is covered, so a subclass that overrides `verify`
/// cannot drop the check unnoticed.
void main() {
  _verifierGroup(
    'DataIntegrityEddsaJcsVerifier',
    keyPair: Ed25519KeyPair.fromSeed(Uint8List(32)..fillRange(0, 32, 1)),
    scheme: SignatureScheme.ed25519,
    document: _jsonDocument,
    generator: (signer, {challenge, domain}) => DataIntegrityEddsaJcsGenerator(
      signer: signer,
      challenge: challenge,
      domain: domain,
    ),
    verifier: (did, resolver, {challenge, domain}) =>
        DataIntegrityEddsaJcsVerifier(
          verifierDid: did,
          didResolver: resolver,
          challenge: challenge,
          domain: domain,
        ),
  );

  _verifierGroup(
    'DataIntegrityEddsaRdfcVerifier',
    keyPair: Ed25519KeyPair.fromSeed(Uint8List(32)..fillRange(0, 32, 1)),
    scheme: SignatureScheme.ed25519,
    document: _credentialV2,
    generator: (signer, {challenge, domain}) => DataIntegrityEddsaRdfcGenerator(
      signer: signer,
      challenge: challenge,
      domain: domain,
    ),
    verifier: (did, resolver, {challenge, domain}) =>
        DataIntegrityEddsaRdfcVerifier(
          issuerDid: did,
          didResolver: resolver,
          challenge: challenge,
          domain: domain,
        ),
  );

  _verifierGroup(
    'DataIntegrityEcdsaJcsVerifier',
    keyPair: P256KeyPair.generate().$1,
    scheme: SignatureScheme.ecdsa_p256_sha256,
    document: _jsonDocument,
    generator: (signer, {challenge, domain}) => DataIntegrityEcdsaJcsGenerator(
      signer: signer,
      challenge: challenge,
      domain: domain,
    ),
    verifier: (did, resolver, {challenge, domain}) =>
        DataIntegrityEcdsaJcsVerifier(
          verifierDid: did,
          didResolver: resolver,
          challenge: challenge,
          domain: domain,
        ),
  );

  _verifierGroup(
    'DataIntegrityEcdsaRdfcVerifier',
    keyPair: P256KeyPair.generate().$1,
    scheme: SignatureScheme.ecdsa_p256_sha256,
    document: _credentialV2,
    generator: (signer, {challenge, domain}) => DataIntegrityEcdsaRdfcGenerator(
      signer: signer,
      challenge: challenge,
      domain: domain,
    ),
    verifier: (did, resolver, {challenge, domain}) =>
        DataIntegrityEcdsaRdfcVerifier(
          issuerDid: did,
          didResolver: resolver,
          challenge: challenge,
          domain: domain,
        ),
  );

  _verifierGroup(
    'DataIntegrityMldsaJcsVerifier',
    keyPair: MlDsa44KeyPair.generate().$1,
    scheme: SignatureScheme.mldsa44,
    document: _jsonDocument,
    generator: (signer, {challenge, domain}) => DataIntegrityMldsaJcsGenerator(
      signer: signer,
      challenge: challenge,
      domain: domain,
    ),
    verifier: (did, resolver, {challenge, domain}) =>
        DataIntegrityMldsaJcsVerifier(
          verifierDid: did,
          didResolver: resolver,
          challenge: challenge,
          domain: domain,
        ),
  );

  _verifierGroup(
    'DataIntegrityMldsaRdfcVerifier',
    keyPair: MlDsa44KeyPair.generate().$1,
    scheme: SignatureScheme.mldsa44,
    document: _credentialV2,
    generator: (signer, {challenge, domain}) => DataIntegrityMldsaRdfcGenerator(
      signer: signer,
      challenge: challenge,
      domain: domain,
    ),
    verifier: (did, resolver, {challenge, domain}) =>
        DataIntegrityMldsaRdfcVerifier(
          issuerDid: did,
          didResolver: resolver,
          challenge: challenge,
          domain: domain,
        ),
  );

  _verifierGroup(
    'Secp256k1Signature2019Verifier',
    keyPair: Secp256k1KeyPair.generate().$1,
    scheme: SignatureScheme.ecdsa_secp256k1_sha256,
    document: _jsonLdDocument,
    generator: (signer, {challenge, domain}) => Secp256k1Signature2019Generator(
      signer: signer,
      challenge: challenge,
      domain: domain,
    ),
    verifier: (did, resolver, {challenge, domain}) =>
        Secp256k1Signature2019Verifier(
          issuerDid: did,
          didResolver: resolver,
          challenge: challenge,
          domain: domain,
        ),
  );
}

void _verifierGroup(
  String name, {
  required KeyPair keyPair,
  required SignatureScheme scheme,
  required Map<String, dynamic> document,
  required _GeneratorFactory generator,
  required _VerifierFactory verifier,
}) {
  group(name, () {
    const vmId = '$_did#key-1';
    final signer = DidSigner(
      did: _did,
      didKeyId: vmId,
      keyPair: keyPair,
      signatureScheme: scheme,
    );
    final resolver = _StaticResolver(
      DidWeb.generateDocument(
        did: _did,
        verificationMethodIds: [vmId],
        publicKeys: [keyPair.publicKey],
        relationships: {
          VerificationRelationship.assertionMethod: [vmId],
        },
        serviceEndpoints: [],
      ),
    );

    Future<Map<String, dynamic>> sign({
      String? challenge,
      List<String>? domain,
    }) async {
      final proof = await generator(
        signer,
        challenge: challenge,
        domain: domain,
      ).generate(Map.of(document));
      return {...document, 'proof': proof.toJson()};
    }

    Future<VerificationResult> verify(
      Map<String, dynamic> signed, {
      String? challenge,
      List<String>? domain,
    }) => verifier(
      _did,
      resolver,
      challenge: challenge,
      domain: domain,
    ).verify(signed);

    _domainAndChallengeTests(sign, verify);
  });
}

void _domainAndChallengeTests(_Sign sign, _Verify verify) {
  void expectValid(VerificationResult result) =>
      expect(result.isValid, isTrue, reason: result.errors.join(', '));

  void expectRefused(VerificationResult result, String error) {
    expect(result.isValid, isFalse);
    expect(result.errors, contains(error));
  }

  group('without a domain or challenge given to the verifier', () {
    test('a proof without them verifies', () async {
      expectValid(await verify(await sign()));
    });

    test('a proof with them verifies', () async {
      expectValid(
        await verify(
          await sign(challenge: 'nonce-1', domain: ['verifier.example']),
        ),
      );
    });
  });

  group('with a challenge given to the verifier', () {
    test('a proof with the same challenge verifies', () async {
      expectValid(
        await verify(await sign(challenge: 'nonce-1'), challenge: 'nonce-1'),
      );
    });

    test('a proof without a challenge is refused', () async {
      expectRefused(
        await verify(await sign(), challenge: 'nonce-1'),
        'invalid or missing proof.challenge',
      );
    });

    test('a proof with another challenge is refused', () async {
      expectRefused(
        await verify(await sign(challenge: 'old-nonce'), challenge: 'nonce-1'),
        'invalid or missing proof.challenge',
      );
    });
  });

  group('with a domain given to the verifier', () {
    test('a proof with the same domain verifies', () async {
      expectValid(
        await verify(
          await sign(domain: ['verifier.example']),
          domain: ['verifier.example'],
        ),
      );
    });

    test('a proof with the same domains in another order verifies', () async {
      expectValid(
        await verify(
          await sign(domain: ['a.example', 'b.example']),
          domain: ['b.example', 'a.example'],
        ),
      );
    });

    test('a proof without a domain is refused', () async {
      expectRefused(
        await verify(await sign(), domain: ['verifier.example']),
        'invalid or missing proof.domain',
      );
    });

    test('a proof for another domain is refused', () async {
      expectRefused(
        await verify(
          await sign(domain: ['attacker.example']),
          domain: ['verifier.example'],
        ),
        'invalid or missing proof.domain',
      );
    });

    test('a proof for more domains than given is refused', () async {
      expectRefused(
        await verify(
          await sign(domain: ['verifier.example', 'other.example']),
          domain: ['verifier.example'],
        ),
        'invalid or missing proof.domain',
      );
    });

    test('a proof for fewer domains than given is refused', () async {
      expectRefused(
        await verify(
          await sign(domain: ['verifier.example']),
          domain: ['verifier.example', 'other.example'],
        ),
        'invalid or missing proof.domain',
      );
    });

    for (final (label, signedDomain) in [
      ('without a domain', null),
      ('for a domain', ['verifier.example']),
    ]) {
      test('an empty domain list refuses a proof $label', () async {
        expectRefused(
          await verify(await sign(domain: signedDomain), domain: []),
          'invalid or missing proof.domain',
        );
      });
    }
  });

  group('a domain or challenge that is not a string', () {
    for (final (field, value, error) in [
      ('domain', 12345, 'invalid or missing proof.domain'),
      ('domain', ['verifier.example', 1], 'invalid or missing proof.domain'),
      ('challenge', 12345, 'invalid or missing proof.challenge'),
    ]) {
      test('is refused, not thrown, for $field $value', () async {
        final signed = await sign(
          challenge: 'nonce-1',
          domain: ['verifier.example'],
        );
        final proof = Map<String, dynamic>.of(
          signed['proof'] as Map<String, dynamic>,
        )..[field] = value;

        expectRefused(
          await verify(
            {...signed, 'proof': proof},
            challenge: 'nonce-1',
            domain: ['verifier.example'],
          ),
          error,
        );
      });
    }
  });
}
