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

/// VC Data Integrity "Verify Proof" steps 6 and 7: a verifier given a
/// domain or challenge refuses a proof that does not carry the same.
void main() {
  group('DataIntegrityEddsaJcsVerifier', () {
    const did = 'did:web:signer.example.com';
    const vmId = '$did#key-1';
    final keyPair = Ed25519KeyPair.fromSeed(Uint8List(32)..fillRange(0, 32, 1));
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

    Future<Map<String, dynamic>> sign({
      String? challenge,
      List<String>? domain,
    }) async {
      final unsigned = <String, dynamic>{
        'type': 'https://example.com/document/1.0',
        'issuer': did,
      };
      final proof = await DataIntegrityEddsaJcsGenerator(
        signer: DidSigner(
          did: did,
          didKeyId: vmId,
          keyPair: keyPair,
          signatureScheme: SignatureScheme.ed25519,
        ),
        challenge: challenge,
        domain: domain,
      ).generate(unsigned);
      return {...unsigned, 'proof': proof.toJson()};
    }

    Future<VerificationResult> verify(
      Map<String, dynamic> signed, {
      String? challenge,
      List<String>? domain,
    }) => DataIntegrityEddsaJcsVerifier(
      verifierDid: did,
      didResolver: resolver,
      challenge: challenge,
      domain: domain,
    ).verify(signed);

    _domainAndChallengeTests(sign, verify);
  });

  group('Secp256k1Signature2019Verifier', () {
    const did = 'did:web:secp-signer.example.com';
    const vmId = '$did#key-1';
    final (keyPair, _) = Secp256k1KeyPair.generate();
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

    Future<Map<String, dynamic>> sign({
      String? challenge,
      List<String>? domain,
    }) async {
      final unsigned = <String, dynamic>{
        '@context': {'@vocab': 'https://example.com/document#'},
        'type': 'Document',
        'issuer': did,
      };
      final proof = await Secp256k1Signature2019Generator(
        signer: DidSigner(
          did: did,
          didKeyId: vmId,
          keyPair: keyPair,
          signatureScheme: SignatureScheme.ecdsa_secp256k1_sha256,
        ),
        challenge: challenge,
        domain: domain,
      ).generate(unsigned);
      return {...unsigned, 'proof': proof.toJson()};
    }

    Future<VerificationResult> verify(
      Map<String, dynamic> signed, {
      String? challenge,
      List<String>? domain,
    }) => Secp256k1Signature2019Verifier(
      issuerDid: did,
      didResolver: resolver,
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

    test('an empty domain list checks nothing', () async {
      expectValid(await verify(await sign(), domain: []));
    });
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
