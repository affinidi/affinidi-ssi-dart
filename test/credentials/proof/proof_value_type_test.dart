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

/// The proof value comes from the document being verified, so a verifier
/// must refuse one that is not a string rather than throw on it.
void main() {
  const malformedValues = <String, Object>{
    'a number': 12345,
    'a map': {'value': 'z123'},
    'a list': ['z123'],
  };
  const malformedMultibase = <String, String>{
    'empty': '',
    'without a multibase prefix': 'abc',
    'not base58': 'z!!!',
    'not base64url': 'u!!!',
    'base58 with a character above U+00FF': 'z€',
  };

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

    Future<Map<String, dynamic>> sign() async {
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
      ).generate(unsigned);
      return {...unsigned, 'proof': proof.toJson()};
    }

    Future<VerificationResult> verify(Map<String, dynamic> signed) =>
        DataIntegrityEddsaJcsVerifier(
          verifierDid: did,
          didResolver: resolver,
        ).verify(signed);

    test('verifies the proof as signed', () async {
      final result = await verify(await sign());
      expect(result.isValid, isTrue, reason: result.errors.join(', '));
    });

    test(
      'leaves the caller\'s document unchanged, so it verifies again',
      () async {
        final signed = await sign();
        final proofBefore = Map<String, dynamic>.of(
          signed['proof'] as Map<String, dynamic>,
        );

        final first = await verify(signed);
        final second = await verify(signed);

        expect(first.isValid, isTrue, reason: first.errors.join(', '));
        expect(second.isValid, isTrue, reason: second.errors.join(', '));
        expect(signed['proof'], equals(proofBefore));
      },
    );

    for (final MapEntry(key: label, value: value) in malformedValues.entries) {
      test('refuses a proofValue that is $label', () async {
        final signed = await sign();
        final proof = Map<String, dynamic>.of(
          signed['proof'] as Map<String, dynamic>,
        );
        proof['proofValue'] = value;

        final result = await verify({...signed, 'proof': proof});

        expect(result.isValid, isFalse);
        expect(result.errors, contains('invalid proofValue'));
      });
    }

    for (final MapEntry(key: label, value: value)
        in malformedMultibase.entries) {
      test('refuses a proofValue that is $label', () async {
        final signed = await sign();
        final proof = Map<String, dynamic>.of(
          signed['proof'] as Map<String, dynamic>,
        );
        proof['proofValue'] = value;

        final result = await verify({...signed, 'proof': proof});

        expect(result.isValid, isFalse);
        expect(result.errors.single, contains('requires valid multibase'));
      });
    }

    test('still reports a missing proofValue as missing', () async {
      final signed = await sign();
      final proof = Map<String, dynamic>.of(
        signed['proof'] as Map<String, dynamic>,
      )..remove('proofValue');

      final result = await verify({...signed, 'proof': proof});

      expect(result.isValid, isFalse);
      expect(result.errors, contains('missing proofValue'));
    });
  });

  group('DataIntegrityEddsaRdfcVerifier', () {
    const did = 'did:web:rdfc-signer.example.com';
    const vmId = '$did#key-1';
    final keyPair = Ed25519KeyPair.fromSeed(Uint8List(32)..fillRange(0, 32, 2));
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
        '@context': ['https://www.w3.org/ns/credentials/v2'],
        'type': ['VerifiableCredential'],
        'issuer': did,
        'credentialSubject': {'id': 'did:example:subject'},
      };
      final proof = await DataIntegrityEddsaRdfcGenerator(
        signer: DidSigner(
          did: did,
          didKeyId: vmId,
          keyPair: keyPair,
          signatureScheme: SignatureScheme.ed25519,
        ),
      ).generate(unsigned);
      return {...unsigned, 'proof': proof.toJson()};
    }

    Future<VerificationResult> verify(Map<String, dynamic> signed) =>
        DataIntegrityEddsaRdfcVerifier(
          issuerDid: did,
          didResolver: resolver,
        ).verify(signed);

    test('verifies the proof as signed', () async {
      final result = await verify(await sign());
      expect(result.isValid, isTrue, reason: result.errors.join(', '));
    });

    for (final MapEntry(key: label, value: value)
        in malformedMultibase.entries) {
      test('refuses a proofValue that is $label', () async {
        final signed = await sign();
        final proof = Map<String, dynamic>.of(
          signed['proof'] as Map<String, dynamic>,
        );
        proof['proofValue'] = value;

        final result = await verify({...signed, 'proof': proof});

        expect(result.isValid, isFalse);
        expect(
          result.errors.single,
          startsWith('proof value is not valid multibase'),
        );
      });
    }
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

    Future<Map<String, dynamic>> sign() async {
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
      ).generate(unsigned);
      return {...unsigned, 'proof': proof.toJson()};
    }

    Future<VerificationResult> verify(Map<String, dynamic> signed) =>
        Secp256k1Signature2019Verifier(
          issuerDid: did,
          didResolver: resolver,
        ).verify(signed);

    test('verifies the proof as signed', () async {
      final result = await verify(await sign());
      expect(result.isValid, isTrue, reason: result.errors.join(', '));
    });

    test(
      'leaves the caller\'s document unchanged, so it verifies again',
      () async {
        final signed = await sign();
        final proofBefore = Map<String, dynamic>.of(
          signed['proof'] as Map<String, dynamic>,
        );

        final first = await verify(signed);
        final second = await verify(signed);

        expect(first.isValid, isTrue, reason: first.errors.join(', '));
        expect(second.isValid, isTrue, reason: second.errors.join(', '));
        expect(signed['proof'], equals(proofBefore));
      },
    );

    for (final MapEntry(key: label, value: value) in malformedValues.entries) {
      test('refuses a jws that is $label', () async {
        final signed = await sign();
        final proof = Map<String, dynamic>.of(
          signed['proof'] as Map<String, dynamic>,
        );
        proof['jws'] = value;

        final result = await verify({...signed, 'proof': proof});

        expect(result.isValid, isFalse);
        expect(result.errors, contains('invalid jws'));
      });
    }

    // Malformed JWS: it cannot be parsed, or its header breaks a JWS rule.
    // verify() reports these and the ones below the same way; the split
    // follows verifyJws, and each case checks its reason.
    const malformedJws = <String, (String, String)>{
      'empty': ('', 'Invalid JWS compact serialization'),
      'not a JWS': ('abc', 'Invalid JWS compact serialization'),
      'two compact parts': ('a.b', 'Invalid JWS compact serialization'),
      'more than one detached separator': (
        'a..b..c',
        'Invalid detached JWS format',
      ),
      'a header that is not base64url': (
        '!!!..AAAA',
        'JWS header is not base64url JSON',
      ),
      'a header that is not JSON': (
        'bm90IGpzb24..AAAA',
        'JWS header is not base64url JSON',
      ),
      'a signature that is not base64url': (
        'eyJhbGciOiJFUzI1NksifQ..!!!',
        'JWS signature is not base64url',
      ),
      // [1]
      'a header that is a JSON array': (
        'WzFd..AAAA',
        'JWS header is not a JSON object',
      ),
      // {}
      'a header without alg': (
        'e30..AAAA',
        'Missing or invalid alg in JWS header',
      ),
      // {"alg":5}
      'a header whose alg is a number': (
        'eyJhbGciOjV9..AAAA',
        'Missing or invalid alg in JWS header',
      ),
      // {"alg":"ES256K","kid":5}
      'a header whose kid is a number': (
        'eyJhbGciOiJFUzI1NksiLCJraWQiOjV9..AAAA',
        'Invalid kid in JWS header',
      ),
      // {"alg":"ES256K","b64":false}
      'a header with b64 false but without crit': (
        'eyJhbGciOiJFUzI1NksiLCJiNjQiOmZhbHNlfQ..AAAA',
        'b64=false must appear in crit',
      ),
      // {"alg":"ES256K","b64":false,"crit":["b64"]} with a payload
      'a compact JWS with a payload and b64 false': (
        'eyJhbGciOiJFUzI1NksiLCJiNjQiOmZhbHNlLCJjcml0IjpbImI2NCJdfQ'
            '.cGF5bG9hZA.AAAA',
        'encoded payload must be empty',
      ),
      // {"alg":"ES256K","b64":"false"}
      'a header whose b64 is a string': (
        'eyJhbGciOiJFUzI1NksiLCJiNjQiOiJmYWxzZSJ9..AAAA',
        'Invalid b64 in JWS header',
      ),
      // {"alg":"ES256K","b64":0}
      'a header whose b64 is a number': (
        'eyJhbGciOiJFUzI1NksiLCJiNjQiOjB9..AAAA',
        'Invalid b64 in JWS header',
      ),
      // {"alg":"ES256K","crit":"b64"}
      'a header whose crit is not a list': (
        'eyJhbGciOiJFUzI1NksiLCJjcml0IjoiYjY0In0..AAAA',
        'Invalid crit in JWS header',
      ),
      // {"alg":"ES256K","crit":[]}
      'a header whose crit is empty': (
        'eyJhbGciOiJFUzI1NksiLCJjcml0IjpbXX0..AAAA',
        'Invalid crit in JWS header',
      ),
    };

    // Well-formed JWS that do not fit the proof: the reason is kept.
    const refusedJws = <String, (String, String)>{
      // {"alg":"ES256"}
      'signed with an unsupported alg': (
        'eyJhbGciOiJFUzI1NiJ9..AAAA',
        'Unsupported alg: ES256',
      ),
      // {"alg":"ES256K-R"}
      'signed with a recoverable signature': (
        'eyJhbGciOiJFUzI1NkstUiJ9..AAAA',
        'Unsupported alg: ES256K-R',
      ),
      // {"alg":"ES256K","b64":false,"crit":["b64"],
      //  "kid":"did:web:other.example.com#key-1"}
      'for another key': (
        'eyJhbGciOiJFUzI1NksiLCJiNjQiOmZhbHNlLCJjcml0IjpbImI2NCJdLCJraWQiOiJk'
            'aWQ6d2ViOm90aGVyLmV4YW1wbGUuY29tI2tleS0xIn0..AAAA',
        'kid mismatch',
      ),
      // {"alg":"ES256K"} with a payload that is not the document's
      'for another payload': (
        'eyJhbGciOiJFUzI1NksifQ.cGF5bG9hZA.AAAA',
        'Payload mismatch',
      ),
      // {"alg":"ES256K","b64":false,"crit":["b64","exp"]}
      'with a crit parameter other than b64': (
        'eyJhbGciOiJFUzI1NksiLCJiNjQiOmZhbHNlLCJjcml0IjpbImI2NCIsImV4cCJdfQ'
            '..AAAA',
        'Unsupported crit parameter',
      ),
    };
    for (final MapEntry(key: label, value: (jws, reason)) in {
      for (final MapEntry(:key, :value) in malformedJws.entries)
        'that is $key': value,
      ...refusedJws,
    }.entries) {
      test('refuses a jws $label', () async {
        final signed = await sign();
        final proof = Map<String, dynamic>.of(
          signed['proof'] as Map<String, dynamic>,
        );
        proof['jws'] = jws;

        final result = await verify({...signed, 'proof': proof});

        expect(result.isValid, isFalse);
        expect(result.errors.single, contains(reason));
      });
    }

    test('still reports a missing jws as missing', () async {
      final signed = await sign();
      final proof = Map<String, dynamic>.of(
        signed['proof'] as Map<String, dynamic>,
      )..remove('jws');

      final result = await verify({...signed, 'proof': proof});

      expect(result.isValid, isFalse);
      expect(result.errors, contains('missing jws'));
    });
  });
}
