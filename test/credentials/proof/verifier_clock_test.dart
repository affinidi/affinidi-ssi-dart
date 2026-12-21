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

// These override verify with the signature EmbeddedProofVerifier declares,
// so this file stops compiling if the verifiers' signature narrows it.
class _OverridingSecp256k1Verifier extends Secp256k1Signature2019Verifier {
  _OverridingSecp256k1Verifier({required super.issuerDid, super.didResolver});

  int calls = 0;

  @override
  Future<VerificationResult> verify(
    Map<String, dynamic> document, {
    DateTime Function() getNow = DateTime.now,
  }) {
    calls++;
    return super.verify(document, getNow: getNow);
  }
}

class _OverridingEddsaJcsVerifier extends DataIntegrityEddsaJcsVerifier {
  _OverridingEddsaJcsVerifier({required super.verifierDid, super.didResolver});

  int calls = 0;

  @override
  Future<VerificationResult> verify(
    Map<String, dynamic> document, {
    DateTime Function() getNow = DateTime.now,
  }) {
    calls++;
    return super.verify(document, getNow: getNow);
  }
}

/// A verifier checks expiry against the clock it was created with, unless
/// the call to `verify` passes its own.
void main() {
  final expires = DateTime.utc(2099);
  final beforeExpiry = DateTime.utc(2030);
  final afterExpiry = DateTime.utc(2100);

  _StaticResolver resolverFor(String did, String vmId, PublicKey key) =>
      _StaticResolver(
        DidWeb.generateDocument(
          did: did,
          verificationMethodIds: [vmId],
          publicKeys: [key],
          relationships: {
            VerificationRelationship.assertionMethod: [vmId],
          },
          serviceEndpoints: [],
        ),
      );

  void clockTests({
    required Future<Map<String, dynamic>> Function() sign,
    required EmbeddedProofVerifier Function(DateTime Function() getNow)
    verifierAt,
    required ({int Function() calls, EmbeddedProofVerifier verifier}) Function()
    overriding,
  }) {
    test('uses the clock it was created with', () async {
      final result = await verifierAt(() => afterExpiry).verify(await sign());

      expect(result.errors, ['proof has expired']);
    });

    test('uses the clock passed to verify instead', () async {
      final result = await verifierAt(
        () => afterExpiry,
      ).verify(await sign(), getNow: () => beforeExpiry);

      expect(result.isValid, isTrue, reason: result.errors.join(', '));
    });

    test(
      'can be overridden with the EmbeddedProofVerifier signature',
      () async {
        final (:calls, :verifier) = overriding();

        final expired = await verifier.verify(
          await sign(),
          getNow: () => afterExpiry,
        );
        final valid = await verifier.verify(await sign());

        expect(expired.errors, ['proof has expired']);
        expect(valid.isValid, isTrue, reason: valid.errors.join(', '));
        expect(calls(), 2);
      },
    );
  }

  group('Secp256k1Signature2019Verifier', () {
    const did = 'did:web:secp-signer.example.com';
    const vmId = '$did#key-1';
    final (keyPair, _) = Secp256k1KeyPair.generate();
    final resolver = resolverFor(did, vmId, keyPair.publicKey);

    clockTests(
      sign: () async {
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
          expires: expires,
        ).generate(unsigned);
        return {...unsigned, 'proof': proof.toJson()};
      },
      verifierAt: (getNow) => Secp256k1Signature2019Verifier(
        issuerDid: did,
        didResolver: resolver,
        getNow: getNow,
      ),
      overriding: () {
        final verifier = _OverridingSecp256k1Verifier(
          issuerDid: did,
          didResolver: resolver,
        );
        return (calls: () => verifier.calls, verifier: verifier);
      },
    );
  });

  group('DataIntegrityEddsaJcsVerifier', () {
    const did = 'did:web:signer.example.com';
    const vmId = '$did#key-1';
    final keyPair = Ed25519KeyPair.fromSeed(Uint8List(32)..fillRange(0, 32, 1));
    final resolver = resolverFor(did, vmId, keyPair.publicKey);

    clockTests(
      sign: () async {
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
          expires: expires,
        ).generate(unsigned);
        return {...unsigned, 'proof': proof.toJson()};
      },
      verifierAt: (getNow) => DataIntegrityEddsaJcsVerifier(
        verifierDid: did,
        didResolver: resolver,
        getNow: getNow,
      ),
      overriding: () {
        final verifier = _OverridingEddsaJcsVerifier(
          verifierDid: did,
          didResolver: resolver,
        );
        return (calls: () => verifier.calls, verifier: verifier);
      },
    );
  });
}
