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
    );
  });
}
