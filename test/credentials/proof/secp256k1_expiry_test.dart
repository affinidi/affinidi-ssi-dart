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

/// The generator writes `expires` as an ISO 8601 string, so the verifier must
/// read it as one rather than cast it to a DateTime.
void main() {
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
  final expires = DateTime.utc(2099);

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
      expires: expires,
    ).generate(unsigned);
    return {...unsigned, 'proof': proof.toJson()};
  }

  Future<VerificationResult> verifyAt(
    Map<String, dynamic> signed,
    DateTime now,
  ) => Secp256k1Signature2019Verifier(
    issuerDid: did,
    didResolver: resolver,
  ).verify(signed, getNow: () => now);

  test('verifies a proof signed with an expiry before it expires', () async {
    final signed = await sign();
    expect((signed['proof'] as Map<String, dynamic>)['expires'], isA<String>());

    final result = await verifyAt(signed, DateTime.utc(2030));

    expect(result.isValid, isTrue, reason: result.errors.join(', '));
  });

  test('refuses a proof signed with an expiry after it expires', () async {
    final result = await verifyAt(await sign(), DateTime.utc(2100));

    expect(result.isValid, isFalse);
    expect(result.errors, ['proof has expired']);
  });

  test('refuses an expires that is not a date instead of throwing', () async {
    final signed = await sign();
    final proof = Map<String, dynamic>.of(
      signed['proof'] as Map<String, dynamic>,
    )..['expires'] = 5;

    final result = await verifyAt({
      ...signed,
      'proof': proof,
    }, DateTime.utc(2030));

    expect(result.isValid, isFalse);
    expect(result.errors, ['invalid expires type']);
  });
}
