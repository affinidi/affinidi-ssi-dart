import 'dart:typed_data';

import 'package:ssi/ssi.dart';
import 'package:test/test.dart';

void main() {
  final suite = JwtDm1Suite();
  final documents = <String, DidDocument>{};

  Future<DidSigner> createSigner(int seedOffset) async {
    final wallet = Bip32Wallet.fromSeed(
      Uint8List.fromList(List.generate(32, (index) => index + seedOffset)),
    );
    final key = await wallet.generateKey(keyId: "m/44'/60'/0'/0'/0'");
    final document = DidKey.generateDocument(key.publicKey);
    documents[document.id] = document;
    return DidSigner(
      did: document.id,
      didKeyId: document.verificationMethod[0].id,
      keyPair: key,
      signatureScheme: SignatureScheme.ecdsa_secp256k1_sha256,
    );
  }

  Future<JwtVcDataModelV1> signJwtVc(
    DidSigner signer, {
    required Object issuerClaim,
    Object? embeddedIssuer,
    bool removeIssClaim = false,
    Map<String, dynamic> headerOverrides = const {},
  }) async {
    final credential = MutableVcDataModelV1(
      context: MutableJsonLdContext.fromJson([
        'https://www.w3.org/2018/credentials/v1',
      ]),
      id: Uri.parse('uuid:jwt-issuer-binding'),
      type: {'VerifiableCredential'},
      issuer: Issuer.uri(signer.did),
      issuanceDate: DateTime.now().toUtc(),
      credentialSubject: [
        MutableCredentialSubject({'id': 'did:example:holder', 'name': 'Alice'}),
      ],
    );
    final (header, payload) = JwtVcDataModelV1.vcToJws(
      VcDataModelV1.fromMutable(credential).toJson(),
      signer,
    );
    payload['iss'] = issuerClaim;
    if (removeIssClaim) payload.remove('iss');
    if (embeddedIssuer != null) {
      (payload['vc'] as Map<String, dynamic>)['issuer'] = embeddedIssuer;
    }
    header.addAll(headerOverrides);
    final signed = await JwtUtil(signer).signJwt(header, payload);
    return suite.parse(signed.serialized);
  }

  group('JWT VC issuer binding', () {
    test('accepts a credential signed by its own issuer', () async {
      final issuer = await createSigner(1);
      final credential = await signJwtVc(issuer, issuerClaim: issuer.did);

      expect(await suite.verifyIntegrity(credential), isTrue);
    });

    test('accepts a matching issuer inside the vc claim', () async {
      final issuer = await createSigner(1);
      final credential = await signJwtVc(
        issuer,
        issuerClaim: issuer.did,
        embeddedIssuer: {'id': issuer.did},
      );

      expect(await suite.verifyIntegrity(credential), isTrue);
    });

    test(
      'rejects a credential that names an issuer other than its signer',
      () async {
        final attacker = await createSigner(1);
        final victim = await createSigner(2);
        final credential = await signJwtVc(attacker, issuerClaim: victim.did);

        expect(await suite.verifyIntegrity(credential), isFalse);
      },
    );

    test('rejects a forged credential through UniversalVerifier', () async {
      final attacker = await createSigner(1);
      final victim = await createSigner(2);
      final credential = await signJwtVc(attacker, issuerClaim: victim.did);

      final result = await UniversalVerifier().verify(credential);

      expect(result.isValid, isFalse);
    });

    test('rejects a credential whose iss and vc.issuer differ', () async {
      final attacker = await createSigner(1);
      final victim = await createSigner(2);
      final credential = await signJwtVc(
        attacker,
        issuerClaim: attacker.did,
        embeddedIssuer: victim.did,
      );

      expect(await suite.verifyIntegrity(credential), isFalse);
    });

    test('rejects an object-form vc.issuer that differs from iss', () async {
      final attacker = await createSigner(1);
      final victim = await createSigner(2);
      final credential = await signJwtVc(
        attacker,
        issuerClaim: attacker.did,
        embeddedIssuer: {'id': victim.did},
      );

      expect(await suite.verifyIntegrity(credential), isFalse);
    });

    group('with a did:webvh issuer whose kid is pinned to a version', () {
      const webvhDid = 'did:webvh:QmScid:example.com';

      Future<(JwtVcDataModelV1, DidResolver)> versionedCredential(
        String did,
      ) async {
        final signer = await createSigner(1);
        final fragment = signer.didKeyId.split('#').last;
        final credential = await signJwtVc(
          signer,
          issuerClaim: did,
          embeddedIssuer: did,
          headerOverrides: {'kid': '$did#$fragment'},
        );
        // Stands in for a resolver that serves a document holding the signer's
        // key, as a did:webvh resolver does for a historical version.
        return (credential, _FixedDidResolver(documents[signer.did]!));
      }

      test('accepts it when the kid has no query', () async {
        final (credential, resolver) = await versionedCredential(webvhDid);

        expect(
          await suite.verifyIntegrity(credential, didResolver: resolver),
          isTrue,
        );
      });

      test(
        'rejects a kid with a query, so a rotated-out key cannot sign as the issuer',
        () async {
          final (credential, resolver) = await versionedCredential(
            '$webvhDid?versionId=1-QmOld',
          );

          expect(
            await suite.verifyIntegrity(credential, didResolver: resolver),
            isFalse,
          );
        },
      );
    });

    test('accepts an object-form iss claim naming the signer', () async {
      final issuer = await createSigner(1);
      final credential = await signJwtVc(
        issuer,
        issuerClaim: {'id': issuer.did},
      );

      expect(await suite.verifyIntegrity(credential), isTrue);
    });

    test('rejects an object-form iss claim naming someone else', () async {
      final attacker = await createSigner(1);
      final victim = await createSigner(2);
      final credential = await signJwtVc(
        attacker,
        issuerClaim: {'id': victim.did},
      );

      expect(await suite.verifyIntegrity(credential), isFalse);
    });

    test(
      'rejects a vc.issuer that is neither a string nor an object',
      () async {
        final issuer = await createSigner(1);
        final credential = await signJwtVc(
          issuer,
          issuerClaim: issuer.did,
          embeddedIssuer: [issuer.did],
        );

        expect(await suite.verifyIntegrity(credential), isFalse);
      },
    );

    test('returns false instead of throwing for a malformed kid', () async {
      final issuer = await createSigner(1);
      final credential = await signJwtVc(
        issuer,
        issuerClaim: issuer.did,
        headerOverrides: {'kid': 'http://[::1#key-1'},
      );

      expect(await suite.verifyIntegrity(credential), isFalse);
    });

    test(
      'returns false instead of throwing for a kid that is not a string',
      () async {
        final issuer = await createSigner(1);
        final credential = await signJwtVc(
          issuer,
          issuerClaim: issuer.did,
          headerOverrides: {'kid': 123},
        );

        expect(await suite.verifyIntegrity(credential), isFalse);
      },
    );

    test('accepts an issuer given only inside the vc claim', () async {
      final issuer = await createSigner(1);
      final credential = await signJwtVc(
        issuer,
        issuerClaim: issuer.did,
        removeIssClaim: true,
        embeddedIssuer: issuer.did,
      );

      expect(await suite.verifyIntegrity(credential), isTrue);
    });

    test(
      'rejects an issuer given only inside the vc claim that is not the signer',
      () async {
        final attacker = await createSigner(1);
        final victim = await createSigner(2);
        final credential = await signJwtVc(
          attacker,
          issuerClaim: attacker.did,
          removeIssClaim: true,
          embeddedIssuer: victim.did,
        );

        expect(await suite.verifyIntegrity(credential), isFalse);
      },
    );
  });
}

class _FixedDidResolver implements DidResolver {
  _FixedDidResolver(this._document);

  final DidDocument _document;

  @override
  Future<DidDocument> resolveDid(String did) async => _document;
}
