import 'dart:convert';
import 'dart:typed_data';

import 'package:ssi/src/util/base64_util.dart';
import 'package:ssi/ssi.dart';
import 'package:test/test.dart';

class _FixedResolver implements DidResolver {
  final Map<String, DidDocument> documents;
  _FixedResolver(Iterable<DidDocument> docs)
    : documents = {for (final d in docs) d.id: d};

  @override
  Future<DidDocument> resolveDid(String did) async {
    final document = documents[did];
    if (document == null) throw StateError('unknown did $did');
    return document;
  }
}

/// A freshly generated key pair for [set] with its did:key and signer.
({KeyPair keyPair, DidDocument document, DidSigner signer}) _newSigner(
  MlDsaParameterSet set,
) {
  final MlDsaKeyPair keyPair = switch (set.keyType) {
    KeyType.mldsa44 => MlDsa44KeyPair.generate().$1,
    KeyType.mldsa65 => MlDsa65KeyPair.generate().$1,
    KeyType.mldsa87 => MlDsa87KeyPair.generate().$1,
    _ => throw ArgumentError(set.name),
  };
  final document = DidKey.generateDocument(keyPair.publicKey);
  return (
    keyPair: keyPair,
    document: document,
    signer: DidSigner(
      did: document.id,
      didKeyId: document.verificationMethod.first.id,
      keyPair: keyPair,
      signatureScheme: set.scheme,
    ),
  );
}

void main() {
  group('ML-DSA parameter sets', () {
    test('sizes match the pqcrypto parameters (FIPS 204 Table 2)', () {
      for (final set in MlDsaParameterSet.all) {
        expect(set.publicKeyBytes, set.params.publicKeyBytes, reason: set.name);
        expect(set.secretKeyBytes, set.params.secretKeyBytes, reason: set.name);
        expect(set.signatureBytes, set.params.signatureBytes, reason: set.name);
      }
    });

    test('alg, key type and scheme are consistent', () {
      for (final set in MlDsaParameterSet.all) {
        expect(set.scheme.alg, set.name);
        expect(set.scheme.keyType, set.keyType);
        expect(SignatureScheme.fromAlg(set.name), set.scheme);
        expect(MlDsaParameterSet.forAlg(set.name), same(set));
        expect(MlDsaParameterSet.forKeyType(set.keyType), same(set));
        expect(MlDsaParameterSet.forScheme(set.scheme), same(set));
      }
      expect(MlDsaParameterSet.forAlg('ES256'), isNull);
      expect(MlDsaParameterSet.forKeyType(KeyType.ed25519), isNull);
    });

    test('multikey prefixes are the multicodec varints 0x1210..0x1212', () {
      expect(MultiKeyIndicator.mldsa44.indicator, [0x90, 0x24]);
      expect(MultiKeyIndicator.mldsa65.indicator, [0x91, 0x24]);
      expect(MultiKeyIndicator.mldsa87.indicator, [0x92, 0x24]);
    });
  });

  for (final set in MlDsaParameterSet.all) {
    group(set.name, () {
      test('key pair sizes, sign and verify', () async {
        final s = _newSigner(set);
        final data = Uint8List.fromList(utf8.encode('message'));
        final signature = await s.keyPair.sign(data);

        expect(s.keyPair.publicKey.bytes.length, set.publicKeyBytes);
        expect(s.keyPair.publicKey.type, set.keyType);
        expect(signature.length, set.signatureBytes);
        expect(await s.keyPair.verify(data, signature), isTrue);

        final tampered = Uint8List.fromList(utf8.encode('messagE'));
        expect(await s.keyPair.verify(tampered, signature), isFalse);
      });

      test('is signature only', () {
        final s = _newSigner(set);
        expect(
          () => s.keyPair.encrypt(Uint8List(1)),
          throwsA(isA<SsiException>()),
        );
        expect(
          () => s.keyPair.computeEcdhSecret(Uint8List(1)),
          throwsA(isA<SsiException>()),
        );
      });

      test('seed derivation is deterministic and validates the seed', () async {
        Future<(MlDsaKeyPair, Uint8List)> derive(Uint8List seed) async =>
            switch (set.keyType) {
              KeyType.mldsa44 => await MlDsa44KeyPair.fromSeed(seed),
              KeyType.mldsa65 => await MlDsa65KeyPair.fromSeed(seed),
              _ => await MlDsa87KeyPair.fromSeed(seed),
            };
        final seed = Uint8List.fromList(List.generate(32, (i) => i + 1));
        final (first, firstBlob) = await derive(seed);
        final (second, _) = await derive(seed);

        expect(first.publicKey.bytes, second.publicKey.bytes);
        expect(firstBlob.length, set.keyBlobBytes);
        await expectLater(derive(Uint8List(16)), throwsArgumentError);
        await expectLater(derive(Uint8List(32)), throwsArgumentError);
      });

      test('persisted blob restores a working key pair', () async {
        final blob = switch (set.keyType) {
          KeyType.mldsa44 => MlDsa44KeyPair.generate().$2,
          KeyType.mldsa65 => MlDsa65KeyPair.generate().$2,
          _ => MlDsa87KeyPair.generate().$2,
        };
        final restored = switch (set.keyType) {
          KeyType.mldsa44 => MlDsa44KeyPair.fromPrivateKey(blob),
          KeyType.mldsa65 => MlDsa65KeyPair.fromPrivateKey(blob),
          _ => MlDsa87KeyPair.fromPrivateKey(blob),
        };
        final data = Uint8List.fromList([1, 2, 3]);

        expect(blob.length, set.keyBlobBytes);
        expect(await restored.verify(data, await restored.sign(data)), isTrue);
        expect(
          () => MlDsa44KeyPair.fromPrivateKey(Uint8List(5)),
          throwsA(isA<SsiException>()),
        );
      });

      test('wallet generates, persists and signs', () async {
        final wallet = PersistentWallet(InMemoryKeyStore());
        final kp = await wallet.generateKey(keyId: 'k', keyType: set.keyType);
        final data = Uint8List.fromList([7, 8, 9]);
        final signature = await wallet.sign(data, keyId: 'k');

        expect(kp.publicKey.type, set.keyType);
        expect(signature.length, set.signatureBytes);
        expect(
          await wallet.verify(data, signature: signature, keyId: 'k'),
          isTrue,
        );
      });

      test('multikey and AKP JWK round-trip', () {
        final s = _newSigner(set);
        final multikey = toMultikey(s.keyPair.publicKey.bytes, set.keyType);
        final jwk = multiKeyToJwk(multikey);

        expect(jwk['kty'], 'AKP');
        expect(jwk['alg'], set.name);
        expect(jwkToMultiKey(jwk), multikey);
      });

      test('did:key generates, resolves and is signature only', () {
        final s = _newSigner(set);
        final resolved = DidKey.resolve(s.document.id);

        expect(resolved.id, s.document.id);
        expect(resolved.keyAgreement, isEmpty);
        expect(resolved.verificationMethod.first.type, 'Multikey');
        expect(
          () => DidKey.resolve(
            s.document.id.substring(0, s.document.id.length - 7),
          ),
          throwsA(isA<SsiException>()),
        );
      });

      test('JWS: sign with JwtUtil, verify with DidVerifier', () async {
        final s = _newSigner(set);
        final header = {
          'alg': set.name,
          'typ': 'JWT',
          'kid': s.signer.didKeyId,
        };
        final payload = {'iss': s.signer.did, 'nonce': 'n-0S6_WzA2Mj'};
        final jwt = await JwtUtil(s.signer).signJwt(header, payload);
        final parts = jwt.serialized.split('.');

        expect(parts, hasLength(3));
        expect(
          jsonDecode(utf8.decode(base64UrlNoPadDecode(parts[0]))),
          containsPair('alg', set.name),
        );
        expect(base64UrlNoPadDecode(parts[2]).length, set.signatureBytes);

        final verifier = await DidVerifier.create(
          algorithm: SignatureScheme.fromAlg(set.name),
          issuerDid: s.signer.did,
          kid: s.signer.didKeyId,
          relationship: VerificationRelationship.authentication,
        );
        final signingInput = Uint8List.fromList(
          ascii.encode('${parts[0]}.${parts[1]}'),
        );
        final signature = base64UrlNoPadDecode(parts[2]);

        expect(verifier.isAllowedAlgorithm(set.name), isTrue);
        expect(verifier.verify(signingInput, signature), isTrue);

        final tamperedInput = Uint8List.fromList(
          ascii.encode('${parts[0]}.${parts[1]}x'),
        );
        expect(verifier.verify(tamperedInput, signature), isFalse);
        final badSignature = Uint8List.fromList(signature)..[10] ^= 1;
        expect(verifier.verify(signingInput, badSignature), isFalse);
      });

      test(
        'verifier never accepts another ML-DSA level or classical alg',
        () async {
          final s = _newSigner(set);
          final verifier = await DidVerifier.create(
            algorithm: set.scheme,
            issuerDid: s.signer.did,
            kid: s.signer.didKeyId,
          );

          for (final other in MlDsaParameterSet.all.where((o) => o != set)) {
            expect(verifier.isAllowedAlgorithm(other.name), isFalse);
          }
          for (final alg in ['EdDSA', 'ES256', 'ES256K', 'RS256', 'none']) {
            expect(verifier.isAllowedAlgorithm(alg), isFalse, reason: alg);
          }
          // A verifier built for a different level cannot be created for this key
          // either: the scheme and the key must agree.
          for (final other in MlDsaParameterSet.all.where((o) => o != set)) {
            final wrongLevel = await DidVerifier.create(
              algorithm: other.scheme,
              issuerDid: s.signer.did,
              kid: s.signer.didKeyId,
            ).then<DidVerifier?>((v) => v, onError: (_) => null);
            final data = Uint8List.fromList([1]);
            final signature = await s.keyPair.sign(data);
            expect(wrongLevel?.verify(data, signature) ?? false, isFalse);
          }
        },
      );

      test('JWT VC: issue and verify end to end', () async {
        final s = _newSigner(set);
        final unsigned = MutableVcDataModelV1(
          context: MutableJsonLdContext.fromJson([dmV1ContextUrl]),
          id: Uri.parse('urn:uuid:1234'),
          type: {'VerifiableCredential'},
          issuer: MutableIssuer.uri(s.signer.did),
          credentialSubject: [
            MutableCredentialSubject({'id': 'did:example:subject'}),
          ],
          issuanceDate: DateTime.now().toUtc(),
        );
        final suite = JwtDm1Suite();
        final vc = await suite.issue(
          unsignedData: VcDataModelV1.fromMutable(unsigned),
          signer: s.signer,
        );

        expect(vc.serialized.split('.'), hasLength(3));
        expect(
          await suite.verifyIntegrity(
            vc,
            didResolver: _FixedResolver([s.document]),
          ),
          isTrue,
        );
      });
    });
  }

  group('HybridJws (classical + post-quantum)', () {
    late DidSigner classical;
    late DidDocument classicalDoc;
    late _FixedResolver resolver;

    setUp(() async {
      final wallet = PersistentWallet(InMemoryKeyStore());
      final key = await wallet.generateKey(
        keyId: 'c',
        keyType: KeyType.ed25519,
      );
      classicalDoc = DidKey.generateDocument(key.publicKey);
      classical = DidSigner(
        did: classicalDoc.id,
        didKeyId: classicalDoc.verificationMethod.first.id,
        keyPair: key,
        signatureScheme: SignatureScheme.ed25519,
      );
    });

    for (final set in MlDsaParameterSet.all) {
      group('Ed25519 + ${set.name}', () {
        late ({KeyPair keyPair, DidDocument document, DidSigner signer}) pq;
        late Map<String, dynamic> jws;

        setUp(() async {
          pq = _newSigner(set);
          resolver = _FixedResolver([classicalDoc, pq.document]);
          jws = await HybridJws.signJson(
            payload: {'nonce': 'abc', 'state': 'xyz'},
            classicalSigner: classical,
            postQuantumSigner: pq.signer,
          );
        });

        Future<HybridJwsVerification> verify(Map<String, dynamic> value) =>
            HybridJws.verify(
              value,
              didResolver: resolver,
              expectedDids: {classicalDoc.id, pq.document.id},
            );

        test('verifies and returns the payload and both signers', () async {
          final result = await verify(jws);

          expect(result.isValid, isTrue, reason: result.error);
          expect(result.payloadJson, {'nonce': 'abc', 'state': 'xyz'});
          expect(result.signers.map((s) => s.alg), ['Ed25519', set.name]);
          expect(result.signers.map((s) => s.isPostQuantum), [false, true]);
        });

        test('round-trips through JSON text', () async {
          final reparsed = jsonDecode(jsonEncode(jws)) as Map<String, dynamic>;
          expect((await verify(reparsed)).isValid, isTrue);
        });

        test('rejects a downgrade that strips the PQ signature', () async {
          final stripped = {
            'payload': jws['payload'],
            'signatures': [(jws['signatures'] as List).first],
          };
          expect((await verify(stripped)).isValid, isFalse);
        });

        test('rejects a PQ-only JWS and a classical-only JWS', () async {
          final signatures = jws['signatures'] as List;
          final pqOnly = {
            'payload': jws['payload'],
            'signatures': [signatures.last, signatures.last],
          };
          final classicalOnly = {
            'payload': jws['payload'],
            'signatures': [signatures.first, signatures.first],
          };

          final pqResult = await verify(pqOnly);
          final classicalResult = await verify(classicalOnly);
          expect(pqResult.isValid, isFalse);
          expect(pqResult.error, contains('classical'));
          expect(classicalResult.isValid, isFalse);
          expect(classicalResult.error, contains('post-quantum'));
        });

        test('rejects a tampered payload', () async {
          final tampered = {
            ...jws,
            'payload': base64UrlNoPadEncode(
              utf8.encode(jsonEncode({'nonce': 'evil'})),
            ),
          };
          expect((await verify(tampered)).isValid, isFalse);
        });

        test('rejects when either signature is corrupted', () async {
          for (final index in [0, 1]) {
            final signatures = [
              for (final s in jws['signatures'] as List)
                Map<String, dynamic>.from(s as Map),
            ];
            final raw = base64UrlNoPadDecode(
              signatures[index]['signature'] as String,
            );
            raw[5] ^= 1;
            signatures[index]['signature'] = base64UrlNoPadEncode(raw);

            final result = await verify({...jws, 'signatures': signatures});
            expect(result.isValid, isFalse, reason: 'signature $index');
          }
        });

        test('rejects a PQ signature made by an unrelated key', () async {
          final other = _newSigner(set);
          // Claim the original PQ kid but sign with another key.
          final forged = await HybridJws.signJson(
            payload: {'nonce': 'abc', 'state': 'xyz'},
            classicalSigner: classical,
            postQuantumSigner: DidSigner(
              did: pq.signer.did,
              didKeyId: pq.signer.didKeyId,
              keyPair: other.keyPair,
              signatureScheme: set.scheme,
            ),
          );
          expect((await verify(forged)).isValid, isFalse);
        });

        test('rejects a PQ signer that is not the expected one', () async {
          // Classical signature of the expected identity paired with a valid
          // ML-DSA signature from an attacker's own key.
          final attacker = _newSigner(set);
          final forged = await HybridJws.signJson(
            payload: {'nonce': 'abc', 'state': 'xyz'},
            classicalSigner: classical,
            postQuantumSigner: attacker.signer,
          );
          final resolverWithAttacker = _FixedResolver([
            classicalDoc,
            pq.document,
            attacker.document,
          ]);
          final result = await HybridJws.verify(
            forged,
            didResolver: resolverWithAttacker,
            expectedDids: {classicalDoc.id, pq.document.id},
          );
          expect(result.isValid, isFalse);
          expect(result.error, contains('not an expected signer'));
          // The signature itself is valid when the caller trusts the attacker.
          final trusting = await HybridJws.verify(
            forged,
            didResolver: resolverWithAttacker,
            expectedDids: {classicalDoc.id, attacker.document.id},
          );
          expect(trusting.isValid, isTrue, reason: trusting.error);
        });

        test('honours the algorithm allowlist', () async {
          final denied = await HybridJws.verify(
            jws,
            expectedDids: {classicalDoc.id, pq.document.id},
            didResolver: resolver,
            allowedAlgorithms: {'Ed25519', 'ML-DSA-65', 'ML-DSA-87'}
              ..remove(set.name),
          );
          expect(denied.isValid, isFalse);
          final allowed = await HybridJws.verify(
            jws,
            expectedDids: {classicalDoc.id, pq.document.id},
            didResolver: resolver,
            allowedAlgorithms: {'Ed25519', set.name},
          );
          expect(allowed.isValid, isTrue, reason: allowed.error);
        });

        test('rejects alg none and unknown algorithms', () async {
          for (final alg in ['none', 'HS256', 'nonsense']) {
            final signatures = [
              for (final s in jws['signatures'] as List)
                Map<String, dynamic>.from(s as Map),
            ];
            final header =
                jsonDecode(
                      utf8.decode(
                        base64UrlNoPadDecode(
                          signatures[1]['protected'] as String,
                        ),
                      ),
                    )
                    as Map<String, dynamic>;
            header['alg'] = alg;
            signatures[1]['protected'] = base64UrlNoPadEncode(
              utf8.encode(jsonEncode(header)),
            );
            final result = await verify({...jws, 'signatures': signatures});
            expect(result.isValid, isFalse, reason: alg);
          }
        });
      });
    }

    test('rejects malformed input without throwing', () async {
      resolver = _FixedResolver([classicalDoc]);
      for (final value in <Map<String, dynamic>>[
        {},
        {'payload': 'abc'},
        {'payload': 'abc', 'signatures': <dynamic>[]},
        {'payload': 'abc', 'signatures': 'x'},
        {
          'payload': 'abc',
          'signatures': ['x', 'y'],
        },
        {
          'payload': 'abc',
          'signatures': [
            {'protected': '!!', 'signature': '!!'},
            {'protected': '!!', 'signature': '!!'},
          ],
        },
      ]) {
        final result = await HybridJws.verify(
          value,
          didResolver: resolver,
          expectedDids: {classicalDoc.id},
        );
        expect(result.isValid, isFalse, reason: '$value');
        expect(result.payload, isNull);
      }
    });

    test('sign rejects signers of the wrong kind', () async {
      final pq = _newSigner(MlDsaParameterSet.level65);

      await expectLater(
        HybridJws.sign(
          payload: Uint8List(1),
          classicalSigner: pq.signer,
          postQuantumSigner: pq.signer,
        ),
        throwsArgumentError,
      );
      await expectLater(
        HybridJws.sign(
          payload: Uint8List(1),
          classicalSigner: classical,
          postQuantumSigner: classical,
        ),
        throwsArgumentError,
      );
    });
  });
}
