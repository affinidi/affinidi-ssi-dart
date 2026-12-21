import 'dart:convert';
import 'dart:typed_data';

import 'package:ssi/src/credentials/proof/base_secp256k1_verifier.dart';
import 'package:ssi/src/util/base64_util.dart';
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

/// The generator only writes `{"alg":"ES256K","b64":false,"crit":["b64"]}`,
/// so these check that the other headers a JWS may carry still verify.
void main() {
  const did = 'did:web:jws-signer.example.com';
  const vmId = '$did#key-1';
  final (keyPair, _) = Secp256k1KeyPair.generate();
  final signer = DidSigner(
    did: did,
    didKeyId: vmId,
    keyPair: keyPair,
    signatureScheme: SignatureScheme.ecdsa_secp256k1_sha256,
  );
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
  final payload = Uint8List.fromList(utf8.encode('payload'));

  /// Signs [payload] under [header] as RFC 7515 and RFC 7797 describe, and
  /// returns the detached or compact serialization.
  Future<String> sign(
    Map<String, dynamic> header, {
    required bool detached,
  }) async {
    final encodedHeader = base64UrlNoPadEncode(utf8.encode(jsonEncode(header)));
    final b64 = header['b64'] as bool? ?? true;
    final payloadPart = b64 ? base64UrlNoPadEncode(payload) : '';
    final signingInput = Uint8List.fromList([
      ...utf8.encode('$encodedHeader.'),
      ...b64 ? utf8.encode(payloadPart) : payload,
    ]);
    final signature = base64UrlNoPadEncode(await signer.sign(signingInput));
    return detached
        ? '$encodedHeader..$signature'
        : '$encodedHeader.$payloadPart.$signature';
  }

  Future<bool> verify(String jws) =>
      verifyJws(jws, did, Uri.parse(vmId), payload, didResolver: resolver);

  const validHeaders = <String, Map<String, dynamic>>{
    'b64 false with crit, as the generator writes': {
      'alg': 'ES256K',
      'b64': false,
      'crit': ['b64'],
    },
    'no b64': {'alg': 'ES256K'},
    'b64 true': {'alg': 'ES256K', 'b64': true},
    'b64 true with crit': {
      'alg': 'ES256K',
      'b64': true,
      'crit': ['b64'],
    },
    'a kid for the expected key': {'alg': 'ES256K', 'kid': vmId},
  };

  for (final MapEntry(key: label, value: header) in validHeaders.entries) {
    test('verifies a detached JWS with $label', () async {
      expect(await verify(await sign(header, detached: true)), isTrue);
    });
  }

  for (final MapEntry(key: label, value: header) in validHeaders.entries) {
    if (header['b64'] == false) continue;
    test('verifies a compact JWS with $label', () async {
      expect(await verify(await sign(header, detached: false)), isTrue);
    });
  }

  test('does not verify a JWS signed over another payload', () async {
    final jws = await sign({'alg': 'ES256K'}, detached: true);

    expect(
      await verifyJws(
        jws,
        did,
        Uri.parse(vmId),
        Uint8List.fromList(utf8.encode('other payload')),
        didResolver: resolver,
      ),
      isFalse,
    );
  });
}
