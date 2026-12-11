import 'dart:convert';
import 'dart:typed_data';

import 'package:selective_disclosure_jwt/selective_disclosure_jwt.dart';
import 'package:ssi/ssi.dart';
import 'package:test/test.dart';

import '../../test_utils.dart';

/// Signs key binding JWTs with an ssi P-256 key pair.
class _HolderSigner implements Signer {
  _HolderSigner(this._keyPair);

  final P256KeyPair _keyPair;

  @override
  String get algIanaName => 'ES256';

  @override
  String? get keyId => null;

  @override
  Future<Uint8List> sign(Uint8List input) =>
      _keyPair.sign(input, signatureScheme: SignatureScheme.ecdsa_p256_sha256);
}

String _b64(Map<String, dynamic> json) =>
    base64Url.encode(utf8.encode(jsonEncode(json))).replaceAll('=', '');

Map<String, dynamic> _decode(String segment) =>
    jsonDecode(utf8.decode(base64Url.decode(base64Url.normalize(segment))))
        as Map<String, dynamic>;

void main() {
  final suite = SdJwtDm2Suite();
  late DidSigner issuer;
  late DidSigner otherSigner;

  setUp(() async {
    issuer = await initSigner(
      Uint8List.fromList(List.generate(32, (i) => i + 1)),
    );
    otherSigner = await initSigner(
      Uint8List.fromList(List.generate(32, (i) => 255 - i)),
    );
  });

  VcDataModelV2 unsigned() => VcDataModelV2.fromMutable(
    MutableVcDataModelV2.fromJson({
      '@context': [dmV2ContextUrl],
      'id': 'urn:uuid:sdjwt-signature-test',
      'type': ['VerifiableCredential', 'TestCredential'],
      'validFrom': '2023-01-01T12:00:00Z',
      'credentialSubject': {'email': 'holder@example.com'},
    })..issuer = Issuer.uri(issuer.did),
  );

  /// Replaces the issuer-signed JWT of [serialized] with [header].[payload]
  /// and [signature], keeping the disclosures.
  String replaceJws(
    String serialized, {
    required String header,
    required String payload,
    required String signature,
  }) {
    final tildeIndex = serialized.indexOf('~');
    return '$header.$payload.$signature${serialized.substring(tildeIndex)}';
  }

  group('SD-JWT issuer signature', () {
    test('a credential issued by the issuer verifies', () async {
      final issued = await suite.issue(
        unsignedData: unsigned(),
        signer: issuer,
      );

      expect(await suite.verifyIntegrity(issued), isTrue);
    });

    test('a tampered payload with the original signature fails', () async {
      final issued = await suite.issue(
        unsignedData: unsigned(),
        signer: issuer,
      );
      final [header, payload, signature] = issued.sdJwt.jwsString.split('.');
      final tamperedPayload = _decode(payload)..['tampered'] = true;

      final tampered = suite.parse(
        replaceJws(
          issued.serialized,
          header: header,
          payload: _b64(tamperedPayload),
          signature: signature,
        ),
      );

      expect(await suite.verifyIntegrity(tampered), isFalse);
    });

    test('a corrupted signature fails', () async {
      final issued = await suite.issue(
        unsignedData: unsigned(),
        signer: issuer,
      );
      final [header, payload, signature] = issued.sdJwt.jwsString.split('.');
      final bytes = base64Url.decode(base64Url.normalize(signature));
      bytes[0] ^= 0x01;

      final corrupted = suite.parse(
        replaceJws(
          issued.serialized,
          header: header,
          payload: payload,
          signature: base64Url.encode(bytes).replaceAll('=', ''),
        ),
      );

      expect(await suite.verifyIntegrity(corrupted), isFalse);
    });

    test(
      'a credential naming the issuer but signed by another key fails',
      () async {
        final issued = await suite.issue(
          unsignedData: unsigned(),
          signer: issuer,
        );
        final [header, payload, _] = issued.sdJwt.jwsString.split('.');
        final forgedSignature = await otherSigner.sign(
          ascii.encode('$header.$payload'),
        );

        final forged = suite.parse(
          replaceJws(
            issued.serialized,
            header: header,
            payload: payload,
            signature: base64Url.encode(forgedSignature).replaceAll('=', ''),
          ),
        );

        expect(await suite.verifyIntegrity(forged), isFalse);
      },
    );

    test('a non-numeric exp is rejected with a typed error', () async {
      final issued = await suite.issue(
        unsignedData: unsigned(),
        signer: issuer,
      );
      final [header, payload, _] = issued.sdJwt.jwsString.split('.');
      final withStringExp = _decode(payload)..['exp'] = 'never';
      final newPayload = _b64(withStringExp);
      final signature = await issuer.sign(ascii.encode('$header.$newPayload'));

      expect(
        () => suite.parse(
          replaceJws(
            issued.serialized,
            header: header,
            payload: newPayload,
            signature: base64Url.encode(signature).replaceAll('=', ''),
          ),
        ),
        throwsA(isA<SsiException>()),
      );
    });
  });

  group('SD-JWT holder binding', () {
    late P256KeyPair holderKey;
    late SdPublicKey holderPublicKey;

    setUp(() async {
      (holderKey, _) = P256KeyPair.generate();
      final holderDoc = DidKey.generateDocument(holderKey.publicKey);
      holderPublicKey = SdPublicKey(
        Map<String, dynamic>.from(
          holderDoc.verificationMethod.first.asJwk().toJson(),
        ),
        SdJwtSignAlgorithm.es256,
      );
    });

    test('a holder-bound credential without a key binding JWT fails', () async {
      final issued = await suite.issue(
        unsignedData: unsigned(),
        signer: issuer,
        holderPublicKey: holderPublicKey,
      );
      expect(issued.sdJwt.payload, contains('cnf'));

      expect(await suite.verifyIntegrity(issued), isFalse);
    });

    test(
      'a holder-bound credential with a valid key binding JWT verifies',
      () async {
        final issued = await suite.issue(
          unsignedData: unsigned(),
          signer: issuer,
          holderPublicKey: holderPublicKey,
        );

        final presented = await SdJwtHandlerV1().present(
          sdJwt: issued.sdJwt,
          disclosuresToKeep: issued.sdJwt.disclosures,
          presentWithKbJwtInput: PresentWithKbJwtInput(
            'https://verifier.example.com',
            _HolderSigner(holderKey),
            holderPublicKey,
          ),
        );

        final parsed = suite.parse(presented.serialized);
        expect(await suite.verifyIntegrity(parsed), isTrue);
      },
    );

    test('a key binding JWT signed by another key fails', () async {
      final issued = await suite.issue(
        unsignedData: unsigned(),
        signer: issuer,
        holderPublicKey: holderPublicKey,
      );
      final (attackerKey, _) = P256KeyPair.generate();

      final presented = await SdJwtHandlerV1().present(
        sdJwt: issued.sdJwt,
        disclosuresToKeep: issued.sdJwt.disclosures,
        presentWithKbJwtInput: PresentWithKbJwtInput(
          'https://verifier.example.com',
          _HolderSigner(attackerKey),
          holderPublicKey,
        ),
      );

      final parsed = suite.parse(presented.serialized);
      expect(await suite.verifyIntegrity(parsed), isFalse);
    });
  });
}
