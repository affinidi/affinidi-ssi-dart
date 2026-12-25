import 'dart:convert';
import 'dart:typed_data';

import 'package:ssi/ssi.dart';
import 'package:test/test.dart';

import '../../test_utils.dart';

void main() {
  group('SD-JWT issuer signature', () {
    final testSeed = Uint8List.fromList(
      List.generate(32, (index) => index + 1),
    );

    late SdJwtDm2Suite suite;
    late String token;

    setUp(() async {
      final signer = await initSigner(testSeed);
      suite = SdJwtDm2Suite();

      final now = DateTime.now();
      final credential = MutableVcDataModelV2(
        context: MutableJsonLdContext.fromJson([dmV2ContextUrl]),
        id: Uri.parse('urn:uuid:1234abcd-1234-abcd-1234-abcd1234abcd'),
        issuer: Issuer.uri(signer.did),
        type: {'VerifiableCredential', 'UniversityDegreeCredential'},
        validFrom: now.subtract(const Duration(hours: 1)),
        validUntil: now.add(const Duration(hours: 1)),
        credentialSubject: [
          MutableCredentialSubject({
            'id': 'did:example:subject',
            'degree': 'BSc',
          }),
        ],
      );

      final issued = await suite.issue(
        unsignedData: VcDataModelV2.fromMutable(credential),
        signer: signer,
        disclosureFrame: {},
      );
      token = issued.serialized;
    });

    test('a genuine credential verifies', () async {
      expect(await suite.verifyIntegrity(suite.parse(token)), isTrue);
    });

    test('a credential with other signature bytes does not verify', () async {
      final [jws, ...rest] = token.split('~');
      final [header, payload, signature] = jws.split('.');
      final length = base64Url.decode(base64Url.normalize(signature)).length;
      final otherSignature = _encode(List<int>.filled(length, 7));
      final forged = ['$header.$payload.$otherSignature', ...rest].join('~');

      expect(await suite.verifyIntegrity(suite.parse(forged)), isFalse);
    });

    test('a credential changed after signing does not verify', () async {
      final [jws, ...rest] = token.split('~');
      final [header, payload, signature] = jws.split('.');
      final claims =
          jsonDecode(
                utf8.decode(base64Url.decode(base64Url.normalize(payload))),
              )
              as Map<String, dynamic>;
      (claims['credentialSubject'] as Map<String, dynamic>)['degree'] = 'PhD';
      final changed = _encode(utf8.encode(jsonEncode(claims)));
      final forged = ['$header.$changed.$signature', ...rest].join('~');

      expect(await suite.verifyIntegrity(suite.parse(forged)), isFalse);
    });
  });
}

String _encode(List<int> bytes) => base64Url.encode(bytes).replaceAll('=', '');
