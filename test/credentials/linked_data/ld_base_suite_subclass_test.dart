import 'dart:typed_data';

import 'package:ssi/ssi.dart';
import 'package:test/test.dart';

import '../../fixtures/verifiable_credentials_data_fixtures.dart';
import '../../test_utils.dart';

/// A presentation suite built on [LdBaseSuite] the way an app could have
/// written one before `isPresentationSuite` existed.
final class _AppPresentationSuite
    extends LdBaseSuite<VpDataModelV2, LdVpDataModelV2> {
  _AppPresentationSuite()
    : super(contextUrl: dmV2ContextUrl, issuerKey: VpDataModelV2Key.holder.key);

  @override
  LdVpDataModelV2 fromParsed(String input, Map<String, dynamic> payload) =>
      LdVpDataModelV2.fromParsed(input, payload);
}

void main() {
  test('a presentation suite that does not set isPresentationSuite still '
      'verifies a presentation', () async {
    final signer = await initSigner(
      Uint8List.fromList(List.generate(32, (index) => index + 1)),
    );
    final credential = UniversalParser.parse(
      VerifiableCredentialDataFixtures
          .credentialWithValidProofDataModelV20String,
    );
    final presentation = await LdVpDm2Suite().issue(
      unsignedData: VpDataModelV2.fromMutable(
        MutableVpDataModelV2(
          context: MutableJsonLdContext.fromJson([dmV2ContextUrl]),
          id: Uri.parse('urn:uuid:app-suite-vp'),
          type: {'VerifiablePresentation'},
          holder: MutableHolder.uri(signer.did),
          verifiableCredential: [credential],
        ),
      ),
      proofGenerator: Secp256k1Signature2019Generator(
        signer: signer,
        proofPurpose: ProofPurpose.authentication,
      ),
    );

    expect(await _AppPresentationSuite().verifyIntegrity(presentation), isTrue);
  });
}
