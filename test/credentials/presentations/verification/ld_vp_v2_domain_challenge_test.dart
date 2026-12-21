import 'dart:typed_data';

import 'package:ssi/src/credentials/models/field_types/context.dart';
import 'package:ssi/src/credentials/models/field_types/holder.dart';
import 'package:ssi/src/credentials/models/v2/vc_data_model_v2.dart';
import 'package:ssi/src/credentials/presentations/linked_data/ld_vp_dm_v2_suite.dart';
import 'package:ssi/src/credentials/presentations/models/v2/vp_data_model_v2.dart';
import 'package:ssi/src/credentials/proof/ecdsa_secp256k1_signature2019_suite.dart';
import 'package:ssi/src/credentials/suites/universal_parser.dart';
import 'package:test/test.dart';

import '../../../fixtures/verifiable_credentials_data_fixtures.dart';
import '../../../test_utils.dart';
import 'vp_domain_challenge_tests.dart';

void main() async {
  final testSeed = Uint8List.fromList(List.generate(32, (index) => index + 1));

  final ldV2VC = UniversalParser.parse(
    VerifiableCredentialDataFixtures.credentialWithValidProofDataModelV20String,
  );
  final signer = await initSigner(testSeed);

  group('VP LD V2 Domain Challenge Verification', () {
    final v2Vp = MutableVpDataModelV2(
      context: MutableJsonLdContext.fromJson([dmV2ContextUrl]),
      id: Uri.parse('testVpV2'),
      type: {'VerifiablePresentation'},
      holder: MutableHolder.uri(signer.did),
      verifiableCredential: [ldV2VC],
    );

    vpDomainChallengeTests(
      issue: ({domain, challenge}) => LdVpDm2Suite().issue(
        unsignedData: VpDataModelV2.fromMutable(v2Vp),
        proofGenerator: Secp256k1Signature2019Generator(
          signer: signer,
          domain: domain,
          challenge: challenge,
        ),
      ),
      parse: LdVpDm2Suite().parse,
    );
  });
}
