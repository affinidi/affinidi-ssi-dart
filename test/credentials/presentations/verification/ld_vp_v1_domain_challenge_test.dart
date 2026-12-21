import 'dart:typed_data';

import 'package:ssi/src/credentials/models/field_types/context.dart';
import 'package:ssi/src/credentials/models/field_types/holder.dart';
import 'package:ssi/src/credentials/models/v1/vc_data_model_v1.dart';
import 'package:ssi/src/credentials/presentations/linked_data/ld_vp_dm_v1_suite.dart';
import 'package:ssi/src/credentials/presentations/models/v1/vp_data_model_v1.dart';
import 'package:ssi/src/credentials/proof/ecdsa_secp256k1_signature2019_suite.dart';
import 'package:ssi/src/credentials/suites/universal_parser.dart';
import 'package:test/test.dart';

import '../../../fixtures/verifiable_credentials_data_fixtures.dart';
import '../../../test_utils.dart';
import 'vp_domain_challenge_tests.dart';

void main() async {
  final testSeed = Uint8List.fromList(List.generate(32, (index) => index + 1));

  final ldV1VC = UniversalParser.parse(
    VerifiableCredentialDataFixtures
        .credentialWithValidProofDataModelV11JsonEncoded,
  );
  final signer = await initSigner(testSeed);

  group('VP LD V1 Domain Challenge Verification', () {
    final v1Vp = MutableVpDataModelV1(
      context: MutableJsonLdContext.fromJson([dmV1ContextUrl]),
      id: Uri.parse('testVpV1'),
      type: {'VerifiablePresentation'},
      holder: MutableHolder.uri(signer.did),
      verifiableCredential: [ldV1VC],
    );

    vpDomainChallengeTests(
      issue: ({domain, challenge}) => LdVpDm1Suite().issue(
        unsignedData: VpDataModelV1.fromMutable(v1Vp),
        proofGenerator: Secp256k1Signature2019Generator(
          signer: signer,
          domain: domain,
          challenge: challenge,
        ),
      ),
      parse: LdVpDm1Suite().parse,
    );
  });
}
