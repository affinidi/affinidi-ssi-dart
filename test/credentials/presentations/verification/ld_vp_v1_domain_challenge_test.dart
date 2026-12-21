import 'dart:convert';
import 'dart:typed_data';

import 'package:ssi/src/credentials/models/field_types/context.dart';
import 'package:ssi/src/credentials/models/field_types/holder.dart';
import 'package:ssi/src/credentials/models/v1/vc_data_model_v1.dart';
import 'package:ssi/src/credentials/presentations/linked_data/ld_vp_dm_v1_suite.dart';
import 'package:ssi/src/credentials/presentations/models/v1/vp_data_model_v1.dart';
import 'package:ssi/src/credentials/presentations/verification/vp_domain_challenge_verifier.dart';
import 'package:ssi/src/credentials/proof/ecdsa_secp256k1_signature2019_suite.dart';
import 'package:ssi/src/credentials/suites/universal_parser.dart';
import 'package:ssi/src/types.dart';
import 'package:test/test.dart';

import '../../../fixtures/verifiable_credentials_data_fixtures.dart';
import '../../../test_utils.dart';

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
    test('should be able to verify domain and challenge of VP proof', () async {
      final proofGenerator = Secp256k1Signature2019Generator(
        signer: signer,
        domain: ['fun.com'],
        challenge: 'test-challenge',
      );
      var issuedCredential = await LdVpDm1Suite().issue(
        unsignedData: VpDataModelV1.fromMutable(v1Vp),
        proofGenerator: proofGenerator,
      );

      final verificationStatus = await VpDomainChallengeVerifier(
        domain: ['fun.com'],
        challenge: 'test-challenge',
      ).verify(issuedCredential);
      expect(verificationStatus.isValid, true);
      expect(verificationStatus.errors, <String>[]);
    });

    test('should fail for invalid provided domain', () async {
      final proofGenerator = Secp256k1Signature2019Generator(
        signer: signer,
        domain: ['fun.com'],
        challenge: 'test-challenge',
      );
      var issuedCredential = await LdVpDm1Suite().issue(
        unsignedData: VpDataModelV1.fromMutable(v1Vp),
        proofGenerator: proofGenerator,
      );

      final verificationStatus = await VpDomainChallengeVerifier(
        domain: ['NotVerify.com'],
        challenge: 'test-challenge',
      ).verify(issuedCredential);
      expect(verificationStatus.isValid, false);
      expect(verificationStatus.errors, ['invalid or missing proof.domain']);
    });

    test('should fail for invalid provided challenge', () async {
      final proofGenerator = Secp256k1Signature2019Generator(
        signer: signer,
        domain: ['fun.com'],
        challenge: 'test-challenge',
      );
      var issuedCredential = await LdVpDm1Suite().issue(
        unsignedData: VpDataModelV1.fromMutable(v1Vp),
        proofGenerator: proofGenerator,
      );

      final verificationStatus = await VpDomainChallengeVerifier(
        domain: ['fun.com'],
        challenge: 'wrong challenge',
      ).verify(issuedCredential);
      expect(verificationStatus.isValid, false);
      expect(verificationStatus.errors, ['invalid or missing proof.challenge']);
    });

    Future<VerificationResult> issueAndVerify({
      List<String>? proofDomain,
      String? proofChallenge,
      List<String>? domain,
      String? challenge,
      DomainMatch domainMatch = DomainMatch.anyOf,
    }) async {
      final issued = await LdVpDm1Suite().issue(
        unsignedData: VpDataModelV1.fromMutable(v1Vp),
        proofGenerator: Secp256k1Signature2019Generator(
          signer: signer,
          domain: proofDomain,
          challenge: proofChallenge,
        ),
      );
      return VpDomainChallengeVerifier(
        domain: domain,
        challenge: challenge,
        domainMatch: domainMatch,
      ).verify(issued);
    }

    test('should fail for a proof without domain or challenge when a '
        'challenge is given', () async {
      final result = await issueAndVerify(challenge: 'test-challenge');
      expect(result.isValid, false);
      expect(result.errors, ['invalid or missing proof.challenge']);
    });

    test('should fail for a proof without domain or challenge when a domain '
        'is given', () async {
      final result = await issueAndVerify(domain: ['fun.com']);
      expect(result.isValid, false);
      expect(result.errors, ['invalid or missing proof.domain']);
    });

    test(
      'should fail for an empty proof domain when a domain is given',
      () async {
        final result = await issueAndVerify(
          proofDomain: [''],
          proofChallenge: 'test-challenge',
          domain: ['fun.com'],
        );
        expect(result.isValid, false);
        expect(result.errors, ['invalid or missing proof.domain']);
      },
    );

    test(
      'should accept a proof domain that is one of the given domains',
      () async {
        final result = await issueAndVerify(
          proofDomain: ['fun.com'],
          proofChallenge: 'test-challenge',
          domain: ['fun.com', 'other.com'],
          challenge: 'test-challenge',
        );
        expect(result.isValid, true, reason: result.errors.join(', '));
      },
    );

    test('should fail for a proof for more domains than given', () async {
      final result = await issueAndVerify(
        proofDomain: ['fun.com', 'other.com'],
        proofChallenge: 'test-challenge',
        domain: ['fun.com'],
        challenge: 'test-challenge',
      );
      expect(result.isValid, false);
      expect(result.errors, ['invalid or missing proof.domain']);
    });

    group('when the same domains are required', () {
      test('should accept the same domains in another order', () async {
        final result = await issueAndVerify(
          proofDomain: ['other.com', 'fun.com'],
          proofChallenge: 'test-challenge',
          domain: ['fun.com', 'other.com'],
          challenge: 'test-challenge',
          domainMatch: DomainMatch.sameSet,
        );
        expect(result.isValid, true, reason: result.errors.join(', '));
      });

      test('should fail for a proof for fewer domains than given', () async {
        final result = await issueAndVerify(
          proofDomain: ['fun.com'],
          proofChallenge: 'test-challenge',
          domain: ['fun.com', 'other.com'],
          challenge: 'test-challenge',
          domainMatch: DomainMatch.sameSet,
        );
        expect(result.isValid, false);
        expect(result.errors, ['invalid or missing proof.domain']);
      });

      test('should fail for a proof for more domains than given', () async {
        final result = await issueAndVerify(
          proofDomain: ['fun.com', 'other.com'],
          proofChallenge: 'test-challenge',
          domain: ['fun.com'],
          challenge: 'test-challenge',
          domainMatch: DomainMatch.sameSet,
        );
        expect(result.isValid, false);
        expect(result.errors, ['invalid or missing proof.domain']);
      });

      test('should fail for a proof without a domain', () async {
        final result = await issueAndVerify(
          domain: ['fun.com'],
          domainMatch: DomainMatch.sameSet,
        );
        expect(result.isValid, false);
        expect(result.errors, ['invalid or missing proof.domain']);
      });

      test('should check nothing when an empty domain list is given', () async {
        final result = await issueAndVerify(
          proofDomain: ['fun.com'],
          domain: [],
          domainMatch: DomainMatch.sameSet,
        );
        expect(result.isValid, true, reason: result.errors.join(', '));
      });
    });

    test(
      'should accept any domain and challenge when none are given',
      () async {
        final result = await issueAndVerify(
          proofDomain: ['fun.com'],
          proofChallenge: 'test-challenge',
        );
        expect(result.isValid, true, reason: result.errors.join(', '));
      },
    );

    test('should accept a proof without domain or challenge when none are '
        'given', () async {
      final result = await issueAndVerify();
      expect(result.isValid, true, reason: result.errors.join(', '));
    });

    test('should accept a proof with only a challenge when that challenge is '
        'given', () async {
      final result = await issueAndVerify(
        proofChallenge: 'test-challenge',
        challenge: 'test-challenge',
      );
      expect(result.isValid, true, reason: result.errors.join(', '));
    });

    test(
      'should accept a proof with only a challenge when nothing is given',
      () async {
        final result = await issueAndVerify(proofChallenge: 'test-challenge');
        expect(result.isValid, true, reason: result.errors.join(', '));
      },
    );

    test('should fail for a proof with only a challenge when another challenge '
        'is given', () async {
      final result = await issueAndVerify(
        proofChallenge: 'old-challenge',
        challenge: 'test-challenge',
      );
      expect(result.isValid, false);
      expect(result.errors, ['invalid or missing proof.challenge']);
    });

    test(
      'should accept a proof with only a domain when nothing is given',
      () async {
        final result = await issueAndVerify(proofDomain: ['fun.com']);
        expect(result.isValid, true, reason: result.errors.join(', '));
      },
    );

    test('should accept a proof with only a domain when that domain is '
        'given', () async {
      final result = await issueAndVerify(
        proofDomain: ['fun.com'],
        domain: ['fun.com'],
      );
      expect(result.isValid, true, reason: result.errors.join(', '));
    });

    test('should fail for a proof with only a domain when a challenge is '
        'given', () async {
      final result = await issueAndVerify(
        proofDomain: ['fun.com'],
        domain: ['fun.com'],
        challenge: 'test-challenge',
      );
      expect(result.isValid, false);
      expect(result.errors, ['invalid or missing proof.challenge']);
    });

    Future<VerificationResult> verifyWithoutProof({
      List<String>? domain,
      String? challenge,
    }) async {
      final issued = await LdVpDm1Suite().issue(
        unsignedData: VpDataModelV1.fromMutable(v1Vp),
        proofGenerator: Secp256k1Signature2019Generator(signer: signer),
      );
      final withoutProof = LdVpDm1Suite().parse(
        jsonEncode(issued.toJson()..['proof'] = <dynamic>[]),
      );
      expect(withoutProof.proof, isEmpty);
      return VpDomainChallengeVerifier(
        domain: domain,
        challenge: challenge,
      ).verify(withoutProof);
    }

    test('should fail for a presentation without a proof when a challenge is '
        'given', () async {
      final result = await verifyWithoutProof(challenge: 'test-challenge');
      expect(result.isValid, false);
      expect(result.errors, ['invalid or missing proof.challenge']);
    });

    test('should fail for a presentation without a proof when a domain is '
        'given', () async {
      final result = await verifyWithoutProof(domain: ['fun.com']);
      expect(result.isValid, false);
      expect(result.errors, ['invalid or missing proof.domain']);
    });

    test('should accept a presentation without a proof when nothing is '
        'given', () async {
      final result = await verifyWithoutProof();
      expect(result.isValid, true, reason: result.errors.join(', '));
    });

    test('should fail for a presentation without a proof when an empty domain '
        'list is given', () async {
      final result = await verifyWithoutProof(domain: []);
      expect(result.isValid, false);
      expect(result.errors, ['invalid or missing proof.domain']);
    });

    test('should fail for a proof with a domain when an empty domain list is '
        'given', () async {
      final result = await issueAndVerify(
        proofDomain: ['fun.com'],
        proofChallenge: 'test-challenge',
        domain: [],
      );
      expect(result.isValid, false);
      expect(result.errors, ['invalid or missing proof.domain']);
    });

    test('should fail for a proof without a domain when an empty domain list '
        'is given', () async {
      final result = await issueAndVerify(domain: []);
      expect(result.isValid, false);
      expect(result.errors, ['invalid or missing proof.domain']);
    });
  });
}
