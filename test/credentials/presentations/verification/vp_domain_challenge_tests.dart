import 'dart:convert';

import 'package:ssi/src/credentials/presentations/models/parsed_vp.dart';
import 'package:ssi/src/credentials/presentations/verification/vp_domain_challenge_verifier.dart';
import 'package:ssi/src/types.dart';
import 'package:test/test.dart';

/// Issues a presentation whose proof carries [domain] and [challenge].
typedef IssuePresentation =
    Future<ParsedVerifiablePresentation> Function({
      List<String>? domain,
      String? challenge,
    });

/// Parses a presentation from its JSON form.
typedef ParsePresentation = ParsedVerifiablePresentation Function(String json);

/// The [VpDomainChallengeVerifier] cases shared by every presentation data
/// model, so each model is checked against the same rules.
void vpDomainChallengeTests({
  required IssuePresentation issue,
  required ParsePresentation parse,
}) {
  Future<VerificationResult> issueAndVerify({
    List<String>? proofDomain,
    String? proofChallenge,
    List<String>? domain,
    String? challenge,
    DomainMatch domainMatch = DomainMatch.anyOf,
  }) async {
    final issued = await issue(domain: proofDomain, challenge: proofChallenge);
    return VpDomainChallengeVerifier(
      domain: domain,
      challenge: challenge,
      domainMatch: domainMatch,
    ).verify(issued);
  }

  test('should be able to verify domain and challenge of VP proof', () async {
    final result = await issueAndVerify(
      proofDomain: ['fun.com'],
      proofChallenge: 'test-challenge',
      domain: ['fun.com'],
      challenge: 'test-challenge',
    );
    expect(result.isValid, true);
    expect(result.errors, <String>[]);
  });

  test('should fail for invalid provided domain', () async {
    final result = await issueAndVerify(
      proofDomain: ['fun.com'],
      proofChallenge: 'test-challenge',
      domain: ['NotVerify.com'],
      challenge: 'test-challenge',
    );
    expect(result.isValid, false);
    expect(result.errors, ['invalid or missing proof.domain']);
  });

  test('should fail for invalid provided challenge', () async {
    final result = await issueAndVerify(
      proofDomain: ['fun.com'],
      proofChallenge: 'test-challenge',
      domain: ['fun.com'],
      challenge: 'wrong challenge',
    );
    expect(result.isValid, false);
    expect(result.errors, ['invalid or missing proof.challenge']);
  });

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

    test('should fail for a proof with a domain when an empty domain list is '
        'given', () async {
      final result = await issueAndVerify(
        proofDomain: ['fun.com'],
        domain: [],
        domainMatch: DomainMatch.sameSet,
      );
      expect(result.isValid, false);
      expect(result.errors, ['invalid or missing proof.domain']);
    });

    test('should fail for a proof without a domain when an empty domain list '
        'is given', () async {
      final result = await issueAndVerify(
        domain: [],
        domainMatch: DomainMatch.sameSet,
      );
      expect(result.isValid, false);
      expect(result.errors, ['invalid or missing proof.domain']);
    });
  });

  test('should accept any domain and challenge when none are given', () async {
    final result = await issueAndVerify(
      proofDomain: ['fun.com'],
      proofChallenge: 'test-challenge',
    );
    expect(result.isValid, true, reason: result.errors.join(', '));
  });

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
    final issued = await issue();
    final withoutProof = parse(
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
    expect(result.errors, ['presentation has no proof']);
  });

  test('should fail for a presentation without a proof when a domain is '
      'given', () async {
    final result = await verifyWithoutProof(domain: ['fun.com']);
    expect(result.isValid, false);
    expect(result.errors, ['presentation has no proof']);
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
    expect(result.errors, ['presentation has no proof']);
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
}
