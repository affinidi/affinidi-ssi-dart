import '../../../types.dart';
import '../../proof/proof_validation_utils.dart';
import '../models/parsed_vp.dart';
import 'vp_verifier.dart';

/// How [VpDomainChallengeVerifier] compares a proof's domains with the
/// domains it was given.
enum DomainMatch {
  /// Every domain in the proof must be one of the given domains, so a proof
  /// for some of them passes. Earlier releases always compared this way.
  anyOf,

  /// The proof must hold exactly the given domains, in any order, as VC Data
  /// Integrity 1.0 "Verify Proof" requires.
  sameSet,
}

/// A verifier that checks the domain and challenge of a presentation's
/// proofs against the values it was given.
///
/// It compares field values only and checks no signature: run it inside
/// `UniversalPresentationVerifier`, where `VpIntegrityVerifier` verifies the
/// proofs, so a forged proof cannot pass with the expected values.
///
/// A proof may carry a domain, a challenge, both or neither: Data Integrity
/// 1.0 only recommends a challenge alongside a domain, so a verifier given
/// neither value accepts any proof.
///
/// Example:
/// ```dart
///  final domainVerifier = VpDomainChallengeVerifier(domain: ['your-domain'], challenge: 'your-challenge');
///  final verifier = UniversalPresentationVerifier(customVerifiers: [domainVerifier]);
///  final verificationStatus = await verifier.verify(vp);
///  if (!verificationStatus.isValid) {
///    print("Presentation contains invalid domain or challenge");
///  }
/// ```
class VpDomainChallengeVerifier implements VpVerifier {
  /// The domains this verifier accepts. When given, a proof without a domain
  /// is refused, and the proof's domains are compared as [domainMatch] says.
  /// Null checks nothing. An empty list refuses every proof under
  /// [DomainMatch.anyOf], so a domain list left empty by missing
  /// configuration fails closed, and checks nothing under
  /// [DomainMatch.sameSet], as in the proof verifiers.
  final List<String>? domain;

  /// How a proof's domains are compared with [domain]. Defaults to
  /// [DomainMatch.anyOf], which keeps the behaviour of earlier releases;
  /// [DomainMatch.sameSet] follows the spec.
  final DomainMatch domainMatch;

  /// The challenge this verifier issued. When given, a proof's challenge
  /// must equal it, and a proof without one is refused.
  ///
  /// The verifier only compares the two: issuing a fresh challenge for each
  /// request and refusing one already used is the caller's job, and is what
  /// keeps a captured proof from being replayed.
  final String? challenge;

  /// Creates a [VpDomainChallengeVerifier].
  VpDomainChallengeVerifier({
    this.domain,
    this.challenge,
    this.domainMatch = DomainMatch.anyOf,
  });

  @override
  Future<VerificationResult> verify(ParsedVerifiablePresentation data) async {
    final expectedDomains = domain;
    final expectedChallenge = challenge;

    if (data.proof.isEmpty) {
      // Without a proof there is nothing to bind the presentation to the
      // configured values, so only an unconfigured verifier accepts it.
      if (expectedChallenge != null) {
        return VerificationResult.invalid(
          errors: ['invalid or missing proof.challenge'],
        );
      }
      if (_requiresDomain) {
        return VerificationResult.invalid(
          errors: ['invalid or missing proof.domain'],
        );
      }
      return VerificationResult.ok();
    }

    for (final proof in data.proof) {
      if (domainMatch == DomainMatch.anyOf &&
          expectedDomains != null &&
          !_isEveryDomainAllowed(proof.domain, expectedDomains)) {
        return VerificationResult.invalid(
          errors: ['invalid or missing proof.domain'],
        );
      }

      final result = ProofValidationUtils.validateDomainAndChallenge(
        proofDomain: proof.domain,
        proofChallenge: proof.challenge,
        domain: domainMatch == DomainMatch.sameSet ? expectedDomains : null,
        challenge: expectedChallenge,
      );
      if (!result.isValid) return result;
    }

    return VerificationResult.ok();
  }

  bool get _requiresDomain => switch (domainMatch) {
    DomainMatch.anyOf => domain != null,
    DomainMatch.sameSet => domain?.isNotEmpty ?? false,
  };

  static bool _isEveryDomainAllowed(
    List<String>? proofDomain,
    List<String> allowedDomains,
  ) =>
      proofDomain != null &&
      proofDomain.isNotEmpty &&
      proofDomain.every(allowedDomains.contains);
}
