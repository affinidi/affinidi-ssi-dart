import '../../../types.dart';
import '../models/parsed_vp.dart';
import 'vp_verifier.dart';

/// A verifier that checks the domain and challenge of a presentation's
/// proofs against the values it was given.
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
  /// The domains this verifier accepts. When given, every domain in a proof
  /// must be one of them, and a proof without a domain is refused. A null or
  /// empty list checks nothing.
  final List<String>? domain;

  /// The challenge this verifier issued. When given, a proof's challenge
  /// must equal it, and a proof without one is refused.
  ///
  /// The verifier only compares the two: issuing a fresh challenge for each
  /// request and refusing one already used is the caller's job, and is what
  /// keeps a captured proof from being replayed.
  final String? challenge;

  /// Creates a [VpDomainChallengeVerifier].
  VpDomainChallengeVerifier({this.domain, this.challenge});

  @override
  Future<VerificationResult> verify(ParsedVerifiablePresentation data) async {
    if (data.proof.isEmpty) {
      // proof is not present then return success
      return VerificationResult.ok();
    }

    final allowedDomains = domain;
    final expectedChallenge = challenge;

    for (final proof in data.proof) {
      final proofDomain = proof.domain;
      final proofChallenge = proof.challenge;

      if (allowedDomains != null &&
          allowedDomains.isNotEmpty &&
          !_isEveryDomainAllowed(proofDomain, allowedDomains)) {
        return VerificationResult.invalid(
          errors: ['invalid or missing proof.domain'],
        );
      }

      if (expectedChallenge != null && proofChallenge != expectedChallenge) {
        return VerificationResult.invalid(
          errors: ['invalid or missing proof.challenge'],
        );
      }

      final hasProofChallenge =
          proofChallenge != null && proofChallenge.trim().isNotEmpty;
      if (proofDomain != null && !hasProofChallenge) {
        return VerificationResult.invalid(
          errors: ['invalid or missing proof.challenge'],
        );
      }

      if (proofDomain == null && proofChallenge != null) {
        return VerificationResult.invalid(
          errors: ['proof.challenge must be accompanied by proof.domain'],
        );
      }
    }

    return VerificationResult.ok();
  }

  /// Whether [proofDomain] names at least one domain and every one of them is
  /// in [allowedDomains].
  static bool _isEveryDomainAllowed(
    List<String>? proofDomain,
    List<String> allowedDomains,
  ) =>
      proofDomain != null &&
      proofDomain.isNotEmpty &&
      proofDomain.every(allowedDomains.contains);
}
