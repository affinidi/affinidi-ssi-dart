import '../../../types.dart';
import '../models/parsed_vp.dart';
import 'vp_verifier.dart';

/// A verifier that checks domain and challenge are valid in proof
///
/// Delegates verification to [VpDomainChallengeVerifier]
///
///
/// Example:
/// ```dart
///  final domainVerifier = VpDomainChallengeVerifier(domain: ['your-domain'], challenge: 'your-challenge');
///  final verifier = UniversalPresentationVerifier(customVerifiers: [domainVerifier]);
///  final verificationStatus = await verifier.verify(vp);
///  if (!result.isValid) {
///    print("Presentation contains invalid domain or challenge");
///  }
/// ```
class VpDomainChallengeVerifier implements VpVerifier {
  /// The domains this verifier accepts. When given, every domain in a proof
  /// must be one of them, and a proof without a domain is refused.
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

      // A domain or challenge given here must be in the proof: a proof that
      // leaves it out is refused, not let through unchecked.
      if (allowedDomains != null && allowedDomains.isNotEmpty) {
        final isDomainValid =
            proofDomain != null &&
            proofDomain.isNotEmpty &&
            proofDomain.every(allowedDomains.contains);
        if (!isDomainValid) {
          return VerificationResult.invalid(
            errors: ['invalid or missing proof.domain'],
          );
        }
      }

      if (expectedChallenge != null && proofChallenge != expectedChallenge) {
        return VerificationResult.invalid(
          errors: ['invalid or missing proof.challenge'],
        );
      }

      if (proofDomain != null) {
        if (proofChallenge == null || proofChallenge.trim().isEmpty) {
          return VerificationResult.invalid(
            errors: ['invalid or missing proof.challenge'],
          );
        }
      } else if (proofChallenge != null) {
        return VerificationResult.invalid(
          errors: ['proof.challenge must be accompanied by proof.domain'],
        );
      }
    }

    return VerificationResult.ok();
  }
}
