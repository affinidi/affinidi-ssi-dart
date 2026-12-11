import '../../did/did_manager/verification_relationship.dart';
import '../../exceptions/ssi_exception.dart';
import '../../exceptions/ssi_exception_type.dart';
import '../../types.dart';
import '../proof/proof_purpose.dart';

/// Utility functions for proof validation shared across different verifiers.
class ProofValidationUtils {
  /// Validates that a proof type is not null or empty.
  ///
  /// Returns a [VerificationResult] indicating whether the proof type is valid.
  /// If invalid, returns a result with an appropriate error message.
  ///
  /// Parameters:
  /// - [proofType]: The proof type value to validate (can be any dynamic type)
  ///
  /// Returns:
  /// - [VerificationResult.ok()] if the proof type is a non-empty string
  /// - [VerificationResult.invalid()] with error message if validation fails
  static VerificationResult validateProofType(dynamic proofType) {
    if (proofType == null || (proofType is String && proofType.isEmpty)) {
      return VerificationResult.invalid(
        errors: ['proof type is required and cannot be empty'],
      );
    }
    return VerificationResult.ok();
  }

  /// Validates that a proof type matches the expected type.
  ///
  /// Returns a [VerificationResult] indicating whether the proof type matches.
  ///
  /// Parameters:
  /// - [actualProofType]: The actual proof type value from the proof
  /// - [expectedProofType]: The expected proof type value
  ///
  /// Returns:
  /// - [VerificationResult.ok()] if types match
  /// - [VerificationResult.invalid()] with error message if types don't match
  static VerificationResult validateProofTypeMatch(
    dynamic actualProofType,
    String expectedProofType,
  ) {
    if (actualProofType != expectedProofType) {
      return VerificationResult.invalid(
        errors: ['invalid proof type, expected $expectedProofType'],
      );
    }
    return VerificationResult.ok();
  }

  /// Validates proof structure including type validation and type matching.
  ///
  /// This is a convenience method that combines proof type validation and matching.
  ///
  /// Parameters:
  /// - [proof]: The proof object to validate (should be a Map)
  /// - [expectedProofType]: The expected proof type string
  ///
  /// Returns:
  /// - [VerificationResult.ok()] if all validations pass
  /// - [VerificationResult.invalid()] with error message if any validation fails
  static VerificationResult validateProofTypeStructure(
    Map<String, dynamic> proof,
    String expectedProofType,
  ) {
    final proofType = proof['type'];

    final typeValidation = validateProofType(proofType);
    if (!typeValidation.isValid) {
      return typeValidation;
    }

    return validateProofTypeMatch(proofType, expectedProofType);
  }

  /// Decides which verification relationship the key behind [proof] must
  /// hold, from the proof purpose it claims.
  ///
  /// A credential accepts `assertionMethod`. A presentation accepts
  /// `authentication` or `assertionMethod`, because the proof generator signs
  /// with `assertionMethod` by default. The key must then be listed under the
  /// relationship matching the claimed purpose.
  ///
  /// Whether [document] is checked as a presentation comes from
  /// [verifiesPresentation], set by the caller. The document's own `type` is
  /// written by the signer, so it only has to agree: a type naming both a
  /// credential and a presentation is refused, and so is a type naming the
  /// other kind.
  ///
  /// Returns the relationship, or `null` with an invalid [VerificationResult]
  /// saying why the proof is refused.
  static ({VerificationRelationship? relationship, VerificationResult result})
  relationshipForProofPurpose(
    Map<String, dynamic> document,
    Map<String, dynamic> proof, {
    required bool verifiesPresentation,
  }) {
    final isPresentation = _documentIsPresentation(
      document,
      verifiesPresentation,
    );
    if (isPresentation == null) {
      return (
        relationship: null,
        result: VerificationResult.invalid(
          errors: [
            'document type does not match the kind of document being verified',
          ],
        ),
      );
    }

    final acceptedPurposes = isPresentation
        ? const [ProofPurpose.authentication, ProofPurpose.assertionMethod]
        : const [ProofPurpose.assertionMethod];
    final claimedPurpose = proof['proofPurpose'];
    for (final accepted in acceptedPurposes) {
      if (claimedPurpose == accepted.value) {
        return (
          relationship: accepted == ProofPurpose.authentication
              ? VerificationRelationship.authentication
              : VerificationRelationship.assertionMethod,
          result: VerificationResult.ok(),
        );
      }
    }
    return (
      relationship: null,
      result: VerificationResult.invalid(
        errors: [
          'invalid proof purpose, expected '
              '${acceptedPurposes.map((purpose) => purpose.value).join(' or ')}',
        ],
      ),
    );
  }

  /// Runs [verifySignature] and turns its outcome into a
  /// [VerificationResult].
  ///
  /// A key that is missing from the DID document, or not listed under the
  /// relationship the proof purpose requires, is reported by the DID
  /// verifier as an [SsiException] with code
  /// [SsiExceptionType.invalidDidDocument]; that makes the proof invalid.
  /// Any other exception, such as a DID resolution failure, is rethrown so
  /// the caller can tell an outage from a forged proof.
  static Future<VerificationResult> signatureResult(
    Future<bool> Function() verifySignature,
  ) async {
    final bool isValid;
    try {
      isValid = await verifySignature();
    } on SsiException catch (e) {
      if (e.code != SsiExceptionType.invalidDidDocument.code) rethrow;
      return VerificationResult.invalid(errors: [e.message]);
    }
    if (!isValid) {
      return VerificationResult.invalid(errors: ['signature invalid']);
    }
    return VerificationResult.ok();
  }

  /// [verifiesPresentation] when [document]'s `type` agrees with it, or
  /// `null` when the type names the other kind or both kinds.
  static bool? _documentIsPresentation(
    Map<String, dynamic> document,
    bool verifiesPresentation,
  ) {
    final type = document['type'];
    final types = type is List
        ? type
        : type is String
        ? [type]
        : const <Object?>[];
    final namesPresentation = types.contains('VerifiablePresentation');
    final namesCredential = types.contains('VerifiableCredential');
    if (namesPresentation && namesCredential) return null;
    if (verifiesPresentation ? namesCredential : namesPresentation) return null;
    return verifiesPresentation;
  }
}
