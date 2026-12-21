import '../../exceptions/ssi_exception.dart';

/// An [SsiException] raised while decoding or checking a proof value taken
/// from the document being verified: the proof itself is at fault.
///
/// `ProofValidationUtils.signatureResult` matches on this type, not on the
/// code, so an exception with the same code from a DID resolver or a
/// `verifySignature` override is still rethrown and the caller can tell an
/// outage from a forged proof.
class InvalidProofException extends SsiException {
  /// Creates an [InvalidProofException].
  InvalidProofException({required super.message, required super.code});
}
