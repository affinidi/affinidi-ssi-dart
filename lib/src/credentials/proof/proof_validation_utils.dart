import 'dart:async';
import 'dart:typed_data';

import '../../did/did_document/did_document.dart';
import '../../did/did_manager/verification_relationship.dart';
import '../../did/did_resolver.dart';
import '../../did/did_verifier.dart';
import '../../did/public_key_utils.dart';
import '../../did/universal_did_resolver.dart';
import '../../exceptions/ssi_exception.dart';
import '../../exceptions/ssi_exception_type.dart';
import '../../types.dart';
import '../proof/proof_purpose.dart';
import 'invalid_proof_exception.dart';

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

  /// Checks the proof's optional `expires` against [now].
  ///
  /// The proof comes from the document being verified, so `expires` is
  /// usually the ISO 8601 string the generator wrote; a [DateTime] is
  /// accepted too. Any other value is refused rather than cast.
  static VerificationResult validateExpiry(
    Map<String, dynamic> proof,
    DateTime now,
  ) {
    final expires = proof['expires'];
    if (expires == null) return VerificationResult.ok();

    final DateTime expiryDate;
    if (expires is DateTime) {
      expiryDate = expires;
    } else if (expires is String) {
      final parsed = DateTime.tryParse(expires);
      if (parsed == null) {
        return VerificationResult.invalid(errors: ['invalid expires format']);
      }
      expiryDate = parsed;
    } else {
      return VerificationResult.invalid(errors: ['invalid expires type']);
    }

    if (now.isAfter(expiryDate)) {
      return VerificationResult.invalid(errors: ['proof has expired']);
    }
    return VerificationResult.ok();
  }

  /// Checks a proof's [proofDomain] and [proofChallenge] against the values
  /// the verifier was given, as steps 6 and 7 of VC Data Integrity "Verify
  /// Proof" require.
  ///
  /// When [domain] is given, [proofDomain] (a string or a list of strings)
  /// must hold exactly the same strings, in any order. An empty [domain]
  /// refuses every proof, so a domain list left empty by missing
  /// configuration fails closed. When [challenge] is given, [proofChallenge]
  /// must equal it. A value the verifier was not given is not checked.
  static VerificationResult validateDomainAndChallenge({
    required Object? proofDomain,
    required Object? proofChallenge,
    List<String>? domain,
    String? challenge,
  }) {
    if (domain != null &&
        (domain.isEmpty || !_holdsSameStrings(proofDomain, domain))) {
      return VerificationResult.invalid(
        errors: ['invalid or missing proof.domain'],
      );
    }
    if (challenge != null && proofChallenge != challenge) {
      return VerificationResult.invalid(
        errors: ['invalid or missing proof.challenge'],
      );
    }
    return VerificationResult.ok();
  }

  /// Whether [proofDomain], a string or a list, holds exactly the strings in
  /// [domain], in any order.
  static bool _holdsSameStrings(Object? proofDomain, List<String> domain) {
    final proofDomains = proofDomain is String
        ? [proofDomain]
        : proofDomain is List
        ? proofDomain
        : const <Object?>[];
    final expected = domain.toSet();
    final actual = proofDomains.toSet();
    return actual.length == expected.length && actual.containsAll(expected);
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
  /// [verifiesPresentation], set by the credential and presentation suites.
  /// The document's own `type` is written by the signer, so it only has to
  /// agree: a type naming both a credential and a presentation is refused,
  /// and so is a type naming the other kind. When [verifiesPresentation] is
  /// `null` (direct callers that do not say which kind they verify), the
  /// `type` decides.
  ///
  /// When [expectedProofPurpose] is given, the caller has said which purpose
  /// it verifies: the proof must claim exactly that purpose, and the key must
  /// be listed under the matching relationship. It only narrows the rules
  /// above: a document checked as a presentation, or typed as a credential,
  /// is refused when the expected purpose is not one its kind accepts, so a
  /// credential keeps requiring `assertionMethod` whatever the caller
  /// expects. Only a document that is neither may name any other purpose.
  /// `keyAgreement` is never accepted, because a key-agreement key does not
  /// authorise a signature.
  ///
  /// Returns the relationship, or `null` with an invalid [VerificationResult]
  /// saying why the proof is refused.
  static ({VerificationRelationship? relationship, VerificationResult result})
  relationshipForProofPurpose(
    Map<String, dynamic> document,
    Map<String, dynamic> proof, {
    bool? verifiesPresentation,
    ProofPurpose? expectedProofPurpose,
  }) {
    final normaliseTypes = expectedProofPurpose != null;
    final isPresentation = _documentIsPresentation(
      document,
      verifiesPresentation,
      normalise: normaliseTypes,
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

    if (expectedProofPurpose != null) {
      final isCredentialOrPresentation =
          isPresentation ||
          _typeNames(document, 'VerifiableCredential', normalise: true);
      if (isCredentialOrPresentation &&
          !acceptedPurposes.contains(expectedProofPurpose)) {
        return (
          relationship: null,
          result: VerificationResult.invalid(
            errors: [
              'invalid proof purpose, a '
                  '${isPresentation ? 'presentation' : 'credential'} '
                  'accepts only '
                  '${acceptedPurposes.map((purpose) => purpose.value).join(' or ')}',
            ],
          ),
        );
      }
      return _relationshipForExpectedPurpose(proof, expectedProofPurpose);
    }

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

  static ({VerificationRelationship? relationship, VerificationResult result})
  _relationshipForExpectedPurpose(
    Map<String, dynamic> proof,
    ProofPurpose expectedProofPurpose,
  ) {
    final relationship = switch (expectedProofPurpose) {
      ProofPurpose.authentication => VerificationRelationship.authentication,
      ProofPurpose.assertionMethod => VerificationRelationship.assertionMethod,
      ProofPurpose.capabilityInvocation =>
        VerificationRelationship.capabilityInvocation,
      ProofPurpose.capabilityDelegation =>
        VerificationRelationship.capabilityDelegation,
      ProofPurpose.keyAgreement => null,
    };
    if (relationship == null) {
      return (
        relationship: null,
        result: VerificationResult.invalid(
          errors: ['keyAgreement does not authorise a signature'],
        ),
      );
    }
    if (proof['proofPurpose'] != expectedProofPurpose.value) {
      return (
        relationship: null,
        result: VerificationResult.invalid(
          errors: [
            'invalid proof purpose, expected ${expectedProofPurpose.value}',
          ],
        ),
      );
    }
    return (relationship: relationship, result: VerificationResult.ok());
  }

  static final Object _signingRelationshipKey = Object();

  /// The verification relationship the signing key must hold, while
  /// [signatureResult] runs a proof verifier's `verifySignature`; `null`
  /// (any verification method) outside it.
  ///
  /// It travels in a zone value rather than as a `verifySignature`
  /// parameter so that the signature of `verifySignature` stays as it was
  /// and subclasses that override it keep compiling.
  static VerificationRelationship? get signingRelationship =>
      Zone.current[_signingRelationshipKey] as VerificationRelationship?;

  static final Object _signingDidResolverKey = Object();

  /// The DID resolver a proof verifier's `verifySignature` uses while
  /// [signatureResult] runs it: it returns the DID document [signatureResult]
  /// already resolved for its own key check, so the DID is resolved once.
  /// `null` outside [signatureResult].
  static DidResolver? get signingDidResolver =>
      Zone.current[_signingDidResolverKey] as DidResolver?;

  /// Runs [verifySignature] with [signingRelationship] set to
  /// [relationship], and turns its outcome into a [VerificationResult].
  ///
  /// A key that is missing from the DID document, or not listed under the
  /// relationship the proof purpose requires, is reported by the DID
  /// verifier as an [SsiException] with code
  /// [SsiExceptionType.invalidDidDocument]; a proof value that cannot be
  /// decoded, or that decodes but does not fit the proof, such as a JWS for
  /// another key or algorithm, as an [InvalidProofException]. Both make the
  /// proof invalid. Any other exception, such as a DID resolution failure,
  /// is rethrown so the caller can tell an outage from a forged proof.
  ///
  /// When [relationship] is given, the key [verificationMethod] of
  /// [issuerDid] is first checked to hold it here, before [verifySignature]
  /// runs. The check does not depend on `verifySignature`, which a subclass
  /// may override with its own key lookup or run outside this zone.
  static Future<VerificationResult> signatureResult(
    VerificationRelationship? relationship,
    Future<bool> Function() verifySignature, {
    required String issuerDid,
    required Uri verificationMethod,
    DidResolver? didResolver,
  }) async {
    final resolver = _ResolveOnce(
      didResolver ?? UniversalDIDResolver.defaultResolver,
    );
    final bool isValid;
    try {
      if (relationship != null) {
        DidVerifier.refuseDidUrlQuery(issuerDid, verificationMethod.toString());
        DidVerifier.findVerificationMethod(
          await resolver.resolveDid(issuerDid),
          issuerDid: issuerDid,
          kid: verificationMethod.toString(),
          relationship: relationship,
        );
      }
      isValid = await runZoned(
        verifySignature,
        zoneValues: {
          _signingRelationshipKey: relationship,
          _signingDidResolverKey: resolver,
        },
      );
    } on SsiException catch (e) {
      if (!refusesProof(e)) rethrow;
      return VerificationResult.invalid(errors: [e.message]);
    }
    if (!isValid) {
      return VerificationResult.invalid(errors: ['signature invalid']);
    }
    return VerificationResult.ok();
  }

  /// Whether [e] says the proof itself is at fault, so that a verifier
  /// reports it invalid instead of rethrowing, as [signatureResult] does.
  static bool refusesProof(SsiException e) =>
      e is InvalidProofException ||
      e.code == SsiExceptionType.invalidDidDocument.code;

  /// Decodes a multibase [proofValue] taken from the document being verified.
  ///
  /// Throws an [InvalidProofException] with code
  /// [SsiExceptionType.invalidEncoding] when it is not valid multibase,
  /// which [signatureResult] reports as an invalid proof.
  static Uint8List decodeMultibaseProofValue(String proofValue) {
    try {
      return multiBaseToUint8List(proofValue);
    } catch (e) {
      // The base58 decoder throws a RangeError for a character above U+00FF.
      throw _invalidProofValue(switch (e) {
        FormatException(:final message) ||
        SsiException(:final message) => message,
        _ => '$e',
      });
    }
  }

  static SsiException _invalidProofValue(String reason) =>
      InvalidProofException(
        message: 'proof value is not valid multibase: $reason',
        code: SsiExceptionType.invalidEncoding.code,
      );

  /// Whether [document] is checked as a presentation: [verifiesPresentation]
  /// when given and the `type` agrees with it, otherwise what the `type`
  /// says. `null` when the type names the other kind or both kinds.
  /// [normalise] is passed on to [_typeNames].
  static bool? _documentIsPresentation(
    Map<String, dynamic> document,
    bool? verifiesPresentation, {
    required bool normalise,
  }) {
    final namesPresentation = _typeNames(
      document,
      'VerifiablePresentation',
      normalise: normalise,
    );
    final namesCredential = _typeNames(
      document,
      'VerifiableCredential',
      normalise: normalise,
    );
    if (namesPresentation && namesCredential) return null;
    if (verifiesPresentation == null) return namesPresentation;
    if (verifiesPresentation ? namesCredential : namesPresentation) return null;
    return verifiesPresentation;
  }

  /// The namespace the VC Data Model 1.1 and 2.0 contexts map the
  /// `VerifiableCredential` and `VerifiablePresentation` terms into.
  static const _credentialsNamespace = 'https://www.w3.org/2018/credentials#';

  /// Whether [document]'s `type`, a string or a list, names [term].
  ///
  /// With [normalise], it also counts the full URL the credentials contexts
  /// map the term to, and values are trimmed, as the credential models trim
  /// them, so a document those models accept as a credential is also treated
  /// as one here. Without it, only the exact term counts.
  ///
  /// Only an expected proof purpose normalises: it is what lets a document
  /// name a purpose other than `assertionMethod` or `authentication`, so a
  /// credential must not escape the credential rule there by a spelling of
  /// its type. Without one, the exact match keeps the accepted documents
  /// those of 4.5.0, which a looser match would refuse when the type also
  /// spells the other kind of document this way.
  static bool _typeNames(
    Map<String, dynamic> document,
    String term, {
    required bool normalise,
  }) {
    final type = document['type'];
    final values = type is List ? type : [type];
    if (!normalise) return values.contains(term);
    final names = {term, '$_credentialsNamespace$term'};
    return values.whereType<String>().any(
      (value) => names.contains(value.trim()),
    );
  }
}

/// Resolves each DID once and returns the same document afterwards.
class _ResolveOnce implements DidResolver {
  _ResolveOnce(this._inner);

  final DidResolver _inner;
  final _documents = <String, Future<DidDocument>>{};

  @override
  Future<DidDocument> resolveDid(String did) =>
      _documents.putIfAbsent(did, () => _inner.resolveDid(did));
}
