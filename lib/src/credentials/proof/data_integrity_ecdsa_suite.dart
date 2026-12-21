import 'dart:typed_data';

import 'package:json_ld_processor/json_ld_processor.dart';

import '../../did/did_signer.dart';
import '../../did/did_verifier.dart';
import '../../did/public_key_utils.dart';
import '../../did/universal_did_resolver.dart';
import '../../exceptions/ssi_exception.dart';
import '../../exceptions/ssi_exception_type.dart';
import '../../types.dart';
import '../../utility.dart';
import 'base_data_integrity_verifier.dart';
import 'base_jcs_generator.dart';
import 'base_jcs_verifier.dart';
import 'data_integrity_context_util.dart';
import 'embedded_proof.dart';
import 'embedded_proof_suite.dart';
import 'jcs_utils.dart';
import 'proof_validation_utils.dart';

const _dataIntegrityType = 'DataIntegrityProof';
const _ecdsaCryptosuite = 'ecdsa-rdfc-2019';
const _ecdsaJcsCryptosuite = 'ecdsa-jcs-2019';
const _dataIntegrityContext = 'https://w3id.org/security/data-integrity/v2';

/// Generates Data Integrity Proofs using the ecdsa-rdfc-2019 cryptosuite.
///
/// Signs Verifiable Credentials by normalizing the credential and the proof separately,
/// hashing them, and then signing the combined hash using a [DidSigner].
class DataIntegrityEcdsaRdfcGenerator extends EmbeddedProofSuiteCreateOptions
    implements EmbeddedProofGenerator {
  /// The DID signer used to produce the proof signature.
  final DidSigner signer;

  /// Constructs a new [DataIntegrityEcdsaRdfcGenerator].
  ///
  /// [signer]: The DID signer responsible for creating the proof signature.
  /// Optional parameters like [proofPurpose], [customDocumentLoader], [expires],
  /// [challenge], and [domain] configure the proof metadata.
  DataIntegrityEcdsaRdfcGenerator({
    required this.signer,
    super.proofPurpose,
    super.customDocumentLoader,
    super.expires,
    super.challenge,
    super.domain,
    super.proofValueMultiBase,
  }) {
    final expectedSchemes = cryptosuiteToScheme[_ecdsaCryptosuite];
    if (expectedSchemes == null ||
        !expectedSchemes.contains(signer.signatureScheme)) {
      throw SsiException(
        message:
            'Signer algorithm ${signer.signatureScheme} is not compatible with $_ecdsaCryptosuite. Expected $expectedSchemes.',
        code: SsiExceptionType.unsupportedSignatureScheme.code,
      );
    }
  }

  /// Generates an [EmbeddedProof] for the given [document].
  ///
  /// A unique nonce is automatically generated for each proof.
  @override
  Future<EmbeddedProof> generate(Map<String, dynamic> document) async {
    final created = DateTime.now().toUtc();
    final nonce = randomId();

    // Validate credential @context contains Data Integrity or VC v2 context
    DataIntegrityContextUtil.validate(document);
    final proof = {
      '@context': _dataIntegrityContext,
      'type': _dataIntegrityType,
      'cryptosuite': _ecdsaCryptosuite,
      'created': created.toIso8601String(),
      'verificationMethod': signer.didKeyId,
      'proofPurpose': proofPurpose?.value,
      'expires': expires?.toIso8601String(),
      'challenge': challenge,
      'domain': domain,
      'nonce': nonce,
    };

    document.remove('proof');

    final cacheLoadDocument = createCacheDocumentLoader(customDocumentLoader);
    final hash = await computeDataIntegrityHash(
      proof,
      document,
      cacheLoadDocument,
    );
    final proofValue = await _computeProofValue(hash, signer);

    proof.remove('@context');
    proof['proofValue'] = proofValue;

    return EmbeddedProof(
      type: _dataIntegrityType,
      cryptosuite: _ecdsaCryptosuite,
      created: created,
      verificationMethod: signer.didKeyId,
      proofPurpose: proofPurpose?.value,
      proofValue: proofValue,
      expires: expires,
      challenge: challenge,
      domain: domain,
      nonce: nonce,
    );
  }

  Future<String> _computeProofValue(Uint8List hash, DidSigner signer) async {
    final signature = await signer.sign(hash);
    return toMultiBase(signature, base: proofValueMultiBase);
  }
}

/// Generates Data Integrity Proofs using the ecdsa-rdfc-2019 cryptosuite.
///
/// Signs Verifiable Credentials by normalizing the credential and the proof separately,
/// hashing them, and then signing the combined hash using a [DidSigner].
///
/// @deprecated Use [DataIntegrityEcdsaRdfcGenerator] instead for consistent naming.
@Deprecated(
  'Use DataIntegrityEcdsaRdfcGenerator instead for consistent naming.',
)
typedef DataIntegrityEcdsaGenerator = DataIntegrityEcdsaRdfcGenerator;

/// Verifies Data Integrity Proofs signed with the ecdsa-rdfc-2019 cryptosuite.
///
/// Normalizes and hashes the credential and proof separately, then verifies
/// the combined hash against the provided proof signature using the issuer's DID key.
@Deprecated(
  'Use DataIntegrityEcdsaRdfcVerifier for ecdsa-rdfc-2019 cryptosuite instead',
)
class DataIntegrityEcdsaVerifier extends BaseDataIntegrityVerifier {
  /// Constructs a new [DataIntegrityEcdsaVerifier].
  ///
  /// [issuerDid]: The expected issuer DID.
  /// [getNow]: Optional time supplier (defaults to `DateTime.now`).
  /// [domain]: Expected domains; a proof must hold exactly these, in any order.
  /// [challenge]: Expected challenge; a proof must equal it. Issuing a fresh
  /// one per request and refusing a reused one is the caller's job.
  /// [didResolver]: Optional custom DID resolver for offline/test verification.
  /// [verifiesPresentation]: Whether a presentation is verified. It decides
  /// the accepted proof purposes when [expectedProofPurpose] is null, and
  /// checks the document type either way.
  /// [expectedProofPurpose]: The proof purpose verified, when known in
  /// advance. The proof must claim exactly it, and a credential or
  /// presentation still accepts only the purposes its kind allows.
  DataIntegrityEcdsaVerifier({
    required super.issuerDid,
    super.getNow,
    super.domain,
    super.challenge,
    super.customDocumentLoader,
    super.didResolver,
    super.verifiesPresentation,
    super.expectedProofPurpose,
  });

  @override
  String get expectedProofType => _dataIntegrityType;

  @override
  String get expectedCryptosuite => _ecdsaCryptosuite;

  @override
  String get contextUrl => _dataIntegrityContext;

  @override
  String get proofValueField => 'proofValue';

  @override
  Future<Uint8List> computeSignatureHash(
    Map<String, dynamic> proof,
    Map<String, dynamic> unsignedCredential,
    Future<RemoteDocument?> Function(Uri url, LoadDocumentOptions? options)
    documentLoader,
  ) async {
    return computeDataIntegrityHash(proof, unsignedCredential, documentLoader);
  }

  @override
  Future<bool> verifySignature(
    String proofValue,
    String issuerDid,
    Uri verificationMethod,
    Uint8List hash,
  ) async {
    final relationship = ProofValidationUtils.signingRelationship;
    final didResolver =
        ProofValidationUtils.signingDidResolver ?? this.didResolver;
    return verifyDataIntegritySignature(
      proofValue,
      issuerDid,
      verificationMethod,
      hash,
      _ecdsaCryptosuite,
      didResolver: didResolver,
      relationship: relationship,
    );
  }
}

/// Verifies Data Integrity Proofs signed with the ecdsa-rdfc-2019 cryptosuite.
///
/// Normalizes and hashes the credential and proof separately, then verifies
/// the combined hash against the provided proof signature using the issuer's DID key.
class DataIntegrityEcdsaRdfcVerifier extends BaseDataIntegrityVerifier {
  /// Constructs a new [DataIntegrityEcdsaRdfcVerifier].
  ///
  /// [issuerDid]: The expected issuer DID.
  /// [getNow]: Optional time supplier (defaults to `DateTime.now`).
  /// [domain]: Expected domains; a proof must hold exactly these, in any order.
  /// [challenge]: Expected challenge; a proof must equal it. Issuing a fresh
  /// one per request and refusing a reused one is the caller's job.
  /// [didResolver]: Optional custom DID resolver for offline/test verification.
  /// [verifiesPresentation]: Whether a presentation is verified. It decides
  /// the accepted proof purposes when [expectedProofPurpose] is null, and
  /// checks the document type either way.
  /// [expectedProofPurpose]: The proof purpose verified, when known in
  /// advance. The proof must claim exactly it, and a credential or
  /// presentation still accepts only the purposes its kind allows.
  DataIntegrityEcdsaRdfcVerifier({
    required super.issuerDid,
    super.getNow,
    super.domain,
    super.challenge,
    super.customDocumentLoader,
    super.didResolver,
    super.verifiesPresentation,
    super.expectedProofPurpose,
  });

  @override
  String get expectedProofType => _dataIntegrityType;

  @override
  String get expectedCryptosuite => _ecdsaCryptosuite;

  @override
  String get contextUrl => _dataIntegrityContext;

  @override
  String get proofValueField => 'proofValue';

  @override
  Future<Uint8List> computeSignatureHash(
    Map<String, dynamic> proof,
    Map<String, dynamic> unsignedCredential,
    Future<RemoteDocument?> Function(Uri url, LoadDocumentOptions? options)
    documentLoader,
  ) async {
    return computeDataIntegrityHash(proof, unsignedCredential, documentLoader);
  }

  @override
  Future<bool> verifySignature(
    String proofValue,
    String issuerDid,
    Uri verificationMethod,
    Uint8List hash,
  ) async {
    final relationship = ProofValidationUtils.signingRelationship;
    final didResolver =
        ProofValidationUtils.signingDidResolver ?? this.didResolver;
    // For ecdsa-rdfc-2019, we need to dynamically determine the signature scheme
    // by examining the verification method since it supports both P-256 and P-384
    final signatureScheme = await _getSignatureSchemeFromDid(
      verificationMethod,
    );

    final signature = ProofValidationUtils.decodeMultibaseProofValue(
      proofValue,
    );

    final verifier = await DidVerifier.create(
      algorithm: signatureScheme,
      kid: verificationMethod.toString(),
      issuerDid: issuerDid,
      didResolver: didResolver,
      relationship: relationship,
    );
    return verifier.verify(hash, signature);
  }

  /// Determines the signature scheme from the verification method.
  Future<SignatureScheme> _getSignatureSchemeFromDid(
    Uri verificationMethod,
  ) async {
    // Resolve the DID to get the verification method
    final resolver = didResolver ?? UniversalDIDResolver.defaultResolver;
    final didDocument = await resolver.resolveDid(issuerDid);

    // Only the key type is read here. The signature check that follows
    // looks the key up again and requires the proof purpose relationship.
    final vm = DidVerifier.findVerificationMethod(
      didDocument,
      issuerDid: issuerDid,
      kid: verificationMethod.toString(),
      relationship: null,
    );

    // Get the JWK and determine the signature scheme
    final jwk = vm.asJwk();
    final jwkMap = jwk.toJson();
    return getEcdsaSignatureScheme(jwkMap);
  }
}

/// Generates Data Integrity Proofs using the ecdsa-jcs-2019 cryptosuite.
///
/// Signs Verifiable Credentials by canonicalizing the credential and the proof using JCS,
/// hashing them, and then signing the combined hash using a [DidSigner].
class DataIntegrityEcdsaJcsGenerator extends BaseJcsGenerator {
  /// Constructs a new [DataIntegrityEcdsaJcsGenerator].
  ///
  /// [signer]: The DID signer responsible for creating the proof signature.
  /// Optional parameters like [proofPurpose], [customDocumentLoader], [expires],
  /// [challenge], [domain], and [proofValueMultiBase] configure the proof metadata.
  DataIntegrityEcdsaJcsGenerator({
    required super.signer,
    super.proofPurpose,
    super.customDocumentLoader,
    super.expires,
    super.challenge,
    super.domain,
    super.proofValueMultiBase,
  });

  @override
  String get cryptosuite => _ecdsaJcsCryptosuite;

  @override
  HashingAlgorithm get hashingAlgorithm =>
      signer.signatureScheme.hashingAlgorithm;

  @override
  void validateSignerCompatibility(DidSigner signer) {
    if (signer.signatureScheme != SignatureScheme.ecdsa_p256_sha256 &&
        signer.signatureScheme != SignatureScheme.ecdsa_p384_sha384) {
      throw SsiException(
        message:
            'Signer algorithm ${signer.signatureScheme} is not compatible with $_ecdsaJcsCryptosuite. Expected P-256 (SHA-256) or P-384 (SHA-384).',
        code: SsiExceptionType.unsupportedSignatureScheme.code,
      );
    }
  }
}

/// Verifies Data Integrity Proofs signed with the ecdsa-jcs-2019 cryptosuite.
///
/// Canonicalizes using JCS and hashes the credential and proof separately, then verifies
/// the combined hash against the provided proof signature using the issuer's DID key.
class DataIntegrityEcdsaJcsVerifier extends BaseJcsVerifier {
  /// Constructs a new [DataIntegrityEcdsaJcsVerifier].
  ///
  /// [verifierDid]: The DID of the issuer whose credential this verifier will validate.
  /// [getNow]: Optional time supplier (defaults to `DateTime.now`).
  /// [domain]: Expected domains; a proof must hold exactly these, in any order.
  /// [challenge]: Expected challenge; a proof must equal it. Issuing a fresh
  /// one per request and refusing a reused one is the caller's job.
  /// [didResolver]: Optional custom DID resolver for offline/test verification.
  /// [verifiesPresentation]: Whether a presentation is verified. It decides
  /// the accepted proof purposes when [expectedProofPurpose] is null, and
  /// checks the document type either way.
  /// [expectedProofPurpose]: The proof purpose verified, when known in
  /// advance. The proof must claim exactly it, and a credential or
  /// presentation still accepts only the purposes its kind allows.
  DataIntegrityEcdsaJcsVerifier({
    required super.verifierDid,
    super.getNow,
    super.domain,
    super.challenge,
    super.customDocumentLoader,
    super.didResolver,
    super.verifiesPresentation,
    super.expectedProofPurpose,
  });

  @override
  String get expectedJcsCryptosuite => _ecdsaJcsCryptosuite;

  @override
  HashingAlgorithm get hashingAlgorithm {
    // For ECDSA JCS, we can't determine the hash algorithm statically
    // since it supports both P-256 (SHA-256) and P-384 (SHA-384).
    // The actual algorithm is determined dynamically in computeSignatureHash.
    throw UnsupportedError(
      'ECDSA JCS requires dynamic hash algorithm determination',
    );
  }

  @override
  Future<Uint8List> computeSignatureHash(
    Map<String, dynamic> proof,
    Map<String, dynamic> unsignedCredential,
    Future<RemoteDocument?> Function(Uri url, LoadDocumentOptions? options)
    documentLoader,
  ) async {
    // For ecdsa-jcs-2019, we need to dynamically determine the signature scheme
    // by examining the verification method since it supports both P-256 and P-384
    final signatureScheme = await _getSignatureSchemeFromVerificationMethod(
      proof,
    );
    return JcsUtils.computeDataIntegrityJcsHash(
      proof,
      unsignedCredential,
      signatureScheme.hashingAlgorithm,
    );
  }

  @override
  Future<SignatureScheme> getSignatureScheme(Uri verificationMethod) async {
    return _getSignatureSchemeFromDid(verificationMethod);
  }

  /// Determines the signature scheme from the verification method.
  Future<SignatureScheme> _getSignatureSchemeFromVerificationMethod(
    Map<String, dynamic> proof,
  ) async {
    final verificationMethodUri = proof['verificationMethod'] as String?;
    if (verificationMethodUri == null) {
      throw SsiException(
        message: 'Missing verificationMethod in proof',
        code: SsiExceptionType.unableToParseVerifiableCredential.code,
      );
    }

    return _getSignatureSchemeFromDid(Uri.parse(verificationMethodUri));
  }

  /// Determines the signature scheme from the verification method.
  Future<SignatureScheme> _getSignatureSchemeFromDid(
    Uri verificationMethod,
  ) async {
    // Resolve the DID to get the verification method
    final resolver = didResolver ?? UniversalDIDResolver.defaultResolver;
    final didDocument = await resolver.resolveDid(issuerDid);

    // Only the key type is read here. The signature check that follows
    // looks the key up again and requires the proof purpose relationship.
    final vm = DidVerifier.findVerificationMethod(
      didDocument,
      issuerDid: issuerDid,
      kid: verificationMethod.toString(),
      relationship: null,
    );

    // Get the JWK and determine the signature scheme
    final jwk = vm.asJwk();
    final jwkMap = jwk.toJson();
    return getEcdsaSignatureScheme(jwkMap);
  }
}
