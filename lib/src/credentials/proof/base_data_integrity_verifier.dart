import 'dart:convert';
import 'dart:typed_data';

import 'package:json_ld_processor/json_ld_processor.dart';

import '../../did/did_manager/verification_relationship.dart';
import '../../did/did_resolver.dart';
import '../../did/did_verifier.dart';
import '../../digest_utils.dart';
import '../../exceptions/json_ld_exception.dart';
import '../../exceptions/ssi_exception.dart';
import '../../exceptions/ssi_exception_type.dart';
import '../../types.dart';
import 'embedded_proof_suite.dart';
import 'proof_purpose.dart';
import 'proof_validation_utils.dart';
import 'remote_context_loader.dart';

/// Base class for Data Integrity proof verifiers.
abstract class BaseDataIntegrityVerifier extends EmbeddedProofSuiteVerifyOptions
    implements EmbeddedProofVerifier {
  /// The DID of the issuer.
  final String issuerDid;

  /// Function to get the current time.
  final DateTime Function() getNow;

  /// The domains this verifier operates in. When given, a proof's `domain`
  /// must hold exactly the same strings, in any order, or it is refused. Null
  /// checks nothing. An empty list refuses every proof, so a domain list
  /// left empty by missing configuration fails closed.
  final List<String>? domain;

  /// The challenge this verifier issued. When given, a proof's `challenge`
  /// must equal it, or it is refused.
  ///
  /// The verifier only compares the two: issuing a fresh challenge for each
  /// request and refusing one already used is the caller's job, and is what
  /// keeps a captured proof from being replayed.
  final String? challenge;

  /// Optional custom DID resolver for offline/test verification.
  final DidResolver? didResolver;

  /// Whether this verifier checks a presentation (`true`) or anything else,
  /// such as a credential or a DID log entry (`false`). When
  /// [expectedProofPurpose] is null, it decides the accepted proof purposes:
  /// a presentation accepts `authentication` or `assertionMethod` keys,
  /// anything else only `assertionMethod` keys. When it is set, a
  /// presentation still accepts only those two. The credential and
  /// presentation suites and the did:webvh checks set it; either way, a
  /// document whose `type` names the other kind is refused.
  ///
  /// **When `null`, the document's own `type` decides**, and the signer
  /// writes that field: a document typed as a presentation is then checked
  /// with the presentation rule, which also accepts `authentication` keys.
  /// Set it whenever the kind of document is known in advance.
  final bool? verifiesPresentation;

  /// The proof purpose the caller verifies, when it knows it in advance:
  /// the proof must claim exactly this purpose and its key must be listed
  /// under the matching relationship. Documents that are neither
  /// credentials nor presentations, such as a request signed for
  /// `authentication` or `capabilityInvocation`, set it. It only narrows
  /// what a credential or presentation accepts: a credential expecting
  /// anything but `assertionMethod`, or a presentation expecting anything
  /// but `authentication` or `assertionMethod`, is refused.
  ///
  /// **When `null`, [verifiesPresentation] decides** the accepted purposes.
  /// `keyAgreement` is never accepted.
  final ProofPurpose? expectedProofPurpose;

  /// Creates a new BaseDataIntegrityVerifier.
  BaseDataIntegrityVerifier({
    required this.issuerDid,
    this.getNow = DateTime.now,
    this.domain,
    this.challenge,
    this.didResolver,
    this.verifiesPresentation,
    this.expectedProofPurpose,
    super.customDocumentLoader,
  });

  /// The expected proof type.
  String get expectedProofType;

  /// The expected cryptographic suite.
  String get expectedCryptosuite;

  /// The context URL for this proof type.
  String get contextUrl;

  /// The field name containing the proof value.
  String get proofValueField;

  /// [getNow], when given, replaces the clock this verifier was created
  /// with.
  @override
  Future<VerificationResult> verify(
    Map<String, dynamic> document, {
    DateTime Function() getNow = _ownClock,
  }) async {
    try {
      final copy = Map.of(document);
      final documentProof = copy.remove('proof');

      final validationResult = _validateProofStructure(documentProof);
      if (!validationResult.isValid) {
        return validationResult;
      }
      // Verification removes the proof value from the proof it works on, so
      // it works on a copy and leaves the caller's map as it was.
      final proof = Map<String, dynamic>.of(
        documentProof as Map<String, dynamic>,
      );

      final purposeCheck = ProofValidationUtils.relationshipForProofPurpose(
        document,
        proof,
        verifiesPresentation: verifiesPresentation,
        expectedProofPurpose: expectedProofPurpose,
      );
      final relationship = purposeCheck.relationship;
      if (relationship == null) return purposeCheck.result;

      final expiryResult = ProofValidationUtils.validateExpiry(
        proof,
        (identical(getNow, _ownClock) ? this.getNow : getNow)(),
      );
      if (!expiryResult.isValid) {
        return expiryResult;
      }

      final domainAndChallengeResult =
          ProofValidationUtils.validateDomainAndChallenge(
            proofDomain: proof['domain'],
            proofChallenge: proof['challenge'],
            domain: domain,
            challenge: challenge,
          );
      if (!domainAndChallengeResult.isValid) return domainAndChallengeResult;

      // Subclasses handle cryptosuite-specific validation
      final cryptosuiteValidationResult = await validateCryptosuite(
        document,
        proof,
      );
      if (!cryptosuiteValidationResult.isValid) {
        return cryptosuiteValidationResult;
      }

      final Uri verificationMethod;
      try {
        verificationMethod = Uri.parse(proof['verificationMethod'] as String);
      } catch (e) {
        return VerificationResult.invalid(
          errors: ['invalid or missing proof.verificationMethod'],
        );
      }

      final vmDid = verificationMethod.toString().split('#').first;
      if (vmDid != issuerDid) {
        return VerificationResult.invalid(
          errors: ['issuer DID does not match proof.verificationMethod DID'],
        );
      }

      final originalProofValue = proof.remove(proofValueField);
      if (originalProofValue == null) {
        return VerificationResult.invalid(errors: ['missing $proofValueField']);
      }
      // The proof comes from the document being verified, so its value may
      // be any JSON type.
      if (originalProofValue is! String) {
        return VerificationResult.invalid(errors: ['invalid $proofValueField']);
      }

      // Prepare proof for verification (subclasses handle cryptosuite-specific preparation)
      final proofForVerification = prepareProofForVerification(proof, document);

      final cacheLoadDocument = _cacheLoadDocument(customDocumentLoader);

      final Uint8List hash;
      try {
        hash = await computeSignatureHash(
          proofForVerification,
          copy,
          cacheLoadDocument,
        );
      } on RemoteContextLoadException catch (e) {
        return VerificationResult.invalid(
          errors: [
            'Failed to load remote context: ${e.failedUri}',
            'Cause: ${e.cause}',
          ],
        );
      } on JsonLdException catch (e) {
        return VerificationResult.invalid(
          errors: [
            'JSON-LD processing failed: ${e.operation}',
            'Details: ${e.message}',
            if (e.cause != null) 'Cause: ${e.cause}',
          ],
        );
      } catch (e) {
        // A suite may look up the signing key to choose its hash, as
        // ecdsa-jcs-2019 does to tell P-256 from P-384. A key the DID
        // document lacks then fails here, before signatureResult runs, and
        // must give the same invalid result it would give there.
        if (e is SsiException && ProofValidationUtils.refusesProof(e)) {
          return VerificationResult.invalid(errors: [e.message]);
        }
        final errorStr = e.toString();
        if (errorStr.contains('loading remote context failed')) {
          return VerificationResult.invalid(
            errors: ['Failed to load remote context', 'Cause: $errorStr'],
          );
        }
        rethrow;
      }

      return await ProofValidationUtils.signatureResult(
        relationship,
        () => verifySignature(
          originalProofValue,
          issuerDid,
          verificationMethod,
          hash,
        ),
        issuerDid: issuerDid,
        verificationMethod: verificationMethod,
        didResolver: didResolver,
      );
    } on JsonLdException catch (e) {
      return VerificationResult.invalid(
        errors: [
          'Verification failed: ${e.message}',
          if (e.operation != null) 'Operation: ${e.operation}',
          if (e.failedUri != null) 'Failed URI: ${e.failedUri}',
          if (e.cause != null) 'Cause: ${e.cause}',
        ],
      );
    }
  }

  /// Computes the signature hash from proof and document.
  Future<Uint8List> computeSignatureHash(
    Map<String, dynamic> proof,
    Map<String, dynamic> unsignedCredential,
    Future<RemoteDocument?> Function(Uri url, LoadDocumentOptions? options)
    documentLoader,
  );

  /// Verifies the signature against the computed hash.
  ///
  /// When called from [verify], the key named by [verificationMethod] must
  /// be listed in the issuer's DID document under the relationship that
  /// matches the proof purpose: the library's implementations read it from
  /// [ProofValidationUtils.signingRelationship]. Called on its own, any
  /// verification method of the document is accepted, as before.
  Future<bool> verifySignature(
    String proofValue,
    String issuerDid,
    Uri verificationMethod,
    Uint8List hash,
  );

  VerificationResult _validateProofStructure(dynamic proof) {
    if (proof == null || proof is! Map<String, dynamic>) {
      return VerificationResult.invalid(errors: ['invalid or missing proof']);
    }

    final typeValidation = ProofValidationUtils.validateProofTypeStructure(
      proof,
      expectedProofType,
    );

    if (!typeValidation.isValid) {
      return typeValidation;
    }

    final cryptosuite = proof['cryptosuite'];
    if (cryptosuite != null && cryptosuite != expectedCryptosuite) {
      return VerificationResult.invalid(
        errors: ['invalid cryptosuite, expected $expectedCryptosuite'],
      );
    }

    return VerificationResult.ok();
  }

  /// Validates cryptosuite-specific requirements.
  ///
  /// Subclasses override this method to implement cryptosuite-specific validation logic.
  /// Base implementation performs no additional validation.
  Future<VerificationResult> validateCryptosuite(
    Map<String, dynamic> document,
    Map<String, dynamic> proof,
  ) async {
    return VerificationResult.ok();
  }

  /// Prepares proof structure for verification according to cryptosuite requirements.
  ///
  /// Subclasses override this method to implement cryptosuite-specific proof preparation.
  /// Base implementation uses standard data integrity context.
  Map<String, dynamic> prepareProofForVerification(
    Map<String, dynamic> proof,
    Map<String, dynamic> document,
  ) {
    final proofCopy = Map<String, dynamic>.from(proof);
    proofCopy['@context'] = contextUrl;
    return proofCopy;
  }
}

/// Computes Data Integrity hash from proof and document.
Future<Uint8List> computeDataIntegrityHash(
  Map<String, dynamic> proof,
  Map<String, dynamic> unsignedCredential,
  Future<RemoteDocument?> Function(Uri url, LoadDocumentOptions? options)
  documentLoader,
) async {
  final normalizedProof = await JsonLdProcessor.normalize(
    proof,
    options: JsonLdOptions(safeMode: true, documentLoader: documentLoader),
  );
  final proofConfigHash = DigestUtils.getDigest(
    utf8.encode(normalizedProof),
    hashingAlgorithm: HashingAlgorithm.sha256,
  );

  final normalizedContent = await JsonLdProcessor.normalize(
    unsignedCredential,
    options: JsonLdOptions(safeMode: true, documentLoader: documentLoader),
  );
  final transformedDocumentHash = DigestUtils.getDigest(
    utf8.encode(normalizedContent),
    hashingAlgorithm: HashingAlgorithm.sha256,
  );

  return Uint8List.fromList(proofConfigHash + transformedDocumentHash);
}

/// Verifies a Data Integrity signature.
Future<bool> verifyDataIntegritySignature(
  String proofValue,
  String issuerDid,
  Uri verificationMethod,
  Uint8List hash,
  String cryptosuite, {
  DidResolver? didResolver,
  VerificationRelationship? relationship,
}) async {
  final signature = ProofValidationUtils.decodeMultibaseProofValue(proofValue);

  final expectedSchemes = cryptosuiteToScheme[cryptosuite];
  if (expectedSchemes == null || expectedSchemes.isEmpty) {
    throw SsiException(
      message:
          'Unknown cryptosuite: $cryptosuite, cannot determine signature scheme.',
      code: SsiExceptionType.unsupportedSignatureScheme.code,
    );
  }

  // For single-scheme cryptosuites, use the only scheme
  // For multi-scheme cryptosuites, this should be handled by specialized verifiers
  final expectedScheme = expectedSchemes.first;

  final verifier = await DidVerifier.create(
    algorithm: expectedScheme,
    kid: verificationMethod.toString(),
    issuerDid: issuerDid,
    didResolver: didResolver,
    relationship: relationship,
  );
  return verifier.verify(hash, signature);
}

/// The default for `verify`'s `getNow`, standing for "not given" so that
/// the verifier's own clock is used. The parameter keeps the non-nullable
/// type that [EmbeddedProofVerifier.verify] declares, so that a subclass
/// overriding `verify` with that signature still compiles.
DateTime _ownClock() => DateTime.now();

/// Document loader function type.
typedef LibDocumentLoader =
    Future<RemoteDocument> Function(Uri url, LoadDocumentOptions? options);

LibDocumentLoader _cacheLoadDocument(DocumentLoader customLoader) =>
    cachedContextLoader(_documentCache, customLoader);

/// Creates a cached document loader.
LibDocumentLoader createCacheDocumentLoader(DocumentLoader customLoader) =>
    _cacheLoadDocument(customLoader);

final _documentCache = <Uri, RemoteDocument>{
  Uri.parse('https://w3id.org/security/data-integrity/v1'): RemoteDocument(
    document: jsonDecode(r'''
{
  "@context": {
    "id": "@id",
    "type": "@type",
    "@protected": true,
    "proof": {
      "@id": "https://w3id.org/security#proof",
      "@type": "@id",
      "@container": "@graph"
    },
    "DataIntegrityProof": {
      "@id": "https://w3id.org/security#DataIntegrityProof",
      "@context": {
        "@protected": true,
        "id": "@id",
        "type": "@type",
        "challenge": "https://w3id.org/security#challenge",
        "created": {
          "@id": "http://purl.org/dc/terms/created",
          "@type": "http://www.w3.org/2001/XMLSchema#dateTime"
        },
        "domain": "https://w3id.org/security#domain",
        "expires": {
          "@id": "https://w3id.org/security#expiration",
          "@type": "http://www.w3.org/2001/XMLSchema#dateTime"
        },
        "nonce": "https://w3id.org/security#nonce",
        "proofPurpose": {
          "@id": "https://w3id.org/security#proofPurpose",
          "@type": "@vocab",
          "@context": {
            "@protected": true,
            "id": "@id",
            "type": "@type",
            "assertionMethod": {
              "@id": "https://w3id.org/security#assertionMethod",
              "@type": "@id",
              "@container": "@set"
            },
            "authentication": {
              "@id": "https://w3id.org/security#authenticationMethod",
              "@type": "@id",
              "@container": "@set"
            },
            "capabilityInvocation": {
              "@id": "https://w3id.org/security#capabilityInvocationMethod",
              "@type": "@id",
              "@container": "@set"
            },
            "capabilityDelegation": {
              "@id": "https://w3id.org/security#capabilityDelegationMethod",
              "@type": "@id",
              "@container": "@set"
            },
            "keyAgreement": {
              "@id": "https://w3id.org/security#keyAgreementMethod",
              "@type": "@id",
              "@container": "@set"
            }
          }
        },
        "cryptosuite": "https://w3id.org/security#cryptosuite",
        "proofValue": {
          "@id": "https://w3id.org/security#proofValue",
          "@type": "https://w3id.org/security#multibase"
        },
        "verificationMethod": {
          "@id": "https://w3id.org/security#verificationMethod",
          "@type": "@id"
        }
      }
    }
  }
}
 '''),
  ),
  Uri.parse('https://w3id.org/security/v2'): RemoteDocument(
    document: jsonDecode(r'''
{
  "@context": [{
    "@version": 1.1
  }, "https://w3id.org/security/v1", {
    "AesKeyWrappingKey2019": "sec:AesKeyWrappingKey2019",
    "DeleteKeyOperation": "sec:DeleteKeyOperation",
    "DeriveSecretOperation": "sec:DeriveSecretOperation",
    "EcdsaSecp256k1Signature2019": "sec:EcdsaSecp256k1Signature2019",
    "EcdsaSecp256r1Signature2019": "sec:EcdsaSecp256r1Signature2019",
    "EcdsaSecp256k1VerificationKey2019": "sec:EcdsaSecp256k1VerificationKey2019",
    "EcdsaSecp256r1VerificationKey2019": "sec:EcdsaSecp256r1VerificationKey2019",
    "Ed25519Signature2018": "sec:Ed25519Signature2018",
    "Ed25519VerificationKey2018": "sec:Ed25519VerificationKey2018",
    "EquihashProof2018": "sec:EquihashProof2018",
    "ExportKeyOperation": "sec:ExportKeyOperation",
    "GenerateKeyOperation": "sec:GenerateKeyOperation",
    "KmsOperation": "sec:KmsOperation",
    "RevokeKeyOperation": "sec:RevokeKeyOperation",
    "RsaSignature2018": "sec:RsaSignature2018",
    "RsaVerificationKey2018": "sec:RsaVerificationKey2018",
    "Sha256HmacKey2019": "sec:Sha256HmacKey2019",
    "SignOperation": "sec:SignOperation",
    "UnwrapKeyOperation": "sec:UnwrapKeyOperation",
    "VerifyOperation": "sec:VerifyOperation",
    "WrapKeyOperation": "sec:WrapKeyOperation",
    "X25519KeyAgreementKey2019": "sec:X25519KeyAgreementKey2019",

    "allowedAction": "sec:allowedAction",
    "assertionMethod": {"@id": "sec:assertionMethod", "@type": "@id", "@container": "@set"},
    "authentication": {"@id": "sec:authenticationMethod", "@type": "@id", "@container": "@set"},
    "capability": {"@id": "sec:capability", "@type": "@id"},
    "capabilityAction": "sec:capabilityAction",
    "capabilityChain": {"@id": "sec:capabilityChain", "@type": "@id", "@container": "@list"},
    "capabilityDelegation": {"@id": "sec:capabilityDelegationMethod", "@type": "@id", "@container": "@set"},
    "capabilityInvocation": {"@id": "sec:capabilityInvocationMethod", "@type": "@id", "@container": "@set"},
    "caveat": {"@id": "sec:caveat", "@type": "@id", "@container": "@set"},
    "challenge": "sec:challenge",
    "ciphertext": "sec:ciphertext",
    "controller": {"@id": "sec:controller", "@type": "@id"},
    "delegator": {"@id": "sec:delegator", "@type": "@id"},
    "equihashParameterK": {"@id": "sec:equihashParameterK", "@type": "xsd:integer"},
    "equihashParameterN": {"@id": "sec:equihashParameterN", "@type": "xsd:integer"},
    "invocationTarget": {"@id": "sec:invocationTarget", "@type": "@id"},
    "invoker": {"@id": "sec:invoker", "@type": "@id"},
    "jws": "sec:jws",
    "keyAgreement": {"@id": "sec:keyAgreementMethod", "@type": "@id", "@container": "@set"},
    "kmsModule": {"@id": "sec:kmsModule"},
    "parentCapability": {"@id": "sec:parentCapability", "@type": "@id"},
    "plaintext": "sec:plaintext",
    "proof": {"@id": "sec:proof", "@type": "@id", "@container": "@graph"},
    "proofPurpose": {"@id": "sec:proofPurpose", "@type": "@vocab"},
    "proofValue": "sec:proofValue",
    "referenceId": "sec:referenceId",
    "unwrappedKey": "sec:unwrappedKey",
    "verificationMethod": {"@id": "sec:verificationMethod", "@type": "@id"},
    "verifyData": "sec:verifyData",
    "wrappedKey": "sec:wrappedKey"
  }]
}
'''),
  ),
  Uri.parse('https://w3id.org/security/data-integrity/v2'): RemoteDocument(
    document: jsonDecode(r'''
{
  "@context": {
    "id": "@id",
    "type": "@type",
    "@protected": true,
    "proof": {
      "@id": "https://w3id.org/security#proof",
      "@type": "@id",
      "@container": "@graph"
    },
    "DataIntegrityProof": {
      "@id": "https://w3id.org/security#DataIntegrityProof",
      "@context": {
        "@protected": true,
        "id": "@id",
        "type": "@type",
        "challenge": "https://w3id.org/security#challenge",
        "created": {
          "@id": "http://purl.org/dc/terms/created",
          "@type": "http://www.w3.org/2001/XMLSchema#dateTime"
        },
        "domain": "https://w3id.org/security#domain",
        "expires": {
          "@id": "https://w3id.org/security#expiration",
          "@type": "http://www.w3.org/2001/XMLSchema#dateTime"
        },
        "nonce": "https://w3id.org/security#nonce",
        "previousProof": {
          "@id": "https://w3id.org/security#previousProof",
          "@type": "@id"
        },
        "proofPurpose": {
          "@id": "https://w3id.org/security#proofPurpose",
          "@type": "@vocab",
          "@context": {
            "@protected": true,
            "id": "@id",
            "type": "@type",
            "assertionMethod": {
              "@id": "https://w3id.org/security#assertionMethod",
              "@type": "@id",
              "@container": "@set"
            },
            "authentication": {
              "@id": "https://w3id.org/security#authenticationMethod",
              "@type": "@id",
              "@container": "@set"
            },
            "capabilityInvocation": {
              "@id": "https://w3id.org/security#capabilityInvocationMethod",
              "@type": "@id",
              "@container": "@set"
            },
            "capabilityDelegation": {
              "@id": "https://w3id.org/security#capabilityDelegationMethod",
              "@type": "@id",
              "@container": "@set"
            },
            "keyAgreement": {
              "@id": "https://w3id.org/security#keyAgreementMethod",
              "@type": "@id",
              "@container": "@set"
            }
          }
        },
        "cryptosuite": {
          "@id": "https://w3id.org/security#cryptosuite",
          "@type": "https://w3id.org/security#cryptosuiteString"
        },
        "proofValue": {
          "@id": "https://w3id.org/security#proofValue",
          "@type": "https://w3id.org/security#multibase"
        },
        "verificationMethod": {
          "@id": "https://w3id.org/security#verificationMethod",
          "@type": "@id"
        }
      }
    }
  }
}
 '''),
  ),
  Uri.parse('https://www.w3.org/2018/credentials/v1'): RemoteDocument(
    document: jsonDecode(r'''
{
  "@context": {
    "@version": 1.1,
    "@protected": true,

    "id": "@id",
    "type": "@type",

    "VerifiableCredential": {
      "@id": "https://www.w3.org/2018/credentials#VerifiableCredential",
      "@context": {
        "@version": 1.1,
        "@protected": true,

        "id": "@id",
        "type": "@type",

        "cred": "https://www.w3.org/2018/credentials#",
        "sec": "https://w3id.org/security#",
        "xsd": "http://www.w3.org/2001/XMLSchema#",

        "credentialSchema": {
          "@id": "cred:credentialSchema",
          "@type": "@id",
          "@context": {
            "@version": 1.1,
            "@protected": true,

            "id": "@id",
            "type": "@type",

            "cred": "https://www.w3.org/2018/credentials#",

            "JsonSchemaValidator2018": "cred:JsonSchemaValidator2018"
          }
        },
        "credentialStatus": {"@id": "cred:credentialStatus", "@type": "@id"},
        "credentialSubject": {"@id": "cred:credentialSubject", "@type": "@id"},
        "evidence": {"@id": "cred:evidence", "@type": "@id"},
        "expirationDate": {"@id": "cred:expirationDate", "@type": "xsd:dateTime"},
        "holder": {"@id": "cred:holder", "@type": "@id"},
        "issued": {"@id": "cred:issued", "@type": "xsd:dateTime"},
        "issuer": {"@id": "cred:issuer", "@type": "@id"},
        "issuanceDate": {"@id": "cred:issuanceDate", "@type": "xsd:dateTime"},
        "proof": {"@id": "sec:proof", "@type": "@id", "@container": "@graph"},
        "refreshService": {
          "@id": "cred:refreshService",
          "@type": "@id",
          "@context": {
            "@version": 1.1,
            "@protected": true,

            "id": "@id",
            "type": "@type",

            "cred": "https://www.w3.org/2018/credentials#",

            "ManualRefreshService2018": "cred:ManualRefreshService2018"
          }
        },
        "termsOfUse": {"@id": "cred:termsOfUse", "@type": "@id"},
        "validFrom": {"@id": "cred:validFrom", "@type": "xsd:dateTime"},
        "validUntil": {"@id": "cred:validUntil", "@type": "xsd:dateTime"}
      }
    },

    "VerifiablePresentation": {
      "@id": "https://www.w3.org/2018/credentials#VerifiablePresentation",
      "@context": {
        "@version": 1.1,
        "@protected": true,

        "id": "@id",
        "type": "@type",

        "cred": "https://www.w3.org/2018/credentials#",
        "sec": "https://w3id.org/security#",

        "holder": {"@id": "cred:holder", "@type": "@id"},
        "proof": {"@id": "sec:proof", "@type": "@id", "@container": "@graph"},
        "verifiableCredential": {"@id": "cred:verifiableCredential", "@type": "@id", "@container": "@graph"}
      }
    },

    "EcdsaSecp256k1Signature2019": {
      "@id": "https://w3id.org/security#EcdsaSecp256k1Signature2019",
      "@context": {
        "@version": 1.1,
        "@protected": true,

        "id": "@id",
        "type": "@type",

        "sec": "https://w3id.org/security#",
        "xsd": "http://www.w3.org/2001/XMLSchema#",

        "challenge": "sec:challenge",
        "created": {"@id": "http://purl.org/dc/terms/created", "@type": "xsd:dateTime"},
        "domain": "sec:domain",
        "expires": {"@id": "sec:expiration", "@type": "xsd:dateTime"},
        "jws": "sec:jws",
        "nonce": "sec:nonce",
        "proofPurpose": {
          "@id": "sec:proofPurpose",
          "@type": "@vocab",
          "@context": {
            "@version": 1.1,
            "@protected": true,

            "id": "@id",
            "type": "@type",

            "sec": "https://w3id.org/security#",

            "assertionMethod": {"@id": "sec:assertionMethod", "@type": "@id", "@container": "@set"},
            "authentication": {"@id": "sec:authenticationMethod", "@type": "@id", "@container": "@set"}
          }
        },
        "proofValue": "sec:proofValue",
        "verificationMethod": {"@id": "sec:verificationMethod", "@type": "@id"}
      }
    },

    "EcdsaSecp256r1Signature2019": {
      "@id": "https://w3id.org/security#EcdsaSecp256r1Signature2019",
      "@context": {
        "@version": 1.1,
        "@protected": true,

        "id": "@id",
        "type": "@type",

        "sec": "https://w3id.org/security#",
        "xsd": "http://www.w3.org/2001/XMLSchema#",

        "challenge": "sec:challenge",
        "created": {"@id": "http://purl.org/dc/terms/created", "@type": "xsd:dateTime"},
        "domain": "sec:domain",
        "expires": {"@id": "sec:expiration", "@type": "xsd:dateTime"},
        "jws": "sec:jws",
        "nonce": "sec:nonce",
        "proofPurpose": {
          "@id": "sec:proofPurpose",
          "@type": "@vocab",
          "@context": {
            "@version": 1.1,
            "@protected": true,

            "id": "@id",
            "type": "@type",

            "sec": "https://w3id.org/security#",

            "assertionMethod": {"@id": "sec:assertionMethod", "@type": "@id", "@container": "@set"},
            "authentication": {"@id": "sec:authenticationMethod", "@type": "@id", "@container": "@set"}
          }
        },
        "proofValue": "sec:proofValue",
        "verificationMethod": {"@id": "sec:verificationMethod", "@type": "@id"}
      }
    },

    "Ed25519Signature2018": {
      "@id": "https://w3id.org/security#Ed25519Signature2018",
      "@context": {
        "@version": 1.1,
        "@protected": true,

        "id": "@id",
        "type": "@type",

        "sec": "https://w3id.org/security#",
        "xsd": "http://www.w3.org/2001/XMLSchema#",

        "challenge": "sec:challenge",
        "created": {"@id": "http://purl.org/dc/terms/created", "@type": "xsd:dateTime"},
        "domain": "sec:domain",
        "expires": {"@id": "sec:expiration", "@type": "xsd:dateTime"},
        "jws": "sec:jws",
        "nonce": "sec:nonce",
        "proofPurpose": {
          "@id": "sec:proofPurpose",
          "@type": "@vocab",
          "@context": {
            "@version": 1.1,
            "@protected": true,

            "id": "@id",
            "type": "@type",

            "sec": "https://w3id.org/security#",

            "assertionMethod": {"@id": "sec:assertionMethod", "@type": "@id", "@container": "@set"},
            "authentication": {"@id": "sec:authenticationMethod", "@type": "@id", "@container": "@set"}
          }
        },
        "proofValue": "sec:proofValue",
        "verificationMethod": {"@id": "sec:verificationMethod", "@type": "@id"}
      }
    },

    "RsaSignature2018": {
      "@id": "https://w3id.org/security#RsaSignature2018",
      "@context": {
        "@version": 1.1,
        "@protected": true,

        "challenge": "sec:challenge",
        "created": {"@id": "http://purl.org/dc/terms/created", "@type": "xsd:dateTime"},
        "domain": "sec:domain",
        "expires": {"@id": "sec:expiration", "@type": "xsd:dateTime"},
        "jws": "sec:jws",
        "nonce": "sec:nonce",
        "proofPurpose": {
          "@id": "sec:proofPurpose",
          "@type": "@vocab",
          "@context": {
            "@version": 1.1,
            "@protected": true,

            "id": "@id",
            "type": "@type",

            "sec": "https://w3id.org/security#",

            "assertionMethod": {"@id": "sec:assertionMethod", "@type": "@id", "@container": "@set"},
            "authentication": {"@id": "sec:authenticationMethod", "@type": "@id", "@container": "@set"}
          }
        },
        "proofValue": "sec:proofValue",
        "verificationMethod": {"@id": "sec:verificationMethod", "@type": "@id"}
      }
    },

    "proof": {"@id": "https://w3id.org/security#proof", "@type": "@id", "@container": "@graph"}
  }
}
'''),
  ),
  Uri.parse('https://www.w3.org/ns/credentials/v2'): RemoteDocument(
    document: jsonDecode(r'''
{
  "@context": {
    "@protected": true,

    "id": "@id",
    "type": "@type",

    "description": "https://schema.org/description",
    "digestMultibase": {
      "@id": "https://w3id.org/security#digestMultibase",
      "@type": "https://w3id.org/security#multibase"
    },
    "digestSRI": {
      "@id": "https://www.w3.org/2018/credentials#digestSRI",
      "@type": "https://www.w3.org/2018/credentials#sriString"
    },
    "mediaType": {
      "@id": "https://schema.org/encodingFormat"
    },
    "name": "https://schema.org/name",

    "VerifiableCredential": {
      "@id": "https://www.w3.org/2018/credentials#VerifiableCredential",
      "@context": {
        "@protected": true,

        "id": "@id",
        "type": "@type",

        "confidenceMethod": {
          "@id": "https://www.w3.org/2018/credentials#confidenceMethod",
          "@type": "@id"
        },
        "credentialSchema": {
          "@id": "https://www.w3.org/2018/credentials#credentialSchema",
          "@type": "@id"
        },
        "credentialStatus": {
          "@id": "https://www.w3.org/2018/credentials#credentialStatus",
          "@type": "@id"
        },
        "credentialSubject": {
          "@id": "https://www.w3.org/2018/credentials#credentialSubject",
          "@type": "@id"
        },
        "description": "https://schema.org/description",
        "evidence": {
          "@id": "https://www.w3.org/2018/credentials#evidence",
          "@type": "@id"
        },
        "issuer": {
          "@id": "https://www.w3.org/2018/credentials#issuer",
          "@type": "@id"
        },
        "name": "https://schema.org/name",
        "proof": {
          "@id": "https://w3id.org/security#proof",
          "@type": "@id",
          "@container": "@graph"
        },
        "refreshService": {
          "@id": "https://www.w3.org/2018/credentials#refreshService",
          "@type": "@id"
        },
        "relatedResource": {
          "@id": "https://www.w3.org/2018/credentials#relatedResource",
          "@type": "@id"
        },
        "renderMethod": {
          "@id": "https://www.w3.org/2018/credentials#renderMethod",
          "@type": "@id"
        },
        "termsOfUse": {
          "@id": "https://www.w3.org/2018/credentials#termsOfUse",
          "@type": "@id"
        },
        "validFrom": {
          "@id": "https://www.w3.org/2018/credentials#validFrom",
          "@type": "http://www.w3.org/2001/XMLSchema#dateTime"
        },
        "validUntil": {
          "@id": "https://www.w3.org/2018/credentials#validUntil",
          "@type": "http://www.w3.org/2001/XMLSchema#dateTime"
        }
      }
    },

    "EnvelopedVerifiableCredential":
      "https://www.w3.org/2018/credentials#EnvelopedVerifiableCredential",

    "VerifiablePresentation": {
      "@id": "https://www.w3.org/2018/credentials#VerifiablePresentation",
      "@context": {
        "@protected": true,

        "id": "@id",
        "type": "@type",

        "holder": {
          "@id": "https://www.w3.org/2018/credentials#holder",
          "@type": "@id"
        },
        "proof": {
          "@id": "https://w3id.org/security#proof",
          "@type": "@id",
          "@container": "@graph"
        },
        "termsOfUse": {
          "@id": "https://www.w3.org/2018/credentials#termsOfUse",
          "@type": "@id"
        },
        "verifiableCredential": {
          "@id": "https://www.w3.org/2018/credentials#verifiableCredential",
          "@type": "@id",
          "@container": "@graph",
          "@context": null
        }
      }
    },

    "EnvelopedVerifiablePresentation":
      "https://www.w3.org/2018/credentials#EnvelopedVerifiablePresentation",

    "JsonSchemaCredential":
      "https://www.w3.org/2018/credentials#JsonSchemaCredential",

    "JsonSchema": {
      "@id": "https://www.w3.org/2018/credentials#JsonSchema",
      "@context": {
        "@protected": true,

        "id": "@id",
        "type": "@type",

        "jsonSchema": {
          "@id": "https://www.w3.org/2018/credentials#jsonSchema",
          "@type": "@json"
        }
      }
    },

    "BitstringStatusListCredential":
      "https://www.w3.org/ns/credentials/status#BitstringStatusListCredential",

    "BitstringStatusList": {
      "@id": "https://www.w3.org/ns/credentials/status#BitstringStatusList",
      "@context": {
        "@protected": true,

        "id": "@id",
        "type": "@type",

        "encodedList": {
          "@id": "https://www.w3.org/ns/credentials/status#encodedList",
          "@type": "https://w3id.org/security#multibase"
        },
        "statusPurpose":
          "https://www.w3.org/ns/credentials/status#statusPurpose",
        "ttl": "https://www.w3.org/ns/credentials/status#ttl"
      }
    },

    "BitstringStatusListEntry": {
      "@id":
        "https://www.w3.org/ns/credentials/status#BitstringStatusListEntry",
      "@context": {
        "@protected": true,

        "id": "@id",
        "type": "@type",

        "statusListCredential": {
          "@id":
            "https://www.w3.org/ns/credentials/status#statusListCredential",
          "@type": "@id"
        },
        "statusListIndex":
          "https://www.w3.org/ns/credentials/status#statusListIndex",
        "statusPurpose":
          "https://www.w3.org/ns/credentials/status#statusPurpose",
        "statusMessage": {
          "@id": "https://www.w3.org/ns/credentials/status#statusMessage",
          "@context": {
            "@protected": true,

            "id": "@id",
            "type": "@type",

            "message": "https://www.w3.org/ns/credentials/status#message",
            "status": "https://www.w3.org/ns/credentials/status#status"
          }
        },
        "statusReference": {
          "@id": "https://www.w3.org/ns/credentials/status#statusReference",
          "@type": "@id"
        },
        "statusSize": {
          "@id": "https://www.w3.org/ns/credentials/status#statusSize",
          "@type": "https://www.w3.org/2001/XMLSchema#integer"
        }
      }
    },

    "DataIntegrityProof": {
      "@id": "https://w3id.org/security#DataIntegrityProof",
      "@context": {
        "@protected": true,

        "id": "@id",
        "type": "@type",

        "challenge": "https://w3id.org/security#challenge",
        "created": {
          "@id": "http://purl.org/dc/terms/created",
          "@type": "http://www.w3.org/2001/XMLSchema#dateTime"
        },
        "cryptosuite": {
          "@id": "https://w3id.org/security#cryptosuite",
          "@type": "https://w3id.org/security#cryptosuiteString"
        },
        "domain": "https://w3id.org/security#domain",
        "expires": {
          "@id": "https://w3id.org/security#expiration",
          "@type": "http://www.w3.org/2001/XMLSchema#dateTime"
        },
        "nonce": "https://w3id.org/security#nonce",
        "previousProof": {
          "@id": "https://w3id.org/security#previousProof",
          "@type": "@id"
        },
        "proofPurpose": {
          "@id": "https://w3id.org/security#proofPurpose",
          "@type": "@vocab",
          "@context": {
            "@protected": true,

            "id": "@id",
            "type": "@type",

            "assertionMethod": {
              "@id": "https://w3id.org/security#assertionMethod",
              "@type": "@id",
              "@container": "@set"
            },
            "authentication": {
              "@id": "https://w3id.org/security#authenticationMethod",
              "@type": "@id",
              "@container": "@set"
            },
            "capabilityDelegation": {
              "@id": "https://w3id.org/security#capabilityDelegationMethod",
              "@type": "@id",
              "@container": "@set"
            },
            "capabilityInvocation": {
              "@id": "https://w3id.org/security#capabilityInvocationMethod",
              "@type": "@id",
              "@container": "@set"
            },
            "keyAgreement": {
              "@id": "https://w3id.org/security#keyAgreementMethod",
              "@type": "@id",
              "@container": "@set"
            }
          }
        },
        "proofValue": {
          "@id": "https://w3id.org/security#proofValue",
          "@type": "https://w3id.org/security#multibase"
        },
        "verificationMethod": {
          "@id": "https://w3id.org/security#verificationMethod",
          "@type": "@id"
        }
      }
    },

    "...": {
      "@id": "https://www.iana.org/assignments/jwt#..."
    },
    "_sd": {
      "@id": "https://www.iana.org/assignments/jwt#_sd",
      "@type": "@json"
    },
    "_sd_alg": {
      "@id": "https://www.iana.org/assignments/jwt#_sd_alg"
    },
    "aud": {
      "@id": "https://www.iana.org/assignments/jwt#aud",
      "@type": "@id"
    },
    "cnf": {
      "@id": "https://www.iana.org/assignments/jwt#cnf",
      "@context": {
        "@protected": true,

        "kid": {
          "@id": "https://www.iana.org/assignments/jwt#kid",
          "@type": "@id"
        },
        "jwk": {
          "@id": "https://www.iana.org/assignments/jwt#jwk",
          "@type": "@json"
        }
      }
    },
    "exp": {
      "@id": "https://www.iana.org/assignments/jwt#exp",
      "@type": "https://www.w3.org/2001/XMLSchema#nonNegativeInteger"
    },
    "iat": {
      "@id": "https://www.iana.org/assignments/jwt#iat",
      "@type": "https://www.w3.org/2001/XMLSchema#nonNegativeInteger"
    },
    "iss": {
      "@id": "https://www.iana.org/assignments/jose#iss",
      "@type": "@id"
    },
    "jku": {
      "@id": "https://www.iana.org/assignments/jose#jku",
      "@type": "@id"
    },
    "kid": {
      "@id": "https://www.iana.org/assignments/jose#kid",
      "@type": "@id"
    },
    "nbf": {
      "@id": "https://www.iana.org/assignments/jwt#nbf",
      "@type": "https://www.w3.org/2001/XMLSchema#nonNegativeInteger"
    },
    "sub": {
      "@id": "https://www.iana.org/assignments/jose#sub",
      "@type": "@id"
    },
    "x5u": {
      "@id": "https://www.iana.org/assignments/jose#x5u",
      "@type": "@id"
    }
  }
}
'''),
  ),
};
