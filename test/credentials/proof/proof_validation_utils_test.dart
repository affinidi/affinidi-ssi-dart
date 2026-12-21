import 'package:ssi/src/credentials/proof/invalid_proof_exception.dart';
import 'package:ssi/src/credentials/proof/proof_validation_utils.dart';
import 'package:ssi/src/did/did_document/did_document.dart';
import 'package:ssi/src/did/did_manager/verification_relationship.dart';
import 'package:ssi/src/did/did_resolver.dart';
import 'package:ssi/src/exceptions/ssi_exception.dart';
import 'package:ssi/src/exceptions/ssi_exception_type.dart';
import 'package:ssi/src/types.dart';
import 'package:test/test.dart';

class _ThrowingResolver implements DidResolver {
  _ThrowingResolver(this.error);

  final SsiException error;

  @override
  Future<DidDocument> resolveDid(String did) async => throw error;
}

void main() {
  group('ProofValidationUtils', () {
    group('validateProofType', () {
      test('should pass for valid non-empty string', () {
        final result = ProofValidationUtils.validateProofType(
          'DataIntegrityProof',
        );

        expect(result.isValid, true);
        expect(result.errors, isEmpty);
      });

      test('should fail for null proof type', () {
        final result = ProofValidationUtils.validateProofType(null);

        expect(result.isValid, false);
        expect(
          result.errors,
          contains('proof type is required and cannot be empty'),
        );
      });

      test('should fail for empty string proof type', () {
        final result = ProofValidationUtils.validateProofType('');

        expect(result.isValid, false);
        expect(
          result.errors,
          contains('proof type is required and cannot be empty'),
        );
      });

      test('should pass for whitespace string (not empty)', () {
        final result = ProofValidationUtils.validateProofType(' ');

        expect(result.isValid, true);
        expect(result.errors, isEmpty);
      });

      test('should pass for non-string types (validated elsewhere)', () {
        // The function allows non-string types - they fail the isEmpty check
        final result = ProofValidationUtils.validateProofType(123);

        expect(result.isValid, true);
      });
    });

    group('validateProofTypeMatch', () {
      test('should pass when types match exactly', () {
        final result = ProofValidationUtils.validateProofTypeMatch(
          'DataIntegrityProof',
          'DataIntegrityProof',
        );

        expect(result.isValid, true);
        expect(result.errors, isEmpty);
      });

      test('should fail when types do not match', () {
        final result = ProofValidationUtils.validateProofTypeMatch(
          'EcdsaSecp256k1Signature2019',
          'DataIntegrityProof',
        );

        expect(result.isValid, false);
        expect(
          result.errors,
          contains('invalid proof type, expected DataIntegrityProof'),
        );
      });

      test('should fail when actual is null', () {
        final result = ProofValidationUtils.validateProofTypeMatch(
          null,
          'DataIntegrityProof',
        );

        expect(result.isValid, false);
        expect(
          result.errors,
          contains('invalid proof type, expected DataIntegrityProof'),
        );
      });

      test('should be case-sensitive', () {
        final result = ProofValidationUtils.validateProofTypeMatch(
          'dataIntegrityProof', // lowercase
          'DataIntegrityProof',
        );

        expect(result.isValid, false);
      });
    });

    group('validateProofTypeStructure', () {
      test('should pass for valid proof with correct type', () {
        final proof = {
          'type': 'DataIntegrityProof',
          'cryptosuite': 'ecdsa-rdfc-2019',
          'proofValue': 'z123',
        };

        final result = ProofValidationUtils.validateProofTypeStructure(
          proof,
          'DataIntegrityProof',
        );

        expect(result.isValid, true);
        expect(result.errors, isEmpty);
      });

      test('should fail when proof type is missing', () {
        final proof = {'cryptosuite': 'ecdsa-rdfc-2019', 'proofValue': 'z123'};

        final result = ProofValidationUtils.validateProofTypeStructure(
          proof,
          'DataIntegrityProof',
        );

        expect(result.isValid, false);
        expect(
          result.errors,
          contains('proof type is required and cannot be empty'),
        );
      });

      test('should fail when proof type is empty', () {
        final proof = {
          'type': '',
          'cryptosuite': 'ecdsa-rdfc-2019',
          'proofValue': 'z123',
        };

        final result = ProofValidationUtils.validateProofTypeStructure(
          proof,
          'DataIntegrityProof',
        );

        expect(result.isValid, false);
        expect(
          result.errors,
          contains('proof type is required and cannot be empty'),
        );
      });

      test('should fail when proof type does not match expected', () {
        final proof = {'type': 'EcdsaSecp256k1Signature2019', 'jws': 'ey...'};

        final result = ProofValidationUtils.validateProofTypeStructure(
          proof,
          'DataIntegrityProof',
        );

        expect(result.isValid, false);
        expect(
          result.errors,
          contains('invalid proof type, expected DataIntegrityProof'),
        );
      });

      test('should validate multiple proof types correctly', () {
        final proofs = [
          {
            'type': 'DataIntegrityProof',
            'expected': 'DataIntegrityProof',
            'shouldPass': true,
          },
          {
            'type': 'EcdsaSecp256k1Signature2019',
            'expected': 'EcdsaSecp256k1Signature2019',
            'shouldPass': true,
          },
          {
            'type': 'Ed25519Signature2020',
            'expected': 'Ed25519Signature2020',
            'shouldPass': true,
          },
          {'type': '', 'expected': 'DataIntegrityProof', 'shouldPass': false},
          {
            'type': 'WrongType',
            'expected': 'DataIntegrityProof',
            'shouldPass': false,
          },
        ];

        for (final testCase in proofs) {
          final proof = {'type': testCase['type']};
          final result = ProofValidationUtils.validateProofTypeStructure(
            proof,
            testCase['expected'] as String,
          );

          expect(
            result.isValid,
            testCase['shouldPass'],
            reason:
                'Failed for type: ${testCase['type']}, expected: ${testCase['expected']}',
          );
        }
      });
    });

    group('relationshipForProofPurpose', () {
      Map<String, dynamic> proofWith(String purpose) => {
        'type': 'DataIntegrityProof',
        'proofPurpose': purpose,
      };
      const credential = {
        'type': ['VerifiableCredential'],
      };
      const presentation = {
        'type': ['VerifiablePresentation'],
      };

      for (final (
            description,
            document,
            purpose,
            verifiesPresentation,
            expected,
          )
          in <
            (
              String,
              Map<String, dynamic>,
              String,
              bool?,
              VerificationRelationship?,
            )
          >[
            (
              'credential, assertionMethod',
              credential,
              'assertionMethod',
              false,
              VerificationRelationship.assertionMethod,
            ),
            (
              'credential, authentication',
              credential,
              'authentication',
              false,
              null,
            ),
            (
              'presentation, authentication',
              presentation,
              'authentication',
              true,
              VerificationRelationship.authentication,
            ),
            (
              'presentation, assertionMethod',
              presentation,
              'assertionMethod',
              true,
              VerificationRelationship.assertionMethod,
            ),
            (
              'presentation, keyAgreement',
              presentation,
              'keyAgreement',
              true,
              null,
            ),
            (
              'credential checked as a presentation',
              credential,
              'authentication',
              true,
              null,
            ),
            (
              'presentation checked as a credential',
              presentation,
              'assertionMethod',
              false,
              null,
            ),
            (
              'type naming both kinds',
              {
                'type': ['VerifiableCredential', 'VerifiablePresentation'],
              },
              'authentication',
              true,
              null,
            ),
            (
              'no kind given, presentation type',
              presentation,
              'authentication',
              null,
              VerificationRelationship.authentication,
            ),
            (
              'no kind given, credential type',
              credential,
              'authentication',
              null,
              null,
            ),
            (
              'untyped document checked as a credential',
              const <String, dynamic>{},
              'assertionMethod',
              false,
              VerificationRelationship.assertionMethod,
            ),
            (
              'untyped document claiming authentication',
              const <String, dynamic>{},
              'authentication',
              false,
              null,
            ),
          ]) {
        test(description, () {
          final check = ProofValidationUtils.relationshipForProofPurpose(
            document,
            proofWith(purpose),
            verifiesPresentation: verifiesPresentation,
          );

          expect(check.relationship, expected);
          expect(check.result.isValid, expected != null);
        });
      }

      test('names the accepted purposes when refusing', () {
        final check = ProofValidationUtils.relationshipForProofPurpose(
          presentation,
          proofWith('keyAgreement'),
          verifiesPresentation: true,
        );

        expect(
          check.result.errors,
          contains(
            'invalid proof purpose, expected authentication or assertionMethod',
          ),
        );
      });
    });

    group('decodeMultibaseProofValue', () {
      test('decodes a base58btc value', () {
        expect(
          ProofValidationUtils.decodeMultibaseProofValue('z2'),
          equals([1]),
        );
      });

      for (final value in ['', 'abc', 'z!!!', 'u!!!', 'z€']) {
        test('refuses "$value" as invalid encoding', () {
          expect(
            () => ProofValidationUtils.decodeMultibaseProofValue(value),
            throwsA(
              isA<InvalidProofException>().having(
                (e) => e.code,
                'code',
                SsiExceptionType.invalidEncoding.code,
              ),
            ),
          );
        });
      }
    });

    group('validateExpiry', () {
      final now = DateTime.utc(2030, 1, 1);

      VerificationResult check(Object? expires) =>
          ProofValidationUtils.validateExpiry({'expires': expires}, now);

      test('accepts a proof without expires', () {
        expect(ProofValidationUtils.validateExpiry({}, now).isValid, isTrue);
      });

      test('accepts an ISO 8601 string in the future', () {
        expect(check('2099-01-01T00:00:00Z').isValid, isTrue);
      });

      test('accepts a DateTime in the future', () {
        expect(check(DateTime.utc(2099)).isValid, isTrue);
      });

      test('refuses an ISO 8601 string in the past', () {
        expect(check('2000-01-01T00:00:00Z').errors, ['proof has expired']);
      });

      test('refuses a DateTime in the past', () {
        expect(check(DateTime.utc(2000)).errors, ['proof has expired']);
      });

      test('refuses a string that is not a date', () {
        expect(check('tomorrow').errors, ['invalid expires format']);
      });

      for (final value in <Object>[5, true, <String>[], <String, Object>{}]) {
        test('refuses expires of type ${value.runtimeType}', () {
          expect(check(value).errors, ['invalid expires type']);
        });
      }
    });

    group('signatureResult', () {
      Future<VerificationResult> run(Future<bool> Function() verify) =>
          ProofValidationUtils.signatureResult(
            null,
            verify,
            issuerDid: 'did:example:issuer',
            verificationMethod: Uri.parse('did:example:issuer#key-1'),
          );

      test('is valid for a good signature', () async {
        final result = await run(() async => true);
        expect(result.isValid, isTrue);
      });

      test('is invalid for a bad signature', () async {
        final result = await run(() async => false);
        expect(result.errors, ['signature invalid']);
      });

      test(
        'is invalid for a key the DID document does not authorise',
        () async {
          final result = await run(
            () async => throw SsiException(
              message: 'not authorized for assertionMethod',
              code: SsiExceptionType.invalidDidDocument.code,
            ),
          );
          expect(result.errors, ['not authorized for assertionMethod']);
        },
      );

      test('is invalid for a proof value that cannot be decoded', () async {
        final result = await run(
          () async => throw InvalidProofException(
            message: 'proof value is not valid multibase',
            code: SsiExceptionType.invalidEncoding.code,
          ),
        );
        expect(result.errors, ['proof value is not valid multibase']);
      });

      test(
        'is invalid for a proof value that does not fit the proof',
        () async {
          final result = await run(
            () async => throw InvalidProofException(
              message: 'kid mismatch',
              code: SsiExceptionType.failedIntegrityVerification.code,
            ),
          );
          expect(result.errors, ['kid mismatch']);
        },
      );

      for (final type in [
        SsiExceptionType.invalidEncoding,
        SsiExceptionType.failedIntegrityVerification,
      ]) {
        test('rethrows ${type.code} from verifySignature', () async {
          await expectLater(
            run(
              () async => throw SsiException(
                message: 'garbled upstream response',
                code: type.code,
              ),
            ),
            throwsA(
              isA<SsiException>().having((e) => e.code, 'code', type.code),
            ),
          );
        });

        test(
          'rethrows ${type.code} from the DID resolver it checks the key with',
          () async {
            await expectLater(
              ProofValidationUtils.signatureResult(
                VerificationRelationship.assertionMethod,
                () async => true,
                issuerDid: 'did:example:issuer',
                verificationMethod: Uri.parse('did:example:issuer#key-1'),
                didResolver: _ThrowingResolver(
                  SsiException(
                    message: 'garbled upstream response',
                    code: type.code,
                  ),
                ),
              ),
              throwsA(
                isA<SsiException>().having((e) => e.code, 'code', type.code),
              ),
            );
          },
        );
      }

      test('rethrows other failures such as DID resolution', () async {
        await expectLater(
          run(
            () async => throw SsiException(
              message: 'Timed out fetching the DID document',
              code: SsiExceptionType.unableToResolveDid.code,
            ),
          ),
          throwsA(isA<SsiException>()),
        );
      });
    });

    group('Integration with VerificationResult', () {
      test('should return proper VerificationResult structure', () {
        final result = ProofValidationUtils.validateProofType(null);

        expect(result, isA<VerificationResult>());
        expect(result.isValid, isFalse);
        expect(result.errors, isA<List<String>>());
        expect(result.errors.isNotEmpty, true);
        expect(result.warnings, isEmpty);
      });

      test('should chain validations correctly', () {
        final proof = {'type': 'DataIntegrityProof'};

        // First validate the structure
        var result = ProofValidationUtils.validateProofTypeStructure(
          proof,
          'DataIntegrityProof',
        );
        expect(result.isValid, true);

        // If structure is valid, can proceed with other validations
        if (result.isValid) {
          // Simulate additional validation
          result = VerificationResult.ok();
        }

        expect(result.isValid, true);
      });
    });
  });
}
