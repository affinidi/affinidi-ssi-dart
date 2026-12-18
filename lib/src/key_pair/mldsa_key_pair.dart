import 'dart:typed_data';

import 'package:cryptography/cryptography.dart' as crypto;
import 'package:pqcrypto/pqcrypto.dart';

import '../exceptions/ssi_exception.dart';
import '../exceptions/ssi_exception_type.dart';
import '../types.dart';
import '../utility.dart';
import 'key_pair.dart';
import 'public_key.dart';

/// Minimum accepted seed length in bytes (256 bits) for ML-DSA key derivation.
///
/// A shorter seed cannot provide the full security strength expected of the
/// derived key, so it is rejected rather than silently stretched.
const int _mlDsaMinSeedBytes = 32;

/// Describes one ML-DSA parameter set (FIPS 204): its sizes, the [KeyType] and
/// [SignatureScheme] it maps to, and the frozen key-derivation labels.
class MlDsaParameterSet {
  /// Parameter set name, equal to the JOSE `alg`, for example `ML-DSA-65`.
  final String name;

  /// The `pqcrypto` parameters.
  final DilithiumParams params;

  /// The key type of keys in this parameter set.
  final KeyType keyType;

  /// The signature scheme of signatures in this parameter set.
  final SignatureScheme scheme;

  /// Public key length in bytes (FIPS 204 Table 2).
  final int publicKeyBytes;

  /// Secret key length in bytes (FIPS 204 Table 2).
  final int secretKeyBytes;

  /// Signature length in bytes (FIPS 204 Table 2).
  final int signatureBytes;

  /// HKDF salt for [MlDsaKeyPair] seed derivation. **Frozen**: changing it
  /// changes the keys derived from a given seed.
  final String hkdfSalt;

  /// HKDF info for seed derivation. **Frozen**, see [hkdfSalt].
  final String hkdfInfo;

  const MlDsaParameterSet._({
    required this.name,
    required this.params,
    required this.keyType,
    required this.scheme,
    required this.publicKeyBytes,
    required this.secretKeyBytes,
    required this.signatureBytes,
    required this.hkdfSalt,
    required this.hkdfInfo,
  });

  /// Size of the persisted `[sk || pk]` key blob.
  int get keyBlobBytes => secretKeyBytes + publicKeyBytes;

  /// ML-DSA-44 (NIST security category 2).
  static const level44 = MlDsaParameterSet._(
    name: 'ML-DSA-44',
    params: DilithiumParams.mlDsa44,
    keyType: KeyType.mldsa44,
    scheme: SignatureScheme.mldsa44,
    publicKeyBytes: 1312,
    secretKeyBytes: 2560,
    signatureBytes: 2420,
    hkdfSalt: 'ssi-mldsa44',
    hkdfInfo: 'ML-DSA-44 keygen v1',
  );

  /// ML-DSA-65 (NIST security category 3).
  static const level65 = MlDsaParameterSet._(
    name: 'ML-DSA-65',
    params: DilithiumParams.mlDsa65,
    keyType: KeyType.mldsa65,
    scheme: SignatureScheme.mldsa65,
    publicKeyBytes: 1952,
    secretKeyBytes: 4032,
    signatureBytes: 3309,
    hkdfSalt: 'ssi-mldsa65',
    hkdfInfo: 'ML-DSA-65 keygen v1',
  );

  /// ML-DSA-87 (NIST security category 5).
  static const level87 = MlDsaParameterSet._(
    name: 'ML-DSA-87',
    params: DilithiumParams.mlDsa87,
    keyType: KeyType.mldsa87,
    scheme: SignatureScheme.mldsa87,
    publicKeyBytes: 2592,
    secretKeyBytes: 4896,
    signatureBytes: 4627,
    hkdfSalt: 'ssi-mldsa87',
    hkdfInfo: 'ML-DSA-87 keygen v1',
  );

  /// All supported ML-DSA parameter sets.
  static const all = [level44, level65, level87];

  /// The parameter set for [keyType], or `null` if it is not an ML-DSA type.
  static MlDsaParameterSet? forKeyType(KeyType keyType) {
    for (final set in all) {
      if (set.keyType == keyType) return set;
    }
    return null;
  }

  /// The parameter set for a JOSE `alg` such as `ML-DSA-65`, or `null`.
  static MlDsaParameterSet? forAlg(String? alg) {
    for (final set in all) {
      if (set.name == alg) return set;
    }
    return null;
  }

  /// The parameter set for [scheme], or `null` if it is not an ML-DSA scheme.
  static MlDsaParameterSet? forScheme(SignatureScheme scheme) {
    for (final set in all) {
      if (set.scheme == scheme) return set;
    }
    return null;
  }
}

/// Verifies an ML-DSA [signature] over [data] with a raw [publicKeyBytes] for
/// the given [parameterSet].
///
/// Returns `false`, never throws, when the key or signature has the wrong
/// length or the signature does not verify. [data] is signed directly (no
/// pre-hash), matching [MlDsaKeyPair.internalSign].
bool verifyMlDsaSignature(
  MlDsaParameterSet parameterSet,
  Uint8List publicKeyBytes,
  Uint8List data,
  Uint8List signature,
) {
  if (publicKeyBytes.length != parameterSet.publicKeyBytes ||
      signature.length != parameterSet.signatureBytes) {
    return false;
  }
  try {
    return MlDsa.verify(publicKeyBytes, data, signature, parameterSet.params);
  } catch (_) {
    return false;
  }
}

/// A [KeyPair] for one ML-DSA (FIPS 204) post-quantum signature parameter set.
///
/// **Sign/verify only.** ML-DSA is a signature algorithm and does not support
/// encryption, decryption or key agreement.
///
/// Use `MlDsa44KeyPair`, `MlDsa65KeyPair` or `MlDsa87KeyPair`.
///
/// **Seed security:** `deriveFromSeed` derives the key deterministically with
/// HKDF-SHA256. Use a **new, independent** seed (at least 32 bytes from a
/// CSPRNG); do not reuse classical wallet seed material, since that couples
/// classical and PQ key compromise.
abstract class MlDsaKeyPair extends KeyPair {
  /// The parameter set of this key pair.
  final MlDsaParameterSet parameterSet;

  final Uint8List _secretKey;
  final Uint8List _publicKey;

  @override
  final String id;

  /// Creates a key pair from raw [secretKey] and [publicKey] bytes.
  MlDsaKeyPair.raw(
    this.parameterSet,
    Uint8List secretKey,
    Uint8List publicKey,
    this.id,
  ) : _secretKey = Uint8List.fromList(secretKey),
      _publicKey = Uint8List.fromList(publicKey);

  /// Generates a fresh key pair; returns it with its `[sk || pk]` blob.
  static (Uint8List secretKey, Uint8List publicKey, Uint8List keyBlob)
  generateRaw(MlDsaParameterSet set) {
    final (pk, sk) = MlDsa.generateKeyPair(set.params);
    return (Uint8List.fromList(sk), Uint8List.fromList(pk), _blob(set, sk, pk));
  }

  /// Splits a persisted `[sk || pk]` blob.
  static (Uint8List secretKey, Uint8List publicKey) splitBlob(
    MlDsaParameterSet set,
    Uint8List keyBlob,
  ) {
    if (keyBlob.length != set.keyBlobBytes) {
      throw SsiException(
        message:
            'Invalid ${set.name} key blob length: expected ${set.keyBlobBytes} '
            'bytes (sk||pk), got ${keyBlob.length}',
        code: SsiExceptionType.keyPairMissingPrivateKey.code,
      );
    }
    return (
      keyBlob.sublist(0, set.secretKeyBytes),
      keyBlob.sublist(set.secretKeyBytes),
    );
  }

  /// Derives key material from [seed] with HKDF-SHA256; returns the raw keys
  /// and the `[sk || pk]` blob.
  ///
  /// Throws [ArgumentError] if [seed] is shorter than 32 bytes or all zeros.
  static Future<(Uint8List, Uint8List, Uint8List)> deriveFromSeed(
    MlDsaParameterSet set,
    Uint8List seed,
  ) async {
    if (seed.length < _mlDsaMinSeedBytes) {
      throw ArgumentError.value(
        seed.length,
        'seed',
        '${set.name} seed must be at least $_mlDsaMinSeedBytes bytes '
            '(≥256 bits of entropy)',
      );
    }
    if (seed.every((b) => b == 0)) {
      throw ArgumentError.value(
        seed,
        'seed',
        '${set.name} seed must not be all-zero bytes',
      );
    }
    final algorithm = crypto.Hkdf(hmac: crypto.Hmac.sha256(), outputLength: 32);
    final derived = await algorithm.deriveKey(
      secretKey: crypto.SecretKey(seed),
      nonce: set.hkdfSalt.codeUnits,
      info: set.hkdfInfo.codeUnits,
    );
    final xi = Uint8List.fromList(await derived.extractBytes());
    final (pk, sk) = MlDsa.generateKeyPairSeeded(set.params, xi);
    return (Uint8List.fromList(sk), Uint8List.fromList(pk), _blob(set, sk, pk));
  }

  static Uint8List _blob(MlDsaParameterSet set, Uint8List sk, Uint8List pk) =>
      Uint8List(set.keyBlobBytes)
        ..setRange(0, set.secretKeyBytes, sk)
        ..setRange(set.secretKeyBytes, set.keyBlobBytes, pk);

  @override
  PublicKey get publicKey => PublicKey(id, _publicKey, parameterSet.keyType);

  @override
  List<SignatureScheme> get supportedSignatureSchemes => [parameterSet.scheme];

  @override
  SignatureScheme get defaultSignatureScheme => parameterSet.scheme;

  @override
  Future<Uint8List> internalSign(
    Uint8List data,
    SignatureScheme signatureScheme,
  ) async {
    // Hedged external ML-DSA signing (rnd drawn from Random.secure).
    // Do NOT pre-hash: ML-DSA signs the raw message bytes directly.
    return MlDsa.sign(_secretKey, data, parameterSet.params);
  }

  @override
  Future<bool> internalVerify(
    Uint8List data,
    Uint8List signature,
    SignatureScheme signatureScheme,
  ) async => verifyMlDsaSignature(parameterSet, _publicKey, data, signature);

  /// Not supported — ML-DSA is a signature-only algorithm.
  @override
  Future<Uint8List> encrypt(Uint8List data, {Uint8List? publicKey}) {
    throw _signatureOnly('encryption');
  }

  /// Not supported — ML-DSA is a signature-only algorithm.
  @override
  Future<Uint8List> decrypt(Uint8List data, {Uint8List? publicKey}) {
    throw _signatureOnly('decryption');
  }

  /// Not supported — ML-DSA is a signature-only algorithm.
  @override
  Future<Uint8List> computeEcdhSecret(Uint8List publicKey) {
    throw _signatureOnly('key agreement');
  }

  SsiException _signatureOnly(String operation) => SsiException(
    message:
        '${parameterSet.name} is a signature-only algorithm and does not '
        'support $operation.',
    code: SsiExceptionType.unsupportedSignatureScheme.code,
  );
}

/// Creates a random wallet-internal key id.
String newMlDsaKeyId() => randomId();
