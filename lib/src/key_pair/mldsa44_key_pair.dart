import 'dart:typed_data';

import '../utility.dart';
import 'mldsa_key_pair.dart';

/// ML-DSA-44 public key length in bytes (FIPS 204 Table 2, parameter set ML-DSA-44).
const int mlDsa44PublicKeyBytes = 1312;

/// ML-DSA-44 secret (private) key length in bytes (FIPS 204 Table 2, parameter set ML-DSA-44).
const int mlDsa44SecretKeyBytes = 2560;

/// ML-DSA-44 signature length in bytes (FIPS 204 Table 2, parameter set ML-DSA-44).
const int mlDsa44SignatureBytes = 2420;

/// Combined blob size stored as `privateKeyBytes` in the wallet: sk (2560) || pk (1312).
const int mlDsa44KeyBlobBytes = mlDsa44SecretKeyBytes + mlDsa44PublicKeyBytes;

/// Verifies an ML-DSA-44 [signature] over [data] with a raw [publicKeyBytes].
///
/// Returns `false`, never throws, when the key or signature has the wrong
/// length or the signature does not verify. [data] is signed directly (no
/// pre-hash), matching `MlDsa44KeyPair.internalSign`.
bool verifyMlDsa44Signature(
  Uint8List publicKeyBytes,
  Uint8List data,
  Uint8List signature,
) => verifyMlDsaSignature(
  MlDsaParameterSet.level44,
  publicKeyBytes,
  data,
  signature,
);

/// A key pair for the ML-DSA-44 post-quantum signature scheme (FIPS 204,
/// NIST security category 2).
///
/// **Sign/verify only**; see [MlDsaKeyPair] for the seed-derivation caveats.
class MlDsa44KeyPair extends MlDsaKeyPair {
  MlDsa44KeyPair._(Uint8List sk, Uint8List pk, String id)
    : super.raw(MlDsaParameterSet.level44, sk, pk, id);

  /// Generates a fresh ML-DSA-44 key pair using a cryptographically secure
  /// random source.
  ///
  /// Returns the key pair and the 3872-byte `[sk || pk]` blob that is persisted
  /// as `privateKeyBytes` in the wallet store; restore it with `fromPrivateKey`.
  static (MlDsa44KeyPair, Uint8List) generate({String? id}) {
    final (sk, pk, blob) = MlDsaKeyPair.generateRaw(MlDsaParameterSet.level44);
    return (MlDsa44KeyPair._(sk, pk, id ?? randomId()), blob);
  }

  /// Restores an [MlDsa44KeyPair] from a persisted `[sk || pk]` key blob.
  factory MlDsa44KeyPair.fromPrivateKey(Uint8List keyBlob, {String? id}) {
    final (sk, pk) = MlDsaKeyPair.splitBlob(MlDsaParameterSet.level44, keyBlob);
    return MlDsa44KeyPair._(sk, pk, id ?? randomId());
  }

  /// Derives a deterministic ML-DSA-44 key pair from [seed] with HKDF-SHA256.
  ///
  /// The HKDF salt (`ssi-mldsa44`) and info (`ML-DSA-44 keygen v1`) are frozen.
  /// Throws [ArgumentError] if [seed] is shorter than 32 bytes or all zeros.
  static Future<(MlDsa44KeyPair, Uint8List)> fromSeed(
    Uint8List seed, {
    String? id,
  }) async {
    final (sk, pk, blob) = await MlDsaKeyPair.deriveFromSeed(
      MlDsaParameterSet.level44,
      seed,
    );
    return (MlDsa44KeyPair._(sk, pk, id ?? randomId()), blob);
  }
}
