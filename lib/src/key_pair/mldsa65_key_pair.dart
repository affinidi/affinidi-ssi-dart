import 'dart:typed_data';

import '../utility.dart';
import 'mldsa_key_pair.dart';

/// ML-DSA-65 public key length in bytes (FIPS 204 Table 2).
const int mlDsa65PublicKeyBytes = 1952;

/// ML-DSA-65 secret (private) key length in bytes (FIPS 204 Table 2).
const int mlDsa65SecretKeyBytes = 4032;

/// ML-DSA-65 signature length in bytes (FIPS 204 Table 2).
const int mlDsa65SignatureBytes = 3309;

/// Combined blob size stored as `privateKeyBytes` in the wallet: sk || pk.
const int mlDsa65KeyBlobBytes = mlDsa65SecretKeyBytes + mlDsa65PublicKeyBytes;

/// Verifies an ML-DSA-65 [signature] over [data] with a raw [publicKeyBytes].
///
/// Returns `false`, never throws, when the key or signature has the wrong
/// length or the signature does not verify.
bool verifyMlDsa65Signature(
  Uint8List publicKeyBytes,
  Uint8List data,
  Uint8List signature,
) => verifyMlDsaSignature(
  MlDsaParameterSet.level65,
  publicKeyBytes,
  data,
  signature,
);

/// A key pair for the ML-DSA-65 post-quantum signature scheme (FIPS 204,
/// NIST security category 3).
///
/// **Sign/verify only**; see [MlDsaKeyPair] for the seed-derivation caveats.
class MlDsa65KeyPair extends MlDsaKeyPair {
  MlDsa65KeyPair._(Uint8List sk, Uint8List pk, String id)
    : super.raw(MlDsaParameterSet.level65, sk, pk, id);

  /// Generates a fresh ML-DSA-65 key pair using a cryptographically secure
  /// random source; returns it with the `[sk || pk]` blob to persist.
  static (MlDsa65KeyPair, Uint8List) generate({String? id}) {
    final (sk, pk, blob) = MlDsaKeyPair.generateRaw(MlDsaParameterSet.level65);
    return (MlDsa65KeyPair._(sk, pk, id ?? randomId()), blob);
  }

  /// Restores an [MlDsa65KeyPair] from a persisted `[sk || pk]` key blob.
  factory MlDsa65KeyPair.fromPrivateKey(Uint8List keyBlob, {String? id}) {
    final (sk, pk) = MlDsaKeyPair.splitBlob(MlDsaParameterSet.level65, keyBlob);
    return MlDsa65KeyPair._(sk, pk, id ?? randomId());
  }

  /// Derives a deterministic ML-DSA-65 key pair from [seed] with HKDF-SHA256.
  ///
  /// The HKDF salt (`ssi-mldsa65`) and info (`ML-DSA-65 keygen v1`) are frozen.
  /// Throws [ArgumentError] if [seed] is shorter than 32 bytes or all zeros.
  static Future<(MlDsa65KeyPair, Uint8List)> fromSeed(
    Uint8List seed, {
    String? id,
  }) async {
    final (sk, pk, blob) = await MlDsaKeyPair.deriveFromSeed(
      MlDsaParameterSet.level65,
      seed,
    );
    return (MlDsa65KeyPair._(sk, pk, id ?? randomId()), blob);
  }
}
