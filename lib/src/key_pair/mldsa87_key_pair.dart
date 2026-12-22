import 'dart:typed_data';

import '../utility.dart';
import 'mldsa_key_pair.dart';

/// ML-DSA-87 public key length in bytes (FIPS 204 Table 2).
const int mlDsa87PublicKeyBytes = 2592;

/// ML-DSA-87 secret (private) key length in bytes (FIPS 204 Table 2).
const int mlDsa87SecretKeyBytes = 4896;

/// ML-DSA-87 signature length in bytes (FIPS 204 Table 2).
const int mlDsa87SignatureBytes = 4627;

/// Combined blob size stored as `privateKeyBytes` in the wallet: sk || pk.
const int mlDsa87KeyBlobBytes = mlDsa87SecretKeyBytes + mlDsa87PublicKeyBytes;

/// Verifies an ML-DSA-87 [signature] over [data] with a raw [publicKeyBytes].
///
/// Returns `false`, never throws, when the key or signature has the wrong
/// length or the signature does not verify.
bool verifyMlDsa87Signature(
  Uint8List publicKeyBytes,
  Uint8List data,
  Uint8List signature,
) => verifyMlDsaSignature(
  MlDsaParameterSet.level87,
  publicKeyBytes,
  data,
  signature,
);

/// A key pair for the ML-DSA-87 post-quantum signature scheme (FIPS 204,
/// NIST security category 5).
///
/// **Sign/verify only**; see [MlDsaKeyPair] for the seed-derivation caveats.
class MlDsa87KeyPair extends MlDsaKeyPair {
  MlDsa87KeyPair._(Uint8List sk, Uint8List pk, String id)
    : super.raw(MlDsaParameterSet.level87, sk, pk, id);

  /// Generates a fresh ML-DSA-87 key pair using a cryptographically secure
  /// random source; returns it with the `[sk || pk]` blob to persist.
  static (MlDsa87KeyPair, Uint8List) generate({String? id}) {
    final (sk, pk, blob) = MlDsaKeyPair.generateRaw(MlDsaParameterSet.level87);
    return (MlDsa87KeyPair._(sk, pk, id ?? randomId()), blob);
  }

  /// Restores an [MlDsa87KeyPair] from a persisted `[sk || pk]` key blob.
  factory MlDsa87KeyPair.fromPrivateKey(Uint8List keyBlob, {String? id}) {
    final (sk, pk) = MlDsaKeyPair.splitBlob(MlDsaParameterSet.level87, keyBlob);
    return MlDsa87KeyPair._(sk, pk, id ?? randomId());
  }

  /// Derives a deterministic ML-DSA-87 key pair from [seed] with HKDF-SHA256.
  ///
  /// The HKDF salt (`ssi-mldsa87`) and info (`ML-DSA-87 keygen v1`) are frozen.
  /// Throws [ArgumentError] if [seed] is shorter than 32 bytes or all zeros.
  static Future<(MlDsa87KeyPair, Uint8List)> fromSeed(
    Uint8List seed, {
    String? id,
  }) async {
    final (sk, pk, blob) = await MlDsaKeyPair.deriveFromSeed(
      MlDsaParameterSet.level87,
      seed,
    );
    return (MlDsa87KeyPair._(sk, pk, id ?? randomId()), blob);
  }
}
