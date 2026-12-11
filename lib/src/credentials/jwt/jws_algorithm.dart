import '../../types.dart';

/// Returns the [SignatureScheme] for the JWS `alg` header value [alg], or
/// `null` when no supported scheme matches.
///
/// Unlike [SignatureScheme.fromAlg] this does not throw, so a verifier can
/// refuse `none`, symmetric (`HS256`) and unknown algorithms by returning an
/// invalid result. Names are compared exactly, as RFC 7518 registers them
/// case-sensitively: `es256` or `eddsa` is not a supported algorithm.
SignatureScheme? signatureSchemeForJwsAlg(String alg) {
  if (alg == 'Ed25519' || alg == 'EdDSA') return SignatureScheme.ed25519;
  for (final scheme in SignatureScheme.values) {
    if (scheme.alg == alg) return scheme;
  }
  return null;
}
