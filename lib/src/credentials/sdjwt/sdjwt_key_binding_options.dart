/// Checks applied to the key binding JWT of a holder-bound SD-JWT
/// credential (one with a `cnf` claim).
///
/// Pass the values of your own presentation request, so a presentation
/// captured by another party cannot be replayed to you or reused for
/// another request.
class SdJwtKeyBindingOptions {
  /// Default for [maxAge].
  static const defaultMaxAge = Duration(minutes: 5);

  /// How old the key binding JWT `iat` may be.
  final Duration maxAge;

  /// When set, the key binding JWT `aud` must equal it.
  final String? expectedAudience;

  /// When set, the key binding JWT `nonce` must equal it.
  final String? expectedNonce;

  /// Creates [SdJwtKeyBindingOptions].
  const SdJwtKeyBindingOptions({
    this.maxAge = defaultMaxAge,
    this.expectedAudience,
    this.expectedNonce,
  });
}
