/// Checks applied to the key binding JWT of a holder-bound SD-JWT
/// credential (one with a `cnf` claim).
///
/// Pass the values of your own presentation request, so a presentation
/// captured by another party cannot be replayed to you or reused for
/// another request.
///
/// Without [expectedAudience] and [expectedNonce], a key binding JWT made
/// for another verifier or another request is accepted until it is
/// [maxAge] old. Set both whenever you verify presentations you requested.
class SdJwtKeyBindingOptions {
  /// Default for [maxAge].
  static const defaultMaxAge = Duration(minutes: 5);

  /// How old the key binding JWT `iat` may be.
  final Duration maxAge;

  /// When set, the key binding JWT `aud` must equal it.
  final String? expectedAudience;

  /// When set, the key binding JWT `nonce` must equal it.
  final String? expectedNonce;

  /// Whether a holder-bound credential (one with `cnf`) must come with a
  /// key binding JWT. `true` by default: a verifier checking a presentation
  /// needs the holder to prove possession of the key.
  ///
  /// Set it to `false` only to check a credential you hold yourself, such as
  /// an issuer checking what it just issued or a wallet checking a stored
  /// credential. A key binding JWT that is present is still verified.
  final bool requireKeyBinding;

  /// Creates [SdJwtKeyBindingOptions].
  const SdJwtKeyBindingOptions({
    this.maxAge = defaultMaxAge,
    this.expectedAudience,
    this.expectedNonce,
    this.requireKeyBinding = true,
  });
}
