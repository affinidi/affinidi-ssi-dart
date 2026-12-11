/// Helpers for JWT NumericDate claims (`exp`, `nbf`, `iat`), RFC 7519 §2.
library;

/// Largest NumericDate, in seconds, that [DateTime] can represent.
const _maxNumericDateSeconds = 8640000000000;

/// Whether [value] is a usable NumericDate: a finite number within the range
/// of [DateTime]. Integer and non-integer seconds are both allowed.
bool isNumericDate(Object? value) =>
    value is num && value.isFinite && value.abs() <= _maxNumericDateSeconds;

/// Converts a NumericDate accepted by [isNumericDate] to a UTC [DateTime].
DateTime fromNumericDate(num value) =>
    DateTime.fromMillisecondsSinceEpoch((value * 1000).floor(), isUtc: true);
