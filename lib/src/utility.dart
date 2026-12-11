import 'dart:math';
import 'dart:typed_data';

import 'package:pinenacl/tweetnacl.dart';

import 'key_pair/ed25519_verifier.dart';

/// Converts an Ed25519 public key to an X25519 public key.
///
/// Returns a X25519 public key as a Uint8List.
/// Ported from https://github.com/oasisprotocol/ed25519/blob/master/extra/x25519/x25519.go
///
/// Throws [ArgumentError] if [ed25519Public] is not 32 bytes long, is not a
/// canonical encoding (a y-coordinate of p or more, which would alias a
/// smaller one), is not a valid Ed25519 public key, is a small-order point
/// (each of which gives an all-zero, predictable shared secret in key
/// agreement), or converts to the all-zero X25519 key.
Uint8List ed25519PublicToX25519Public(List<int> ed25519Public) {
  if (ed25519Public.length != 32) {
    throw ArgumentError.value(
      ed25519Public.length,
      'ed25519Public',
      'Ed25519 public key must be 32 bytes',
    );
  }
  final ed25519Bytes = Uint8List.fromList(ed25519Public);
  if (!isEd25519CanonicalPoint(ed25519Bytes)) {
    throw ArgumentError.value(
      ed25519Public,
      'ed25519Public',
      'Ed25519 public key is not canonically encoded',
    );
  }
  if (isEd25519SmallOrderPoint(ed25519Bytes)) {
    throw ArgumentError.value(
      ed25519Public,
      'ed25519Public',
      'Ed25519 public key is a small-order point',
    );
  }

  final x25519Public = Uint8List(32);
  final result = TweetNaClExt.crypto_sign_ed25519_pk_to_x25519_pk(
    x25519Public,
    ed25519Bytes,
  );
  if (result != 0) {
    throw ArgumentError.value(
      ed25519Public,
      'ed25519Public',
      'Invalid Ed25519 public key',
    );
  }

  if (x25519Public.every((byte) => byte == 0)) {
    throw ArgumentError.value(
      ed25519Public,
      'ed25519Public',
      'Ed25519 public key converts to the all-zero X25519 key',
    );
  }

  return x25519Public;
}

/// Generates a random identifier as a hexadecimal string.
///
/// Returns a 32-character string consisting of random hexadecimal digits.
String randomId() {
  final rnd = Random.secure();
  return List.generate(32, (idx) => rnd.nextInt(16).toRadixString(16)).join();
}
