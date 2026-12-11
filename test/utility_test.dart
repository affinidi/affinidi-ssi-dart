import 'dart:typed_data';

import 'package:ssi/src/utility.dart';
import 'package:ssi/ssi.dart';
import 'package:test/test.dart';

void main() {
  group('When converting an Ed25519 public key to X25519', () {
    test('it rejects a key longer than 32 bytes', () {
      final keyPair = Ed25519KeyPair.fromSeed(Uint8List(32));
      final oversizedPublicKey = [...keyPair.publicKey.bytes, 1, 2, 3];

      expect(
        () => ed25519PublicToX25519Public(oversizedPublicKey),
        throwsArgumentError,
      );
    });

    test('it rejects a key shorter than 32 bytes', () {
      final keyPair = Ed25519KeyPair.fromSeed(Uint8List(32));
      final truncatedPublicKey = keyPair.publicKey.bytes.sublist(0, 31);

      expect(
        () => ed25519PublicToX25519Public(truncatedPublicKey),
        throwsArgumentError,
      );
    });

    test('it rejects the identity point, which converts to all zeros', () {
      final identity = Uint8List(32)..[0] = 1;

      expect(() => ed25519PublicToX25519Public(identity), throwsArgumentError);
    });

    test('it converts a valid 32-byte key', () {
      final keyPair = Ed25519KeyPair.fromSeed(Uint8List(32));

      final x25519 = ed25519PublicToX25519Public(keyPair.publicKey.bytes);

      expect(x25519, hasLength(32));
      expect(x25519.any((byte) => byte != 0), isTrue);
    });
  });
}
