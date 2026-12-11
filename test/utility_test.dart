import 'dart:typed_data';

import 'package:base_codecs/base_codecs.dart';
import 'package:ssi/src/utility.dart';
import 'package:ssi/ssi.dart';
import 'package:test/test.dart';

/// The error for an Ed25519 key that cannot be converted.
TypeMatcher<SsiException> _invalidKey() => isA<SsiException>().having(
  (error) => error.code,
  'code',
  SsiExceptionType.invalidKeyType.code,
);

void main() {
  group('When converting an Ed25519 public key to X25519', () {
    test('it rejects a key longer than 32 bytes', () {
      final keyPair = Ed25519KeyPair.fromSeed(Uint8List(32));
      final oversizedPublicKey = [...keyPair.publicKey.bytes, 1, 2, 3];

      expect(
        () => ed25519PublicToX25519Public(oversizedPublicKey),
        throwsA(_invalidKey()),
      );
    });

    test('it rejects a key shorter than 32 bytes', () {
      final keyPair = Ed25519KeyPair.fromSeed(Uint8List(32));
      final truncatedPublicKey = keyPair.publicKey.bytes.sublist(0, 31);

      expect(
        () => ed25519PublicToX25519Public(truncatedPublicKey),
        throwsA(_invalidKey()),
      );
    });

    test('it rejects the identity point, which converts to all zeros', () {
      final identity = Uint8List(32)..[0] = 1;

      expect(
        () => ed25519PublicToX25519Public(identity),
        throwsA(_invalidKey()),
      );
    });

    // Every point of the edwards25519 torsion subgroup, with both sign bits.
    // Each one gives an all-zero shared secret in key agreement.
    const smallOrderPoints = <String, String>{
      'identity':
          '0100000000000000000000000000000000000000000000000000000000000000',
      'order 2':
          'ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f',
      'order 4':
          '0000000000000000000000000000000000000000000000000000000000000000',
      'order 8 (a)':
          'c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a',
      'order 8 (b)':
          '26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05',
    };
    for (final MapEntry(key: name, value: hex) in smallOrderPoints.entries) {
      for (final signBit in [false, true]) {
        test('it rejects the $name small-order point '
            '(sign bit ${signBit ? 'set' : 'clear'})', () {
          final point = hexDecode(hex);
          if (signBit) {
            point[31] |= 0x80;
          } else {
            point[31] &= 0x7f;
          }

          expect(
            () => ed25519PublicToX25519Public(point),
            throwsA(
              _invalidKey().having(
                (e) => e.message,
                'message',
                contains('small-order'),
              ),
            ),
          );
        });
      }
    }

    // y = p and y = p + 1 alias y = 0 (order 4) and y = 1 (identity).
    const nonCanonicalPoints = <String, String>{
      'y = p':
          'edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f',
      'y = p + 1':
          'eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f',
    };
    for (final MapEntry(key: name, value: hex) in nonCanonicalPoints.entries) {
      test('it rejects the non-canonical encoding $name', () {
        expect(
          () => ed25519PublicToX25519Public(hexDecode(hex)),
          throwsA(
            _invalidKey().having(
              (error) => error.message,
              'message',
              contains('not canonically encoded'),
            ),
          ),
        );
      });
    }

    test('it converts a valid 32-byte key', () {
      final keyPair = Ed25519KeyPair.fromSeed(Uint8List(32));

      final x25519 = ed25519PublicToX25519Public(keyPair.publicKey.bytes);

      expect(x25519, hasLength(32));
      expect(x25519.any((byte) => byte != 0), isTrue);
    });
  });
}
