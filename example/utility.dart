import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

void printJsonFrom(Object object) {
  const jsonEncoder = JsonEncoder.withIndent('  ');
  print(jsonEncoder.convert(object));
}

/// A fresh random 32-byte seed for one run of an example.
///
/// A real key is generated once and kept secret: anyone who knows the seed
/// can sign as the DID derived from it. In a real issuer or wallet, load the
/// key from a wallet or key store instead.
Uint8List randomSeed() {
  final random = Random.secure();
  return Uint8List.fromList(List<int>.generate(32, (_) => random.nextInt(256)));
}
