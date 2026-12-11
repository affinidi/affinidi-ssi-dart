/// Rules that decide which hosts and IP addresses the library may contact
/// when it fetches DID documents, did:webvh logs and JSON-LD contexts.
///
/// These fetches are driven by untrusted input (a DID or a context URL inside
/// a credential), so they must not reach loopback, private, link-local or
/// otherwise reserved network ranges.
library;

/// One label of a numeric IPv4 form: decimal, octal or `0x` hexadecimal.
final _numericLabel = RegExp(r'^(0x[0-9a-f]*|[0-9]+)$');

/// Host name suffixes that never name a public internet host.
const _nonPublicHostSuffixes = <String>[
  '.localhost',
  '.local',
  '.localdomain',
  '.internal',
  '.intranet',
  '.private',
  '.corp',
  '.home',
  '.lan',
  '.arpa',
  '.test',
  '.invalid',
  '.onion',
];

/// Normalises a URL host for policy checks: lower case, no trailing dot.
String normalizeHost(String host) {
  var result = host.toLowerCase();
  while (result.endsWith('.')) {
    result = result.substring(0, result.length - 1);
  }
  return result;
}

/// Returns the reason [host] may not be contacted, or `null` if it may.
///
/// [host] is a URL host as given by [Uri.host]: a DNS name, a dotted IPv4
/// address or an IPv6 address without brackets.
String? nonPublicHostReason(String host) {
  final normalized = normalizeHost(host);
  if (normalized.isEmpty) return 'empty host';

  final ipBytes = tryParseIpLiteral(normalized);
  if (ipBytes != null) {
    return isPublicIpAddress(ipBytes) ? null : 'non-public IP address';
  }

  // A host whose labels are all numbers (decimal, octal or `0x` hex, for
  // example `2130706433`, `0x7f.1` or `0177.0.0.1`) is read as an IPv4
  // address by many resolvers. Only canonical dotted quads, handled above,
  // are accepted. A DNS name that merely contains a numeric or `0x` label,
  // such as `0x0.st`, is a name and is checked as one.
  if (normalized.split('.').every(_numericLabel.hasMatch)) {
    return 'ambiguous numeric host';
  }

  if (!normalized.contains('.')) return 'single-label host';
  for (final suffix in _nonPublicHostSuffixes) {
    if (normalized.endsWith(suffix)) return 'non-public host name';
  }
  return null;
}

/// Parses an IPv4 dotted quad or an IPv6 literal, or returns `null`.
List<int>? tryParseIpLiteral(String host) {
  final unbracketed = host.startsWith('[') && host.endsWith(']')
      ? host.substring(1, host.length - 1)
      : host;
  if (unbracketed.contains(':')) {
    try {
      // A zone id (fe80::1%eth0) is never a public address.
      if (unbracketed.contains('%')) return List<int>.filled(16, 0);
      return Uri.parseIPv6Address(unbracketed);
    } on FormatException {
      return null;
    }
  }
  if (RegExp(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$').hasMatch(unbracketed)) {
    try {
      return Uri.parseIPv4Address(unbracketed);
    } on FormatException {
      return null;
    }
  }
  return null;
}

/// Whether the raw IPv4 (4 bytes) or IPv6 (16 bytes) [address] is a public,
/// globally routable unicast address.
bool isPublicIpAddress(List<int> address) {
  if (address.length == 4) return _isPublicIpv4(address);
  if (address.length != 16) return false;

  // IPv4-mapped (::ffff:a.b.c.d) and NAT64 (64:ff9b::a.b.c.d) addresses reach
  // the embedded IPv4 address.
  if (_hasPrefix(address, const [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff]) ||
      _hasPrefix(address, const [
        0,
        0x64,
        0xff,
        0x9b,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
      ])) {
    return _isPublicIpv4(address.sublist(12));
  }
  // 6to4 (2002::/16) embeds an IPv4 address in bytes 2 to 5.
  if (address[0] == 0x20 && address[1] == 0x02) {
    return _isPublicIpv4(address.sublist(2, 6));
  }
  // Only global unicast (2000::/3) is public.
  if ((address[0] & 0xe0) != 0x20) return false;
  // 2001::/23 holds IETF special-purpose ranges (Teredo, benchmarking, ...).
  if (address[0] == 0x20 && address[1] == 0x01 && address[2] < 0x02) {
    return false;
  }
  // 2001:db8::/32 and 3fff::/20 are reserved for documentation.
  if (_hasPrefix(address, const [0x20, 0x01, 0x0d, 0xb8])) return false;
  if (address[0] == 0x3f && (address[1] & 0xf0) == 0xf0) return false;
  return true;
}

bool _isPublicIpv4(List<int> address) {
  final first = address[0];
  final second = address[1];
  final third = address[2];
  if (first == 0) return false; // 0.0.0.0/8 "this network"
  if (first == 10) return false; // 10.0.0.0/8 private
  // 100.64.0.0/10 CGNAT
  if (first == 100 && (second & 0xc0) == 64) return false;
  if (first == 127) return false; // loopback
  if (first == 169 && second == 254) return false; // link-local, cloud metadata
  if (first == 172 && (second & 0xf0) == 16) return false; // 172.16.0.0/12
  if (first == 192 && second == 0 && third == 0) return false; // IETF protocol
  if (first == 192 && second == 0 && third == 2) return false; // TEST-NET-1
  if (first == 192 && second == 88 && third == 99) return false; // 6to4 relay
  if (first == 192 && second == 168) return false; // 192.168.0.0/16 private
  if (first == 198 && (second & 0xfe) == 18) return false; // benchmarking
  if (first == 198 && second == 51 && third == 100) return false; // TEST-NET-2
  if (first == 203 && second == 0 && third == 113) return false; // TEST-NET-3
  if (first >= 224) return false; // multicast, reserved, broadcast
  return true;
}

bool _hasPrefix(List<int> bytes, List<int> prefix) {
  for (var index = 0; index < prefix.length; index++) {
    if (bytes[index] != prefix[index]) return false;
  }
  return true;
}
