/// Rules that decide which hosts and IP addresses the library may contact
/// when it fetches DID documents, did:webvh logs and JSON-LD contexts.
///
/// These fetches are driven by untrusted input (a DID or a context URL inside
/// a credential), so they must not reach loopback, private, link-local or
/// otherwise reserved network ranges.
library;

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
  '.home.arpa',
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

  // Numeric or hexadecimal forms (for example `2130706433` or `0x7f.1`) are
  // read as IPv4 addresses by many resolvers. Only dotted quads are accepted.
  if (RegExp(r'^[0-9.]+$').hasMatch(normalized) ||
      RegExp(r'(^|\.)0x[0-9a-f]*($|\.)').hasMatch(normalized)) {
    return 'ambiguous numeric host';
  }

  if (!normalized.contains('.')) return 'single-label host';
  if (normalized == 'localhost') return 'local host';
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
  // 2001:db8::/32 is reserved for documentation.
  if (_hasPrefix(address, const [0x20, 0x01, 0x0d, 0xb8])) return false;
  return true;
}

bool _isPublicIpv4(List<int> a) {
  final b0 = a[0];
  final b1 = a[1];
  final b2 = a[2];
  if (b0 == 0) return false; // 0.0.0.0/8 "this network"
  if (b0 == 10) return false; // 10.0.0.0/8 private
  if (b0 == 100 && (b1 & 0xc0) == 64) return false; // 100.64.0.0/10 CGNAT
  if (b0 == 127) return false; // loopback
  if (b0 == 169 && b1 == 254) return false; // link-local, cloud metadata
  if (b0 == 172 && (b1 & 0xf0) == 16) return false; // 172.16.0.0/12 private
  if (b0 == 192 && b1 == 0 && b2 == 0) return false; // IETF protocol
  if (b0 == 192 && b1 == 0 && b2 == 2) return false; // TEST-NET-1
  if (b0 == 192 && b1 == 88 && b2 == 99) return false; // 6to4 relay
  if (b0 == 192 && b1 == 168) return false; // 192.168.0.0/16 private
  if (b0 == 198 && (b1 & 0xfe) == 18) return false; // benchmarking
  if (b0 == 198 && b1 == 51 && b2 == 100) return false; // TEST-NET-2
  if (b0 == 203 && b1 == 0 && b2 == 113) return false; // TEST-NET-3
  if (b0 >= 224) return false; // multicast, reserved, broadcast
  return true;
}

bool _hasPrefix(List<int> bytes, List<int> prefix) {
  for (var i = 0; i < prefix.length; i++) {
    if (bytes[i] != prefix[i]) return false;
  }
  return true;
}
