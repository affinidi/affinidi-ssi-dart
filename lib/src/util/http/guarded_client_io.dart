import 'dart:io';

import 'package:http/http.dart' as http;
import 'package:http/io_client.dart';

import 'network_address_policy.dart';

/// Creates the default HTTP client for fetches driven by untrusted input.
///
/// The host name is resolved here and every address it resolves to must be
/// public; the connection then goes to one of those checked addresses. A
/// name that points at loopback, private or link-local addresses (directly
/// or by DNS rebinding between the check and the connect) is refused.
/// TLS still verifies the certificate against the host name.
http.Client createGuardedHttpClient() {
  final client = HttpClient()
    ..connectionTimeout = const Duration(seconds: 10)
    ..findProxy = ((_) => 'DIRECT')
    ..connectionFactory = _connectToPublicAddress;
  return IOClient(client);
}

Future<ConnectionTask<Socket>> _connectToPublicAddress(
  Uri url,
  String? proxyHost,
  int? proxyPort,
) async {
  final host = url.host;
  final List<InternetAddress> addresses;
  try {
    addresses = await InternetAddress.lookup(host);
  } on SocketException catch (e) {
    throw SocketException('Cannot resolve host', osError: e.osError);
  }
  if (addresses.isEmpty) {
    throw const SocketException('Host did not resolve to any address');
  }
  for (final address in addresses) {
    if (!isPublicIpAddress(address.rawAddress)) {
      throw const SocketException(
        'Refusing to connect: host resolves to a non-public address',
      );
    }
  }

  final target = addresses.first;
  if (url.isScheme('https')) {
    // `target.host` is the looked-up name, so SNI and certificate checks use
    // the host name while the socket goes to the checked address.
    return SecureSocket.startConnect(target, url.port);
  }
  return Socket.startConnect(target, url.port);
}
