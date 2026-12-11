import 'dart:async';
import 'dart:io';

import 'package:http/http.dart' as http;
import 'package:http/io_client.dart';
import 'package:meta/meta.dart';

import 'network_address_policy.dart';

/// How long one connection attempt to one resolved address may take.
const _perAddressConnectTimeout = Duration(seconds: 10);

/// Creates the default HTTP client for fetches driven by untrusted input.
///
/// The host name is resolved here and every address it resolves to must be
/// public; the connection then goes to those checked addresses, tried in
/// order until one accepts. A name that points at loopback, private or
/// link-local addresses (directly or by DNS rebinding between the check and
/// the connect) is refused. TLS still verifies the certificate against the
/// host name.
///
/// Proxy settings, including the `HTTP_PROXY`, `HTTPS_PROXY` and `NO_PROXY`
/// environment variables, are not used: every connection is direct, so the
/// address check above covers the real destination. Callers that must go
/// through a proxy can pass their own `http.Client` (or their own
/// `DidResolver` or document loader) to the API they call; such a client is
/// used as given.
///
/// [isAllowedAddress], [securityContext] and [lookup] exist for tests that
/// run a local server: they replace the public-address rule, the trusted
/// roots and the DNS lookup. Production code must not pass them.
http.Client createGuardedHttpClient({
  @visibleForTesting bool Function(List<int> rawAddress)? isAllowedAddress,
  @visibleForTesting SecurityContext? securityContext,
  @visibleForTesting
  Future<List<InternetAddress>> Function(String host)? lookup,
}) {
  final client = HttpClient(context: securityContext)
    ..connectionTimeout = _perAddressConnectTimeout
    ..findProxy = ((_) => 'DIRECT')
    ..connectionFactory = (url, proxyHost, proxyPort) =>
        _connectToCheckedAddress(
          url,
          isAllowedAddress ?? isPublicIpAddress,
          securityContext,
          lookup ?? InternetAddress.lookup,
        );
  return IOClient(client);
}

Future<ConnectionTask<Socket>> _connectToCheckedAddress(
  Uri url,
  bool Function(List<int> rawAddress) isAllowedAddress,
  SecurityContext? securityContext,
  Future<List<InternetAddress>> Function(String host) lookup,
) async {
  final host = url.host;
  final List<InternetAddress> addresses;
  try {
    addresses = await lookup(host);
  } on SocketException catch (e) {
    throw SocketException('Cannot resolve host', osError: e.osError);
  }
  if (addresses.isEmpty) {
    throw const SocketException('Host did not resolve to any address');
  }
  for (final address in addresses) {
    if (!isAllowedAddress(address.rawAddress)) {
      throw const SocketException(
        'Refusing to connect: host resolves to a non-public address',
      );
    }
  }

  final secure = url.isScheme('https');
  var cancelled = false;
  ConnectionTask<Socket>? attempt;

  Future<Socket> connectToFirstReachable() async {
    Object? lastError;
    StackTrace? lastStackTrace;
    for (final address in addresses) {
      if (cancelled) break;
      // Each address comes from the lookup above, so `address.host` is the
      // requested name: SNI and certificate checks use the host name while
      // the socket goes to the checked address.
      try {
        // startConnect itself can fail for one address, for example with
        // "network unreachable" for an address family the machine lacks;
        // that also moves on to the next address.
        final task = secure
            ? await SecureSocket.startConnect(
                address,
                url.port,
                context: securityContext,
              )
            : await Socket.startConnect(address, url.port);
        attempt = task;
        if (cancelled) {
          task.cancel();
          break;
        }
        return await task.socket.timeout(
          _perAddressConnectTimeout,
          onTimeout: () {
            task.cancel();
            throw SocketException(
              'Connection timed out',
              address: address,
              port: url.port,
            );
          },
        );
      } on TlsException {
        // The server was reached but TLS failed; another address of the
        // same host will not fix the certificate.
        rethrow;
      } catch (e, st) {
        lastError = e;
        lastStackTrace = st;
      }
    }
    if (lastError != null) {
      Error.throwWithStackTrace(lastError, lastStackTrace!);
    }
    throw const SocketException('Connection cancelled');
  }

  return ConnectionTask.fromSocket(connectToFirstReachable(), () {
    cancelled = true;
    attempt?.cancel();
  });
}
