@TestOn('vm')
library;

import 'dart:async';
import 'dart:io';

import 'package:http/http.dart' as http;
import 'package:ssi/src/util/http/guarded_client_io.dart';
import 'package:test/test.dart';

/// A test certificate authority and server certificates it signs, written
/// by openssl for one test run, so no private key is kept in the repository.
class _TestPki {
  final Directory directory;

  _TestPki(this.directory);

  String get _caKeyPath => '${directory.path}/ca.key';
  String get _caCertificatePath => '${directory.path}/ca.crt';

  /// The CA certificate, to be trusted by the client.
  List<int> get caCertificatePem => File(_caCertificatePath).readAsBytesSync();

  static Future<void> _openssl(List<String> arguments) async {
    final result = await Process.run('openssl', arguments);
    if (result.exitCode != 0) {
      throw StateError('openssl ${arguments.first} failed: ${result.stderr}');
    }
  }

  static Future<_TestPki> create(Directory directory) async {
    final pki = _TestPki(directory);
    await _openssl([
      'req',
      '-x509',
      '-newkey',
      'ec',
      '-pkeyopt',
      'ec_paramgen_curve:prime256v1',
      '-nodes',
      '-days',
      '1',
      '-subj',
      '/CN=ssi test CA',
      '-addext',
      'basicConstraints=critical,CA:TRUE',
      '-addext',
      'keyUsage=critical,keyCertSign',
      '-keyout',
      pki._caKeyPath,
      '-out',
      pki._caCertificatePath,
    ]);
    return pki;
  }

  /// A server context presenting a certificate for [hostName].
  Future<SecurityContext> serverContextFor(String hostName) async {
    final keyPath = '${directory.path}/$hostName.key';
    final requestPath = '${directory.path}/$hostName.csr';
    final certificatePath = '${directory.path}/$hostName.crt';
    final extensionsPath = '${directory.path}/$hostName.ext';
    await File(extensionsPath).writeAsString(
      'subjectAltName=DNS:$hostName\n'
      'extendedKeyUsage=serverAuth\n',
    );
    await _openssl([
      'req',
      '-newkey',
      'ec',
      '-pkeyopt',
      'ec_paramgen_curve:prime256v1',
      '-nodes',
      '-subj',
      '/CN=$hostName',
      '-keyout',
      keyPath,
      '-out',
      requestPath,
    ]);
    await _openssl([
      'x509',
      '-req',
      '-in',
      requestPath,
      '-CA',
      _caCertificatePath,
      '-CAkey',
      _caKeyPath,
      '-CAcreateserial',
      '-days',
      '1',
      '-extfile',
      extensionsPath,
      '-out',
      certificatePath,
    ]);
    return SecurityContext()
      ..useCertificateChain(certificatePath)
      ..usePrivateKey(keyPath);
  }

  SecurityContext trustingContext() =>
      SecurityContext(withTrustedRoots: false)
        ..setTrustedCertificatesBytes(caCertificatePem);
}

Future<HttpServer> _serveOk(SecurityContext context) async {
  final server = await HttpServer.bindSecure(
    InternetAddress.loopbackIPv4,
    0,
    context,
  );
  server.listen((request) {
    request.response
      ..write('ok')
      ..close();
  });
  return server;
}

/// A server that accepts TCP connections and never answers the TLS
/// handshake, and tells when the client has closed every connection.
class _StalledTlsListener {
  final ServerSocket _server;
  final _open = <Socket>{};
  final _firstAccepted = Completer<void>();
  Completer<void>? _allClosed;
  int accepted = 0;

  _StalledTlsListener._(this._server) {
    _server.listen((socket) {
      accepted++;
      _open.add(socket);
      if (!_firstAccepted.isCompleted) _firstAccepted.complete();
      // Reads and drops the ClientHello; the client closing the connection
      // ends this stream.
      socket.listen(
        null,
        onError: (_) {},
        onDone: () {
          _open.remove(socket);
          socket.destroy();
          final allClosed = _allClosed;
          if (_open.isEmpty && allClosed != null && !allClosed.isCompleted) {
            allClosed.complete();
          }
        },
      );
    });
  }

  static Future<_StalledTlsListener> bind() async => _StalledTlsListener._(
    await ServerSocket.bind(InternetAddress.loopbackIPv4, 0),
  );

  int get port => _server.port;

  Future<void> get firstAccepted => _firstAccepted.future;

  /// Completes once every accepted connection has been closed by the client.
  Future<void> get allClosed {
    final completer = _allClosed ??= Completer<void>();
    if (_open.isEmpty && !completer.isCompleted) completer.complete();
    return completer.future;
  }

  Future<void> close() async {
    for (final socket in _open) {
      socket.destroy();
    }
    await _server.close();
  }
}

bool _allowAnyAddress(List<int> rawAddress) => true;

/// Why the TLS tests cannot run here, or `null` when openssl is available.
String? _opensslMissing() {
  try {
    final result = Process.runSync('openssl', ['version']);
    return result.exitCode == 0 ? null : 'openssl version failed';
  } on ProcessException {
    return 'openssl is not available';
  }
}

void main() {
  group('guarded dart:io client', () {
    for (final url in ['https://localhost:1/', 'http://localhost:1/']) {
      test('refuses $url before connecting', () async {
        final client = createGuardedHttpClient();
        addTearDown(client.close);

        await expectLater(
          client.get(Uri.parse(url)),
          throwsA(
            isA<http.ClientException>().having(
              (e) => e.message,
              'message',
              contains('non-public address'),
            ),
          ),
        );
      });
    }

    test('moves on to the next address when one cannot be reached', () async {
      final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
      addTearDown(server.close);
      server.listen((request) {
        request.response
          ..write('ok')
          ..close();
      });
      // The server listens on IPv4 only, so ::1 is refused (or, without
      // IPv6, cannot even be attempted) before 127.0.0.1 is tried.
      final unreachable = InternetAddress.loopbackIPv6;
      final reachable = InternetAddress.loopbackIPv4;
      final client = createGuardedHttpClient(
        isAllowedAddress: _allowAnyAddress,
        lookup: (_) async => [unreachable, reachable],
      );
      addTearDown(client.close);

      final response = await client.get(
        Uri.parse('http://test.invalid:${server.port}/'),
      );

      expect(response.statusCode, 200);
      expect(response.body, 'ok');
    });

    test('moves on to the next address when one never answers', () async {
      final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
      addTearDown(server.close);
      server.listen((request) {
        request.response
          ..write('ok')
          ..close();
      });
      // A non-routed private address: the connect either hangs until the
      // per-address timeout or fails at once; both must move on.
      final silent = InternetAddress('10.255.255.1');
      final client = createGuardedHttpClient(
        isAllowedAddress: _allowAnyAddress,
        lookup: (_) async => [silent, InternetAddress.loopbackIPv4],
        perAddressConnectTimeout: const Duration(milliseconds: 300),
      );
      addTearDown(client.close);

      final response = await client.get(
        Uri.parse('http://test.invalid:${server.port}/'),
      );

      expect(response.statusCode, 200);
      expect(response.body, 'ok');
    });

    test('reports the last error when no address can be reached', () async {
      final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
      final port = server.port;
      await server.close();
      final client = createGuardedHttpClient(
        isAllowedAddress: _allowAnyAddress,
        lookup: (_) async => [
          InternetAddress.loopbackIPv6,
          InternetAddress.loopbackIPv4,
        ],
      );
      addTearDown(client.close);

      await expectLater(
        client.get(Uri.parse('http://test.invalid:$port/')),
        throwsA(isA<http.ClientException>()),
      );
    });
  });

  group('guarded dart:io client over TLS', skip: _opensslMissing(), () {
    Directory? certificateDirectory;
    late _TestPki pki;

    setUpAll(() async {
      final directory = await Directory.systemTemp.createTemp('ssi_tls');
      certificateDirectory = directory;
      pki = await _TestPki.create(directory);
    });

    tearDownAll(() async {
      await certificateDirectory?.delete(recursive: true);
    });

    test('fetches over TLS from a checked address', () async {
      final server = await _serveOk(await pki.serverContextFor('localhost'));
      addTearDown(server.close);
      final client = createGuardedHttpClient(
        isAllowedAddress: _allowAnyAddress,
        securityContext: pki.trustingContext(),
      );
      addTearDown(client.close);

      final response = await client.get(
        Uri.parse('https://localhost:${server.port}/'),
      );

      expect(response.statusCode, 200);
      expect(response.body, 'ok');
    });

    test('sends and receives bodies larger than socket buffers', () async {
      final server = await HttpServer.bindSecure(
        InternetAddress.loopbackIPv4,
        0,
        await pki.serverContextFor('localhost'),
      );
      addTearDown(server.close);
      server.listen((request) async {
        // Echoes the body twice, so the response is larger than the request.
        final body = await request.fold<List<int>>([], (a, b) => a..addAll(b));
        request.response
          ..add(body)
          ..add(body);
        await request.response.close();
      });
      final client = createGuardedHttpClient(
        isAllowedAddress: _allowAnyAddress,
        securityContext: pki.trustingContext(),
      );
      addTearDown(client.close);
      final sent = List<int>.generate(4 * 1024 * 1024, (i) => i % 251);

      final response = await client.post(
        Uri.parse('https://localhost:${server.port}/'),
        body: sent,
      );

      expect(response.statusCode, 200);
      expect(response.bodyBytes, [...sent, ...sent]);
    });

    test('closes every socket whose TLS handshake never completes', () async {
      final listener = await _StalledTlsListener.bind();
      addTearDown(listener.close);
      final client = createGuardedHttpClient(
        isAllowedAddress: _allowAnyAddress,
        securityContext: pki.trustingContext(),
        // Two addresses, so the attempt after the first timeout is checked
        // as well.
        lookup: (_) async => [
          InternetAddress.loopbackIPv4,
          InternetAddress.loopbackIPv4,
        ],
        perAddressConnectTimeout: const Duration(milliseconds: 300),
      );
      addTearDown(client.close);

      await expectLater(
        client.get(Uri.parse('https://localhost:${listener.port}/')),
        throwsA(
          isA<http.ClientException>().having(
            (e) => e.message,
            'message',
            contains('timed out'),
          ),
        ),
      );

      expect(listener.accepted, 2);
      await listener.allClosed.timeout(const Duration(seconds: 5));
    });

    test('closes a socket in the middle of the handshake on close', () async {
      final listener = await _StalledTlsListener.bind();
      addTearDown(listener.close);
      final client = createGuardedHttpClient(
        isAllowedAddress: _allowAnyAddress,
        securityContext: pki.trustingContext(),
      );
      final request = client.get(
        Uri.parse('https://localhost:${listener.port}/'),
      );
      unawaited(request.then((_) {}, onError: (_) {}));

      await listener.firstAccepted.timeout(const Duration(seconds: 5));
      client.close();

      await listener.allClosed.timeout(const Duration(seconds: 5));
    });

    test('refuses a certificate issued for another host name', () async {
      final server = await _serveOk(
        await pki.serverContextFor('other.example'),
      );
      addTearDown(server.close);
      final client = createGuardedHttpClient(
        isAllowedAddress: _allowAnyAddress,
        securityContext: pki.trustingContext(),
      );
      addTearDown(client.close);

      await expectLater(
        client.get(Uri.parse('https://localhost:${server.port}/')),
        throwsA(isA<HandshakeException>()),
      );
    });

    test('refuses a certificate from an untrusted issuer', () async {
      final server = await _serveOk(await pki.serverContextFor('localhost'));
      addTearDown(server.close);
      final client = createGuardedHttpClient(
        isAllowedAddress: _allowAnyAddress,
      );
      addTearDown(client.close);

      await expectLater(
        client.get(Uri.parse('https://localhost:${server.port}/')),
        throwsA(isA<HandshakeException>()),
      );
    });
  });
}
