import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:http/http.dart' as http;
import 'package:http/io_client.dart';
import 'package:meta/meta.dart';

import 'network_address_policy.dart';

/// How long one connection attempt to one resolved address may take.
///
/// `HttpClient.connectionTimeout` is deliberately left unset: it would time
/// the whole connection task, across every address, and cut it off before an
/// address that never answers can be skipped for the next one. The caller
/// (`fetchRemote`) bounds the whole exchange.
const _defaultPerAddressConnectTimeout = Duration(seconds: 10);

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
/// [isAllowedAddress], [securityContext], [lookup] and
/// [perAddressConnectTimeout] exist for tests that run a local server: they
/// replace the public-address rule, the trusted roots, the DNS lookup and
/// the time allowed per address. Production code must not pass them.
http.Client createGuardedHttpClient({
  @visibleForTesting bool Function(List<int> rawAddress)? isAllowedAddress,
  @visibleForTesting SecurityContext? securityContext,
  @visibleForTesting
  Future<List<InternetAddress>> Function(String host)? lookup,
  @visibleForTesting Duration? perAddressConnectTimeout,
}) {
  final client = HttpClient(context: securityContext)
    ..findProxy = ((_) => 'DIRECT')
    ..connectionFactory = (url, proxyHost, proxyPort) =>
        _connectToCheckedAddress(
          url,
          isAllowedAddress ?? isPublicIpAddress,
          securityContext,
          lookup ?? InternetAddress.lookup,
          perAddressConnectTimeout ?? _defaultPerAddressConnectTimeout,
        );
  return IOClient(client);
}

Future<ConnectionTask<Socket>> _connectToCheckedAddress(
  Uri url,
  bool Function(List<int> rawAddress) isAllowedAddress,
  SecurityContext? securityContext,
  Future<List<InternetAddress>> Function(String host) lookup,
  Duration perAddressConnectTimeout,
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
  _ConnectAttempt? attempt;

  Future<Socket> connectToFirstReachable() async {
    Object? lastError;
    StackTrace? lastStackTrace;
    for (final address in addresses) {
      if (cancelled) break;
      final current = attempt = _ConnectAttempt();
      try {
        // Each address comes from the lookup above, so `address.host` is the
        // requested name: SNI and certificate checks use the host name while
        // the socket goes to the checked address. A connect that fails at
        // once for one address, for example with "network unreachable" for
        // an address family the machine lacks, also moves on to the next.
        final connecting = secure
            ? current.connectSecure(address, url.port, securityContext)
            : current.connect(address, url.port);
        return await connecting.timeout(
          perAddressConnectTimeout,
          onTimeout: () {
            current.abandon();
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
    attempt?.abandon();
  });
}

/// One connection attempt to one address, which can be abandoned at any
/// stage and then leaves no socket open.
///
/// For `https` the TCP connect and the TLS handshake run on raw sockets.
/// `SecureSocket.startConnect` cannot be used: its `cancel` only stops the
/// TCP connect, so a server that accepts TCP and never answers the TLS
/// handshake would keep the socket open after a timeout. Neither can
/// `SecureSocket.secure`, which takes the TCP socket away from its `Socket`
/// so that `destroy` no longer closes it. A [RawSocket] can be closed at any
/// point of the handshake.
class _ConnectAttempt {
  bool _abandoned = false;
  void Function()? _close;

  /// Closes whatever this attempt holds: a pending connect, a connected
  /// socket, or one in the middle of the TLS handshake. A socket that
  /// connects after this call is closed as soon as it arrives.
  void abandon() {
    _abandoned = true;
    _close?.call();
  }

  Future<Socket> connect(InternetAddress address, int port) async {
    final task = await Socket.startConnect(address, port);
    _close = task.cancel;
    if (_abandoned) task.cancel();
    final socket = await task.socket;
    _close = socket.destroy;
    if (_abandoned) {
      socket.destroy();
      throw const SocketException('Connection abandoned');
    }
    return socket;
  }

  Future<Socket> connectSecure(
    InternetAddress address,
    int port,
    SecurityContext? context,
  ) async {
    final task = await RawSocket.startConnect(address, port);
    _close = task.cancel;
    if (_abandoned) task.cancel();
    final tcp = await task.socket;
    _close = () => unawaited(tcp.close());
    if (_abandoned) {
      unawaited(tcp.close());
      throw const SocketException('Connection abandoned');
    }
    final tls = await RawSecureSocket.secure(
      tcp,
      host: address.host,
      context: context,
    );
    _close = () => unawaited(tls.close());
    if (_abandoned) {
      unawaited(tls.close());
      throw const SocketException('Connection abandoned');
    }
    return _RawSecureSocketAdapter(tls);
  }
}

/// A [SecureSocket] over a [RawSecureSocket], for [HttpClient].
///
/// dart:io has no public way to make a [SecureSocket] from a
/// [RawSecureSocket], and the handshake has to run on raw sockets (see
/// [_ConnectAttempt]). This class gives [HttpClient] the socket it expects
/// once the handshake is done.
///
/// Reads follow the subscriber's pause and resume. Each write waits until
/// the raw socket has taken all of it. After [destroy], or once the
/// connection has closed, writes are dropped, as they are by [Socket].
class _RawSecureSocketAdapter extends Stream<Uint8List>
    implements SecureSocket {
  final RawSecureSocket _raw;
  late final StreamController<Uint8List> _incoming;
  late final IOSink _sink;
  final _done = Completer<Object?>();
  Completer<void>? _writable;
  bool _closed = false;

  _RawSecureSocketAdapter(this._raw) {
    _raw
      ..readEventsEnabled = false
      ..writeEventsEnabled = false;
    _incoming = StreamController<Uint8List>(
      sync: true,
      onListen: _enableReads,
      onPause: _disableReads,
      onResume: _enableReads,
      onCancel: _disableReads,
    );
    _sink = IOSink(_RawSecureSocketWriter(this));
    _raw.listen(_onEvent, onError: _onError, onDone: _onClosed);
  }

  void _enableReads() {
    if (!_closed) _raw.readEventsEnabled = true;
  }

  void _disableReads() {
    if (!_closed) _raw.readEventsEnabled = false;
  }

  void _onEvent(RawSocketEvent event) {
    if (event == RawSocketEvent.read) {
      final data = _raw.read();
      if (data != null && !_incoming.isClosed) _incoming.add(data);
    } else if (event == RawSocketEvent.write) {
      _wakeWriter();
    } else if (event == RawSocketEvent.readClosed) {
      if (!_incoming.isClosed) unawaited(_incoming.close());
    } else if (event == RawSocketEvent.closed) {
      _onClosed();
    }
  }

  void _onError(Object error, StackTrace stackTrace) {
    if (!_incoming.isClosed) _incoming.addError(error, stackTrace);
    destroy();
  }

  void _onClosed() {
    _closed = true;
    _wakeWriter();
    if (!_incoming.isClosed) unawaited(_incoming.close());
    if (!_done.isCompleted) _done.complete(this);
  }

  void _wakeWriter() {
    final writable = _writable;
    _writable = null;
    writable?.complete();
  }

  Future<void> _write(List<int> data) async {
    var offset = 0;
    while (offset < data.length && !_closed) {
      try {
        offset += _raw.write(data, offset);
      } on SocketException {
        destroy();
        return;
      }
      if (offset < data.length && !_closed) {
        final writable = _writable = Completer<void>();
        _raw.writeEventsEnabled = true;
        await writable.future;
      }
    }
  }

  void _closeWrite() {
    if (!_closed) {
      try {
        _raw.shutdown(SocketDirection.send);
      } on SocketException {
        destroy();
      }
    }
    if (!_done.isCompleted) _done.complete(this);
  }

  @override
  StreamSubscription<Uint8List> listen(
    void Function(Uint8List event)? onData, {
    Function? onError,
    void Function()? onDone,
    bool? cancelOnError,
  }) => _incoming.stream.listen(
    onData,
    onError: onError,
    onDone: onDone,
    cancelOnError: cancelOnError,
  );

  @override
  void destroy() {
    if (_closed) return;
    unawaited(_raw.close());
    _onClosed();
  }

  @override
  Encoding get encoding => _sink.encoding;

  @override
  set encoding(Encoding value) => _sink.encoding = value;

  @override
  void add(List<int> data) => _sink.add(data);

  @override
  void addError(Object error, [StackTrace? stackTrace]) =>
      _sink.addError(error, stackTrace);

  @override
  Future<void> addStream(Stream<List<int>> stream) => _sink.addStream(stream);

  @override
  void write(Object? object) => _sink.write(object);

  @override
  void writeAll(Iterable<dynamic> objects, [String separator = '']) =>
      _sink.writeAll(objects, separator);

  @override
  void writeln([Object? object = '']) => _sink.writeln(object);

  @override
  void writeCharCode(int charCode) => _sink.writeCharCode(charCode);

  @override
  Future<void> flush() => _sink.flush();

  @override
  Future<void> close() => _sink.close();

  @override
  Future<Object?> get done => _done.future;

  @override
  bool setOption(SocketOption option, bool enabled) =>
      _raw.setOption(option, enabled);

  @override
  Uint8List getRawOption(RawSocketOption option) => _raw.getRawOption(option);

  @override
  void setRawOption(RawSocketOption option) => _raw.setRawOption(option);

  @override
  int get port => _raw.port;

  @override
  int get remotePort => _raw.remotePort;

  @override
  InternetAddress get address => _raw.address;

  @override
  InternetAddress get remoteAddress => _raw.remoteAddress;

  @override
  X509Certificate? get peerCertificate => _raw.peerCertificate;

  @override
  String? get selectedProtocol => _raw.selectedProtocol;

  @override
  void renegotiate({
    bool useSessionCache = true,
    bool requestClientCertificate = false,
    bool requireClientCertificate = false,
  }) => throw UnsupportedError('TLS renegotiation is not supported');
}

/// Writes what [IOSink] passes on to a [_RawSecureSocketAdapter].
class _RawSecureSocketWriter implements StreamConsumer<List<int>> {
  final _RawSecureSocketAdapter _socket;

  _RawSecureSocketWriter(this._socket);

  @override
  Future<void> addStream(Stream<List<int>> stream) async {
    try {
      await for (final chunk in stream) {
        await _socket._write(chunk);
      }
    } catch (_) {
      // An error added to the sink ends the connection, as it does for a
      // dart:io Socket; the reader then sees the socket close.
      _socket.destroy();
    }
  }

  @override
  Future<void> close() async => _socket._closeWrite();
}
