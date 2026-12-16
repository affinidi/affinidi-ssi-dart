import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import 'package:http/http.dart' as http;

import '../../exceptions/ssi_exception.dart';
import 'guarded_client_stub.dart' if (dart.library.io) 'guarded_client_io.dart';
import 'network_address_policy.dart';

/// Default cap on a fetched response body (DID documents, contexts).
const int defaultMaxRemoteResponseBytes = 2 * 1024 * 1024;

/// Default number of redirects followed by [fetchRemote].
const int defaultMaxRemoteRedirects = 3;

/// Default total timeout for one [fetchRemote] call, redirects included.
const Duration defaultRemoteFetchTimeout = Duration(seconds: 30);

/// A response fetched by [fetchRemote].
class RemoteResponse {
  /// The final URL, after redirects.
  final Uri url;

  /// The HTTP status code of the final response.
  final int statusCode;

  /// The response headers, with lower-case names.
  final Map<String, String> headers;

  /// The response body.
  final Uint8List bodyBytes;

  /// Creates a [RemoteResponse].
  RemoteResponse({
    required this.url,
    required this.statusCode,
    required this.headers,
    required this.bodyBytes,
  });

  /// Whether the status code is 2xx.
  bool get isSuccess => statusCode >= 200 && statusCode < 300;

  /// The body decoded as UTF-8. Invalid byte sequences become U+FFFD, as
  /// they did when these documents were fetched with `package:http`
  /// directly; the JSON parser then refuses a damaged document.
  String get body => utf8.decode(bodyBytes, allowMalformed: true);
}

/// Checks that [url] may be fetched: HTTPS only, no user info, and a host
/// that names a public internet host.
///
/// Throws [SsiException] with [errorCode] if it may not.
void checkRemoteUrl(Uri url, {required String errorCode}) {
  if (!url.isScheme('https')) {
    throw SsiException(
      message: 'Refusing to fetch $url: only https URLs are allowed',
      code: errorCode,
    );
  }
  if (url.userInfo.isNotEmpty) {
    throw SsiException(
      message: 'Refusing to fetch a URL with user info',
      code: errorCode,
    );
  }
  final reason = nonPublicHostReason(url.host);
  if (reason != null) {
    throw SsiException(
      message: 'Refusing to fetch $url: $reason',
      code: errorCode,
    );
  }
}

/// Fetches [url] with a GET request for input that comes from untrusted data.
///
/// - Only `https` URLs to public hosts are fetched ([checkRemoteUrl]).
/// - Redirects are followed by hand, at most [maxRedirects] times, and every
///   target is checked like the first URL, so a redirect cannot downgrade to
///   plain HTTP or point at an internal host.
/// - [headers] are sent only to the origin (scheme, host and port) of [url].
///   Once a redirect leaves that origin, the rest of the chain goes without
///   them, even if it later returns, so a credential given for one host is
///   not handed to another.
/// - The body is read up to [maxBytes]; a larger body is an error.
/// - The whole exchange must finish within [timeout]. On timeout the
///   request is aborted and its body stream cancelled; a caller-supplied
///   [client] that does not support aborting may still finish sending the
///   request in the background.
///
/// When [client] is `null` a guarded client is created and closed: on
/// `dart:io` it also refuses host names that resolve to non-public
/// addresses. A caller that passes its own [client] is responsible for its
/// name resolution and connection policy; URL checks still apply.
///
/// In a browser the default client asks the platform to fail on redirects
/// (see `createGuardedHttpClient`), so a URL that redirects fails there with
/// a network error instead of being followed.
///
/// Non-2xx final responses are returned, not thrown. Throws [SsiException]
/// with [errorCode] on policy violations, network errors and timeouts.
Future<RemoteResponse> fetchRemote(
  Uri url, {
  http.Client? client,
  Map<String, String> headers = const {},
  int maxBytes = defaultMaxRemoteResponseBytes,
  int maxRedirects = defaultMaxRemoteRedirects,
  Duration timeout = defaultRemoteFetchTimeout,
  required String errorCode,
}) async {
  final ownsClient = client == null;
  final httpClient = client ?? createGuardedHttpClient();
  final abort = Completer<void>();
  try {
    return await _fetchFollowingRedirects(
      url,
      httpClient,
      headers,
      maxBytes,
      maxRedirects,
      errorCode,
      abort.future,
    ).timeout(timeout);
  } on SsiException {
    rethrow;
  } on TimeoutException {
    throw SsiException(message: 'Timed out fetching $url', code: errorCode);
  } catch (e) {
    throw SsiException(
      message: 'Failed to fetch $url',
      code: errorCode,
      originalMessage: e.toString(),
    );
  } finally {
    // Stops a request or body still in flight after a timeout or an error;
    // it has no effect on a request that already finished.
    if (!abort.isCompleted) abort.complete();
    if (ownsClient) httpClient.close();
  }
}

Future<RemoteResponse> _fetchFollowingRedirects(
  Uri url,
  http.Client client,
  Map<String, String> headers,
  int maxBytes,
  int maxRedirects,
  String errorCode,
  Future<void> abortTrigger,
) async {
  var current = url;
  var leftOrigin = false;
  for (var redirects = 0; ; redirects++) {
    checkRemoteUrl(current, errorCode: errorCode);

    final request = http.AbortableRequest(
      'GET',
      current,
      abortTrigger: abortTrigger,
    )..followRedirects = false;
    leftOrigin = leftOrigin || !_sameOrigin(current, url);
    if (!leftOrigin) request.headers.addAll(headers);
    final response = await client.send(request);

    if (_isRedirect(response.statusCode)) {
      // Release the connection without reading the body into memory.
      unawaited(response.stream.listen(null).cancel());
      final location = response.headers['location'];
      if (location == null || location.isEmpty) {
        throw SsiException(
          message: 'Redirect without a Location header from $current',
          code: errorCode,
        );
      }
      if (redirects >= maxRedirects) {
        throw SsiException(
          message: 'Too many redirects fetching $url',
          code: errorCode,
        );
      }
      current = current.resolve(location);
      continue;
    }

    final body = await _readCapped(
      response,
      maxBytes,
      current,
      errorCode,
      abortTrigger,
    );
    return RemoteResponse(
      url: current,
      statusCode: response.statusCode,
      headers: response.headers,
      bodyBytes: body,
    );
  }
}

bool _sameOrigin(Uri a, Uri b) =>
    a.scheme.toLowerCase() == b.scheme.toLowerCase() &&
    normalizeHost(a.host) == normalizeHost(b.host) &&
    a.port == b.port;

bool _isRedirect(int statusCode) =>
    statusCode == 301 ||
    statusCode == 302 ||
    statusCode == 303 ||
    statusCode == 307 ||
    statusCode == 308;

Future<Uint8List> _readCapped(
  http.StreamedResponse response,
  int maxBytes,
  Uri url,
  String errorCode,
  Future<void> abortTrigger,
) {
  final declared = response.contentLength;
  if (declared != null && declared > maxBytes) {
    unawaited(response.stream.listen(null).cancel());
    throw SsiException(
      message: 'Response from $url exceeds $maxBytes bytes',
      code: errorCode,
    );
  }

  final builder = BytesBuilder(copy: false);
  final result = Completer<Uint8List>();
  late final StreamSubscription<List<int>> subscription;
  subscription = response.stream.listen(
    (chunk) {
      if (builder.length + chunk.length > maxBytes) {
        unawaited(subscription.cancel());
        result.completeError(
          SsiException(
            message: 'Response from $url exceeds $maxBytes bytes',
            code: errorCode,
          ),
        );
        return;
      }
      builder.add(chunk);
    },
    onError: (Object error, StackTrace stackTrace) {
      if (!result.isCompleted) result.completeError(error, stackTrace);
    },
    onDone: () {
      if (!result.isCompleted) result.complete(builder.takeBytes());
    },
    cancelOnError: true,
  );
  // A client that ignores the abort trigger still has its body stream
  // cancelled, so a stalled body is not read after the caller gave up.
  unawaited(
    abortTrigger.then((_) {
      if (!result.isCompleted) unawaited(subscription.cancel());
    }),
  );
  return result.future;
}
