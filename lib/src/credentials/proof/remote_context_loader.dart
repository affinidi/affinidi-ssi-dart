import 'dart:convert';

import 'package:http/http.dart' as http;
import 'package:json_ld_processor/json_ld_processor.dart';

import '../../exceptions/json_ld_exception.dart';
import '../../exceptions/ssi_exception.dart';
import '../../exceptions/ssi_exception_type.dart';
import '../../util/http/remote_fetch.dart';

/// Largest JSON-LD context document fetched from the network.
const int maxRemoteContextBytes = 2 * 1024 * 1024;

/// Returns a JSON-LD document loader that serves a context from [cache]
/// first, then from [customLoader], and only then from the network through
/// [loadRemoteContext].
///
/// Any failure to load a context is reported as a
/// [RemoteContextLoadException] naming the URL, so every proof suite turns
/// an unreachable, refused, oversized or malformed context into the same
/// verification error.
Future<RemoteDocument> Function(Uri url, LoadDocumentOptions? options)
cachedContextLoader(
  Map<Uri, RemoteDocument> cache,
  Future<Map<String, dynamic>?> Function(Uri url) customLoader,
) => (Uri url, LoadDocumentOptions? options) async {
  final fromCache = cache[url];
  if (fromCache != null) return fromCache;

  final custom = await customLoader(url);
  if (custom != null) return RemoteDocument(document: custom);

  try {
    return await loadRemoteContext(url, options);
  } on SsiException catch (e) {
    // fetchRemote reports network errors, timeouts, refused hosts and
    // oversized or non-OK responses as SsiException.
    throw RemoteContextLoadException(uri: url, cause: e.message);
  } on FormatException catch (e) {
    throw RemoteContextLoadException(
      uri: url,
      cause: 'Invalid JSON response: ${e.message}',
    );
  }
};

/// Loads a JSON-LD context that is neither cached nor provided by a custom
/// document loader.
///
/// Context URLs come from the document being processed, which is untrusted,
/// so the fetch goes through [fetchRemote]: https only, public hosts only,
/// checked redirects and a size cap of [maxRemoteContextBytes]. Callers that
/// need other contexts (for example from a private host) can serve them
/// through a custom document loader.
///
/// A server that answers with something other than JSON may name the JSON-LD
/// form in a `Link` header entry with `rel="alternate"` and
/// `type="application/ld+json"`; that document is fetched instead. Both
/// fetches together stay within one time limit and one size cap.
///
/// [client] is used for the requests when given; otherwise [fetchRemote]
/// creates its guarded client.
Future<RemoteDocument> loadRemoteContext(
  Uri url,
  LoadDocumentOptions? options, {
  http.Client? client,
}) async {
  final elapsed = Stopwatch()..start();
  var response = await _fetch(
    url,
    client: client,
    maxBytes: maxRemoteContextBytes,
    timeout: defaultRemoteFetchTimeout,
  );

  final contentType = response.headers['content-type'] ?? '';
  if (!contentType.contains('json')) {
    final alternate = _jsonLdAlternateLink(response.headers['link']);
    if (alternate == null) {
      throw SsiException(
        message: 'Context $url is not served as JSON',
        code: SsiExceptionType.jsonLdProcessing.code,
      );
    }
    final bytesLeft = maxRemoteContextBytes - response.bodyBytes.length;
    final timeLeft = defaultRemoteFetchTimeout - elapsed.elapsed;
    if (bytesLeft <= 0 || timeLeft <= Duration.zero) {
      throw SsiException(
        message: 'Context $url exceeds the loading limits',
        code: SsiExceptionType.jsonLdProcessing.code,
      );
    }
    response = await _fetch(
      response.url.resolve(alternate),
      client: client,
      maxBytes: bytesLeft,
      timeout: timeLeft,
    );
  }

  return RemoteDocument(
    document: jsonDecode(response.body),
    documentUrl: response.url,
    contentType: response.headers['content-type'],
  );
}

Future<RemoteResponse> _fetch(
  Uri url, {
  required http.Client? client,
  required int maxBytes,
  required Duration timeout,
}) async {
  final response = await fetchRemote(
    url,
    client: client,
    headers: {'Accept': 'application/ld+json, application/json;q=0.9'},
    maxBytes: maxBytes,
    timeout: timeout,
    errorCode: SsiExceptionType.jsonLdProcessing.code,
  );
  if (!response.isSuccess) {
    throw SsiException(
      message: 'Document loading failed: ${response.statusCode}; $url',
      code: SsiExceptionType.jsonLdProcessing.code,
    );
  }
  return response;
}

/// Returns the target of the first `Link` header entry with
/// `rel="alternate"` and `type="application/ld+json"`, or `null`.
///
/// `package:http` joins repeated headers with commas, so entries are split
/// on commas outside `<...>` and quoted strings.
String? _jsonLdAlternateLink(String? linkHeader) {
  if (linkHeader == null) return null;
  for (final entry in _splitOutside(linkHeader, ',')) {
    final match = RegExp(r'^\s*<([^>]*)>(.*)$', dotAll: true).firstMatch(entry);
    if (match == null) continue;
    final params = <String, String>{};
    for (final param in _splitOutside(match.group(2)!, ';')) {
      final eq = param.indexOf('=');
      if (eq < 0) continue;
      final name = param.substring(0, eq).trim().toLowerCase();
      var value = param.substring(eq + 1).trim();
      if (value.length >= 2 && value.startsWith('"') && value.endsWith('"')) {
        value = value.substring(1, value.length - 1);
      }
      params.putIfAbsent(name, () => value);
    }
    final rels = (params['rel'] ?? '').toLowerCase().split(RegExp(r'\s+'));
    final type = (params['type'] ?? '').toLowerCase().trim();
    if (rels.contains('alternate') && type == 'application/ld+json') {
      return match.group(1);
    }
  }
  return null;
}

/// Splits [input] on [separator] where it is not inside `<...>` or a quoted
/// string.
List<String> _splitOutside(String input, String separator) {
  final parts = <String>[];
  final current = StringBuffer();
  var inAngle = false;
  var inQuote = false;
  for (var index = 0; index < input.length; index++) {
    final char = input[index];
    if (inQuote) {
      if (char == r'\' && index + 1 < input.length) {
        current
          ..write(char)
          ..write(input[++index]);
        continue;
      }
      if (char == '"') inQuote = false;
    } else if (inAngle) {
      if (char == '>') inAngle = false;
    } else if (char == '"') {
      inQuote = true;
    } else if (char == '<') {
      inAngle = true;
    } else if (char == separator) {
      parts.add(current.toString());
      current.clear();
      continue;
    }
    current.write(char);
  }
  parts.add(current.toString());
  return parts;
}
