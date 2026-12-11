import 'dart:convert';

import 'package:json_ld_processor/json_ld_processor.dart';

import '../../exceptions/ssi_exception.dart';
import '../../exceptions/ssi_exception_type.dart';
import '../../util/http/remote_fetch.dart';

/// Largest JSON-LD context document fetched from the network.
const int maxRemoteContextBytes = 2 * 1024 * 1024;

/// Loads a JSON-LD context that is neither cached nor provided by a custom
/// document loader.
///
/// Context URLs come from the document being processed, which is untrusted,
/// so the fetch goes through [fetchRemote]: https only, public hosts only,
/// checked redirects and a size cap of [maxRemoteContextBytes]. Callers that
/// need other contexts (for example from a private host) can serve them
/// through a custom document loader.
Future<RemoteDocument> loadRemoteContext(
  Uri url,
  LoadDocumentOptions? options,
) async {
  var response = await _fetch(url);

  final contentType = response.headers['content-type'] ?? '';
  if (!contentType.contains('json')) {
    // A JSON-LD server may answer with HTML and point at the JSON-LD form
    // through a `Link: <...>; rel="alternate"` header.
    final alternate = _alternateLink(response.headers['link']);
    if (alternate == null) {
      throw SsiException(
        message: 'Context $url is not served as JSON',
        code: SsiExceptionType.jsonLdProcessing.code,
      );
    }
    response = await _fetch(response.url.resolve(alternate));
  }

  return RemoteDocument(
    document: jsonDecode(response.body),
    documentUrl: response.url,
    contentType: response.headers['content-type'],
  );
}

Future<RemoteResponse> _fetch(Uri url) async {
  final response = await fetchRemote(
    url,
    headers: {'Accept': 'application/ld+json, application/json;q=0.9'},
    maxBytes: maxRemoteContextBytes,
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

String? _alternateLink(String? linkHeader) {
  if (linkHeader == null) return null;
  final match = RegExp(r'<([^>]*)>').firstMatch(linkHeader);
  return match?.group(1);
}
