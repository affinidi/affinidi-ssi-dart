import 'dart:async';
import 'dart:convert';

import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:ssi/src/credentials/proof/remote_context_loader.dart';
import 'package:ssi/src/util/http/network_address_policy.dart';
import 'package:ssi/src/util/http/remote_fetch.dart';
import 'package:ssi/ssi.dart';
import 'package:test/test.dart';

const _code = 'test_error';

/// A client that fails the test if any request is sent.
http.Client _noNetwork() => MockClient((request) async {
  fail('No request expected, got ${request.url}');
});

void main() {
  group('nonPublicHostReason', () {
    for (final host in [
      'localhost',
      'localhost.',
      'api.localhost',
      'printer.local',
      'metadata.google.internal',
      'router.home.arpa',
      'intranet',
      '127.0.0.1',
      '10.1.2.3',
      '172.16.0.1',
      '192.168.1.1',
      '169.254.169.254',
      '100.64.0.1',
      '0.0.0.0',
      '255.255.255.255',
      '::1',
      '[::1]',
      'fe80::1',
      'fc00::1',
      '::ffff:127.0.0.1',
      '64:ff9b::a9fe:a9fe',
      '2002:7f00:1::1',
      '64:ff9b:1::a00:1',
      '3fff::1',
      '3fff:fff::1',
      '2130706433',
      '0x7f.1',
      '0x7f.0.0.1',
      '0x7f000001',
      '0177.0.0.1',
      '127.1',
    ]) {
      test('refuses $host', () {
        expect(nonPublicHostReason(host), isNotNull);
      });
    }

    for (final host in [
      'example.com',
      'did.example.org',
      'w3id.org',
      '8.8.8.8',
      '2606:4700:4700::1111',
      '0x0.st',
      'ctx.0xcafe.io',
      '0x7f.example.com',
      '1.2.3.example',
    ]) {
      test('allows $host', () {
        expect(nonPublicHostReason(host), isNull);
      });
    }
  });

  group('fetchRemote', () {
    test('refuses plain http without sending a request', () async {
      await expectLater(
        fetchRemote(
          Uri.parse('http://example.com/did.json'),
          client: _noNetwork(),
          errorCode: _code,
        ),
        throwsA(isA<SsiException>()),
      );
    });

    test('refuses a private host without sending a request', () async {
      await expectLater(
        fetchRemote(
          Uri.parse('https://169.254.169.254/latest/meta-data'),
          client: _noNetwork(),
          errorCode: _code,
        ),
        throwsA(isA<SsiException>()),
      );
    });

    test('refuses user info in the URL', () async {
      await expectLater(
        fetchRemote(
          Uri.parse('https://user:pass@example.com/'),
          client: _noNetwork(),
          errorCode: _code,
        ),
        throwsA(isA<SsiException>()),
      );
    });

    test('follows an https redirect to a public host', () async {
      final client = MockClient((request) async {
        if (request.url.path == '/old') {
          return http.Response(
            '',
            302,
            headers: {'location': 'https://example.org/new'},
          );
        }
        return http.Response('ok', 200);
      });

      final response = await fetchRemote(
        Uri.parse('https://example.com/old'),
        client: client,
        errorCode: _code,
      );

      expect(response.body, 'ok');
      expect(response.url, Uri.parse('https://example.org/new'));
    });

    for (final target in [
      'http://example.org/downgrade',
      'https://127.0.0.1/internal',
      'https://localhost/internal',
    ]) {
      test('refuses a redirect to $target', () async {
        var requests = 0;
        final client = MockClient((request) async {
          requests++;
          return http.Response('', 301, headers: {'location': target});
        });

        await expectLater(
          fetchRemote(
            Uri.parse('https://example.com/'),
            client: client,
            errorCode: _code,
          ),
          throwsA(isA<SsiException>()),
        );
        expect(requests, 1, reason: 'the redirect target must not be fetched');
      });
    }

    test('stops after the maximum number of redirects', () async {
      var requests = 0;
      final client = MockClient((request) async {
        requests++;
        return http.Response(
          '',
          302,
          headers: {'location': 'https://example.com/r$requests'},
        );
      });

      await expectLater(
        fetchRemote(
          Uri.parse('https://example.com/'),
          client: client,
          errorCode: _code,
        ),
        throwsA(isA<SsiException>()),
      );
      expect(requests, defaultMaxRemoteRedirects + 1);
    });

    test('refuses a body larger than the limit', () async {
      final client = MockClient(
        (request) async => http.Response('x' * 2048, 200),
      );

      await expectLater(
        fetchRemote(
          Uri.parse('https://example.com/big'),
          client: client,
          maxBytes: 1024,
          errorCode: _code,
        ),
        throwsA(isA<SsiException>()),
      );
    });

    test('stops reading an undeclared body once it passes the limit', () async {
      var chunksRead = 0;
      // No Content-Length: only the running count while streaming can
      // catch this body. Each chunk is 400 bytes, so the third one crosses
      // the 1024-byte limit and the rest must never be pulled.
      late final StreamController<List<int>> source;
      Future<void> feed() async {
        for (var chunk = 0; chunk < 10; chunk++) {
          await Future<void>.delayed(Duration.zero);
          // The reader cancelled its subscription.
          if (!source.hasListener) return;
          chunksRead++;
          source.add(List.filled(400, 0x78));
        }
        await source.close();
      }

      source = StreamController<List<int>>(onListen: () => unawaited(feed()));
      final client = MockClient.streaming(
        (request, _) async => http.StreamedResponse(source.stream, 200),
      );

      await expectLater(
        fetchRemote(
          Uri.parse('https://example.com/chunked'),
          client: client,
          maxBytes: 1024,
          errorCode: _code,
        ),
        throwsA(
          isA<SsiException>().having(
            (e) => e.message,
            'message',
            contains('exceeds 1024 bytes'),
          ),
        ),
      );
      await Future<void>.delayed(const Duration(milliseconds: 10));
      expect(chunksRead, 3);
      expect(source.hasListener, isFalse);
    });

    test('refuses a declared Content-Length over the limit', () async {
      var bodyRead = false;
      final client = MockClient.streaming((request, _) async {
        return http.StreamedResponse(
          Stream.fromIterable([
            [1],
          ]).map((chunk) {
            bodyRead = true;
            return chunk;
          }),
          200,
          contentLength: 4096,
        );
      });

      await expectLater(
        fetchRemote(
          Uri.parse('https://example.com/big'),
          client: client,
          maxBytes: 1024,
          errorCode: _code,
        ),
        throwsA(
          isA<SsiException>().having(
            (e) => e.message,
            'message',
            contains('exceeds 1024 bytes'),
          ),
        ),
      );
      expect(bodyRead, isFalse, reason: 'the body must not be read');
    });

    test('times out a server that never answers', () async {
      final never = Completer<http.StreamedResponse>();
      final client = MockClient.streaming((request, _) => never.future);

      await expectLater(
        fetchRemote(
          Uri.parse('https://example.com/slow'),
          client: client,
          timeout: const Duration(milliseconds: 50),
          errorCode: _code,
        ),
        throwsA(
          isA<SsiException>()
              .having((e) => e.code, 'code', _code)
              .having((e) => e.message, 'message', contains('Timed out')),
        ),
      );
    });

    test('on timeout, aborts the request and cancels a stalled body', () async {
      final bodyCancelled = Completer<void>();
      final body = StreamController<List<int>>(
        onCancel: bodyCancelled.complete,
      );
      Future<void>? abortTrigger;
      final client = MockClient.streaming((request, _) async {
        abortTrigger = (request as http.Abortable).abortTrigger;
        body.add([1]);
        return http.StreamedResponse(body.stream, 200);
      });

      await expectLater(
        fetchRemote(
          Uri.parse('https://example.com/stalled'),
          client: client,
          timeout: const Duration(milliseconds: 50),
          errorCode: _code,
        ),
        throwsA(
          isA<SsiException>().having(
            (e) => e.message,
            'message',
            contains('Timed out'),
          ),
        ),
      );
      await abortTrigger!.timeout(const Duration(seconds: 1));
      await bodyCancelled.future.timeout(const Duration(seconds: 1));
    });

    test('refuses a body that is not valid UTF-8 when read as text', () async {
      final client = MockClient(
        (request) async => http.Response.bytes([0xff, 0xfe], 200),
      );

      final response = await fetchRemote(
        Uri.parse('https://example.com/binary'),
        client: client,
        errorCode: _code,
      );

      expect(() => response.body, throwsFormatException);
    });

    test('refuses a redirect without a Location header', () async {
      var requests = 0;
      final client = MockClient((request) async {
        requests++;
        return http.Response('', 302);
      });

      await expectLater(
        fetchRemote(
          Uri.parse('https://example.com/'),
          client: client,
          errorCode: _code,
        ),
        throwsA(
          isA<SsiException>().having(
            (e) => e.message,
            'message',
            contains('without a Location header'),
          ),
        ),
      );
      expect(requests, 1);
    });

    for (final target in [
      'https://other.example/next',
      'https://example.com:8443/next',
    ]) {
      test('drops caller headers on a redirect to $target', () async {
        final seen = <Uri, Map<String, String>>{};
        final client = MockClient((request) async {
          seen[request.url] = request.headers;
          if (request.url.path == '/start') {
            return http.Response('', 302, headers: {'location': target});
          }
          return http.Response('ok', 200);
        });

        await fetchRemote(
          Uri.parse('https://example.com/start'),
          client: client,
          headers: {'Authorization': 'Bearer secret', 'X-Custom': 'value'},
          errorCode: _code,
        );

        expect(seen, hasLength(2));
        final first = seen[Uri.parse('https://example.com/start')]!;
        expect(first['Authorization'], 'Bearer secret');
        final second = seen[Uri.parse(target)]!;
        expect(second.containsKey('Authorization'), isFalse);
        expect(second.containsKey('X-Custom'), isFalse);
      });
    }

    test('keeps caller headers on a same-origin redirect', () async {
      final seen = <String, Map<String, String>>{};
      final client = MockClient((request) async {
        seen[request.url.path] = request.headers;
        if (request.url.path == '/start') {
          return http.Response('', 302, headers: {'location': '/next'});
        }
        return http.Response('ok', 200);
      });

      await fetchRemote(
        Uri.parse('https://example.com/start'),
        client: client,
        headers: {'Authorization': 'Bearer secret'},
        errorCode: _code,
      );

      expect(seen['/next']!['Authorization'], 'Bearer secret');
    });

    test(
      'does not resend caller headers after the chain leaves the origin',
      () async {
        final seen = <Uri, Map<String, String>>{};
        final client = MockClient((request) async {
          seen[request.url] = request.headers;
          switch (request.url.toString()) {
            case 'https://example.com/start':
              return http.Response(
                '',
                302,
                headers: {'location': 'https://other.example/hop'},
              );
            case 'https://other.example/hop':
              return http.Response(
                '',
                302,
                headers: {'location': 'https://example.com/back'},
              );
          }
          return http.Response('ok', 200);
        });

        await fetchRemote(
          Uri.parse('https://example.com/start'),
          client: client,
          headers: {'Authorization': 'Bearer secret'},
          errorCode: _code,
        );

        expect(seen, hasLength(3));
        expect(
          seen[Uri.parse('https://example.com/back')]!.containsKey(
            'Authorization',
          ),
          isFalse,
        );
      },
    );

    test('returns non-2xx responses for the caller to handle', () async {
      final client = MockClient((request) async => http.Response('nope', 404));

      final response = await fetchRemote(
        Uri.parse('https://example.com/missing'),
        client: client,
        errorCode: _code,
      );

      expect(response.statusCode, 404);
      expect(response.isSuccess, isFalse);
    });
  });

  group('did:web resolution', () {
    for (final did in [
      'did:web:localhost',
      'did:web:127.0.0.1',
      'did:web:169.254.169.254:latest:meta-data',
      'did:web:intranet',
      'did:web:service.internal%3A8443',
    ]) {
      test('refuses $did before connecting', () async {
        await expectLater(
          DidWeb.resolve(did),
          throwsA(
            isA<SsiException>().having(
              (e) => e.code,
              'code',
              SsiExceptionType.invalidDidWeb.code,
            ),
          ),
        );
      });
    }
  });

  group('did:webvh downloads', () {
    test('refuses a non-https URL', () async {
      await expectLater(
        downloadDocument(
          Uri.parse('http://example.com/.well-known/did.jsonl'),
          client: _noNetwork(),
        ),
        throwsA(isA<SsiException>()),
      );
    });

    test('refuses a redirect to a private address', () async {
      final client = MockClient(
        (request) async => http.Response(
          '',
          307,
          headers: {'location': 'https://10.0.0.5/did.jsonl'},
        ),
      );

      await expectLater(
        downloadDocument(
          Uri.parse('https://example.com/.well-known/did.jsonl'),
          client: client,
        ),
        throwsA(isA<SsiException>()),
      );
    });
  });

  group('JSON-LD context loading', () {
    for (final url in [
      'http://example.com/context.jsonld',
      'https://127.0.0.1/context.jsonld',
      'https://metadata.google.internal/context',
    ]) {
      test('refuses $url', () async {
        await expectLater(
          loadRemoteContext(Uri.parse(url), null),
          throwsA(isA<SsiException>()),
        );
      });
    }

    const contextUrl = 'https://example.com/context';
    const jsonLd = '{"@context": {"name": "https://schema.org/name"}}';

    http.Response html({String? link, String body = '<html></html>'}) =>
        http.Response(
          body,
          200,
          headers: {
            'content-type': 'text/html',
            if (link != null) 'link': link,
          },
        );

    http.Response json(String body) => http.Response(
      body,
      200,
      headers: {'content-type': 'application/ld+json'},
    );

    test('refuses an HTML reply without a JSON-LD alternate', () async {
      final requested = <Uri>[];
      final client = MockClient((request) async {
        requested.add(request.url);
        return html();
      });

      await expectLater(
        loadRemoteContext(Uri.parse(contextUrl), null, client: client),
        throwsA(
          isA<SsiException>().having(
            (e) => e.message,
            'message',
            contains('not served as JSON'),
          ),
        ),
      );
      expect(requested, [Uri.parse(contextUrl)]);
    });

    test('follows only the alternate link typed as JSON-LD', () async {
      final requested = <Uri>[];
      final client = MockClient((request) async {
        requested.add(request.url);
        if (request.url.path == '/context') {
          return html(
            link:
                '<https://example.com/style.css>; rel="stylesheet", '
                '<https://example.com/page.html>; rel="alternate"; '
                'type="text/html", '
                '<https://example.com/context.jsonld>; rel="alternate"; '
                'type="application/ld+json"',
          );
        }
        return json(jsonLd);
      });

      final document = await loadRemoteContext(
        Uri.parse(contextUrl),
        null,
        client: client,
      );

      expect(requested, [
        Uri.parse(contextUrl),
        Uri.parse('https://example.com/context.jsonld'),
      ]);
      expect(
        document.documentUrl,
        Uri.parse('https://example.com/context.jsonld'),
      );
      expect(document.document, jsonDecode(jsonLd));
    });

    for (final link in [
      '<https://example.com/context.jsonld>',
      '<https://example.com/context.jsonld>; rel="alternate"',
      '<https://example.com/context.jsonld>; rel="describedby"; '
          'type="application/ld+json"',
    ]) {
      test('does not follow $link', () async {
        final requested = <Uri>[];
        final client = MockClient((request) async {
          requested.add(request.url);
          if (request.url.path == '/context') return html(link: link);
          return json(jsonLd);
        });

        await expectLater(
          loadRemoteContext(Uri.parse(contextUrl), null, client: client),
          throwsA(isA<SsiException>()),
        );
        expect(requested, [Uri.parse(contextUrl)]);
      });
    }

    test('counts both fetches against one size cap', () async {
      final firstBody = 'x' * (maxRemoteContextBytes - 10);
      final client = MockClient((request) async {
        if (request.url.path == '/context') {
          return html(
            body: firstBody,
            link:
                '<https://example.com/context.jsonld>; rel="alternate"; '
                'type="application/ld+json"',
          );
        }
        return json(jsonLd);
      });

      await expectLater(
        loadRemoteContext(Uri.parse(contextUrl), null, client: client),
        throwsA(
          isA<SsiException>().having(
            (e) => e.message,
            'message',
            contains('exceeds'),
          ),
        ),
      );
    });

    test(
      'a credential with a private context URL fails verification',
      () async {
        const issuerDid =
            'did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK';
        const privateContext = 'https://192.168.0.10/context.jsonld';
        final document = {
          '@context': [dmV2ContextUrl, privateContext],
          'type': ['VerifiableCredential'],
          'issuer': issuerDid,
          'credentialSubject': {'name': 'Alice'},
          'proof': {
            'type': 'DataIntegrityProof',
            'cryptosuite': 'eddsa-rdfc-2022',
            'proofPurpose': 'assertionMethod',
            'verificationMethod': '$issuerDid#${issuerDid.substring(8)}',
            'created': '2024-01-01T00:00:00Z',
            'proofValue': 'z1111',
          },
        };

        final result = await DataIntegrityEddsaRdfcVerifier(
          verifiesPresentation: false,
          issuerDid: issuerDid,
        ).verify(document);

        expect(result.isValid, isFalse);
        expect(
          result.errors.join(' '),
          allOf(
            contains('Failed to load remote context'),
            contains(privateContext),
          ),
        );
      },
    );
  });
}
