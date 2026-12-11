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
      '2130706433',
      '0x7f.1',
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
