import 'dart:io';

import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:ssi/ssi.dart';
import 'package:test/test.dart';

/// The DID a log belongs to, built from the SCID of its first entry.
/// Verification binds the log to the DID being resolved, so tests resolve the
/// log's own DID.
DidWebVhUrl _didUrlOf(DidWebVhLog log) => DidWebVhUrl.fromUrlString(
  'did:webvh:${log.entries.first.parameters.scid ?? 'QmScid123'}:example.com',
);

void main() {
  group('DidWebVhUrl parsing and properties', () {
    test('should parse valid did:webvh URL with SCID and domain', () {
      final didWebVh1 = DidWebVhUrl.fromUrlString(
        'did:webvh:scid123:example.com',
      );

      expect(didWebVh1.scheme, equals('did'));
      expect(didWebVh1.method, equals('webvh'));
      expect(didWebVh1.scid, equals('scid123'));
      expect(didWebVh1.encodedUrlString, equals('example.com'));
      expect(didWebVh1.toHttpsUrlString(), equals('https://example.com'));
      expect(
        didWebVh1.jsonLogFileHttpsUrlString,
        equals('https://example.com/.well-known/did.jsonl'),
      );
      expect(
        didWebVh1.witnessUrlString,
        equals('https://example.com/.well-known/did-witness.json'),
      );
      expect(
        didWebVh1.whoIsServiceHttpsUrlString,
        equals('https://example.com/.well-known/whois.vp'),
      );
    });

    test('should parse did:webvh URL with path', () {
      final didWebVh1 = DidWebVhUrl.fromUrlString(
        'did:webvh:scid456:example.com:api:v1',
      );

      expect(didWebVh1.scid, equals('scid456'));
      expect(
        didWebVh1.toHttpsUrlString(),
        equals('https://example.com/api/v1'),
      );
    });

    test('should parse did:webvh with encoded port', () {
      final didWebVh1 = DidWebVhUrl.fromUrlString(
        'did:webvh:scid789:example.com%3A8080',
      );

      expect(didWebVh1.scid, equals('scid789'));
      expect(
        Uri.parse(didWebVh1.toHttpsUrlString()).host,
        equals('example.com'),
      );
      expect(Uri.parse(didWebVh1.toHttpsUrlString()).port, equals(8080));
    });

    test('should parse did:webvh with query parameter versionId', () {
      final didWebVh1 = DidWebVhUrl.fromUrlString(
        'did:webvh:scid123:example.com?versionId=v1',
      );

      expect(didWebVh1.scid, equals('scid123'));
      expect(didWebVh1.queryParameters['versionId'], equals('v1'));
      final uriForDid = Uri.parse(didWebVh1.toHttpsUrlString());
      expect(uriForDid.host, equals('example.com'));
      expect(uriForDid.queryParameters.isEmpty, isTrue);
    });

    test('should parse did:webvh with query parameter versionTime', () {
      final didWebVh1 = DidWebVhUrl.fromUrlString(
        'did:webvh:scid123:example.com?versionTime=2023-01-01T00:00:00Z',
      );
      expect(didWebVh1.scid, equals('scid123'));
      expect(
        didWebVh1.queryParameters['versionTime'],
        equals('2023-01-01T00:00:00Z'),
      );
      final uriForDid = Uri.parse(didWebVh1.toHttpsUrlString());
      expect(uriForDid.host, equals('example.com'));
      expect(uriForDid.queryParameters.isEmpty, isTrue);
    });

    test('should parse did:webvh with query parameter versionNumber', () {
      final didWebVh1 = DidWebVhUrl.fromUrlString(
        'did:webvh:scid123:example.com?versionNumber=2',
      );

      expect(didWebVh1.scid, equals('scid123'));
      expect(didWebVh1.queryParameters['versionNumber'], equals('2'));
      final uriForDid = Uri.parse(didWebVh1.toHttpsUrlString());
      expect(uriForDid.host, equals('example.com'));
      expect(uriForDid.queryParameters.isEmpty, isTrue);
    });

    test('should parse did:webvh with fragment', () {
      final didWebVh1 = DidWebVhUrl.fromUrlString(
        'did:webvh:scid123:example.com#some_fragment',
      );

      expect(didWebVh1.scid, equals('scid123'));
      expect(didWebVh1.fragment, equals('some_fragment'));
      final uriForDid = Uri.parse(didWebVh1.toHttpsUrlString());
      expect(uriForDid.host, equals('example.com'));
      expect(uriForDid.hasFragment, isFalse);
    });

    test('should throw exception for unsupported DID method', () {
      expect(
        () => DidWebVhUrl.fromUrlString('did:web:example.com'),
        throwsA(
          isA<SsiException>().having(
            (e) => e.toString(),
            'message',
            contains('Unsupported DID method'),
          ),
        ),
      );
    });

    test(
      'should throw exception when multiple version query params provided',
      () {
        expect(
          () => DidWebVhUrl.fromUrlString(
            'did:webvh:scid123:example.com?versionId=v1&versionNumber=2',
          ),
          throwsA(
            isA<SsiException>().having(
              (e) => e.toString(),
              'message',
              contains('Only one of versionId, versionTime, or versionNumber'),
            ),
          ),
        );
      },
    );

    group('IP address validation', () {
      final invalidIpCases = [
        ('192.168.1.1', 'IPv4 address'),
        ('[::1]', 'bracketed IPv6'),
        ('192.168.1.1%3A8080', 'IPv4 with percent-encoded port'),
        ('127.0.0.1', 'localhost IPv4'),
        ('0.0.0.0', 'zero IPv4'),
        ('2130706433', 'IPv4 in decimal'),
        ('2130706433%3A8080', 'IPv4 in decimal with percent-encoded port'),
      ];

      for (final (domain, description) in invalidIpCases) {
        test('should throw FormatException when domain is $description', () {
          expect(
            () => DidWebVhUrl.fromUrlString('did:webvh:scid123:$domain'),
            throwsFormatException,
          );
        });
      }
    });

    group('domain format validation', () {
      final invalidDomainCases = [
        ('localhost', 'no dot'),
        ('example', 'single segment without dot'),
        ('...', 'only dots no alphanumeric'),
      ];

      for (final (domain, description) in invalidDomainCases) {
        test('should throw FormatException when domain has $description', () {
          expect(
            () => DidWebVhUrl.fromUrlString('did:webvh:scid123:$domain'),
            throwsFormatException,
          );
        });
      }
    });

    group('valid domain names', () {
      final validDomainCases = [
        ('example.com', 'simple domain'),
        ('192.168.1.1.example.com', 'domain starting with IP-like pattern'),
        ('sub.example.com', 'subdomain'),
        ('example.co.uk', 'multi-part TLD'),
        ('com.', 'tLD'),
        ('localhost.', 'localhost with trailing dot'),
        ('example.com:8080', 'domain with port'),
      ];

      for (final (domain, description) in validDomainCases) {
        test('should parse $description', () {
          final didWebVh = DidWebVhUrl.fromUrlString(
            'did:webvh:scid123:$domain',
          );
          expect(didWebVh.encodedUrlString, equals(domain));
        });
      }
    });
  });

  group('DidWebVhUrl.toDidUrlString', () {
    test('should convert URL back to DID string', () {
      const originalDidString = 'did:webvh:scid123:example.com';
      final didWebVh1 = DidWebVhUrl.fromUrlString(originalDidString);

      expect(didWebVh1.toDidUrlString(), equals(originalDidString));
    });

    test('should preserve port in DID conversion', () {
      const originalDidString = 'did:webvh:scid789:example.com%3A8080';
      final didWebVh1 = DidWebVhUrl.fromUrlString(originalDidString);

      expect(didWebVh1.toDidUrlString(), equals(originalDidString));
    });

    test('should preserve path in DID conversion', () {
      const originalDidString = 'did:webvh:scid456:example.com:api:v1';
      final didWebVh1 = DidWebVhUrl.fromUrlString(originalDidString);

      expect(didWebVh1.toDidUrlString(), equals(originalDidString));
    });
  });

  group('DidWebVhUrl.jsonLogFileHttpsUrlString', () {
    test('should generate URL with .well-known for root path', () {
      final didWebVh1 = DidWebVhUrl.fromUrlString(
        'did:webvh:scid123:example.com',
      );

      expect(
        didWebVh1.jsonLogFileHttpsUrlString,
        equals('https://example.com/.well-known/did.jsonl'),
      );
    });

    test('should generate URL with custom path', () {
      final didWebVh1 = DidWebVhUrl.fromUrlString(
        'did:webvh:scid123:example.com:api',
      );

      expect(
        didWebVh1.jsonLogFileHttpsUrlString,
        contains('https://example.com/api/did.jsonl'),
      );
    });

    test('should preserve port in JSON log URL', () {
      final didWebVh1 = DidWebVhUrl.fromUrlString(
        'did:webvh:scid789:example.com%3A8080',
      );

      expect(
        didWebVh1.jsonLogFileHttpsUrlString,
        contains('https://example.com:8080'),
      );
      expect(didWebVh1.jsonLogFileHttpsUrlString, endsWith('/did.jsonl'));
    });
  });

  group('DidWebVhUrl.downloadWebVhLog', () {
    test('should throw SsiException on network error 1', () async {
      final mockClient = MockClient((request) async {
        return http.Response('mock log data', 300);
      });
      final url = DidWebVhUrl.fromUrlString(
        'did:webvh:scid123:invalid-domain-that-does-not-exist.com',
      );

      expect(
        () => url.downloadWebVhLog(client: mockClient),
        throwsA(
          isA<SsiException>().having(
            (e) => e.toString(),
            'message',
            contains('HTTP 300 error fetching'),
          ),
        ),
      );
    });

    test('should throw SsiException on network error 2', () async {
      final mockClient = MockClient((request) async {
        throw http.ClientException('Failed to connect');
      });
      final url = DidWebVhUrl.fromUrlString(
        'did:webvh:scid123:invalid-domain-that-does-not-exist.com',
      );

      expect(
        () => url.downloadWebVhLog(client: mockClient),
        throwsA(
          isA<SsiException>().having(
            (e) => e.toString(),
            'message',
            contains('Failed to fetch'),
          ),
        ),
      );
    });
  });

  group('DidWebVhLogEntry', () {
    test('should parse valid log entry from JSON', () {
      final json = {
        'versionId': '1-QmHash123',
        'versionTime': '2024-04-05T07:32:58Z',
        'parameters': {
          'method': 'did:webvh:1.0',
          'scid': 'QmScid123',
          'updateKeys': ['z6MkKey1', 'z6MkKey2'],
          'portable': true,
          'ttl': 3600,
        },
        'state': {
          '@context': ['https://www.w3.org/ns/did/v1'],
          'id': 'did:webvh:QmScid123:example.com',
        },
        'proof': [
          {
            'type': 'DataIntegrityProof',
            'cryptosuite': 'eddsa-jcs-2022',
            'proofPurpose': 'assertionMethod',
            'verificationMethod': 'did:key:z6MkKey1',
            'proofValue': 'z5V1',
          },
        ],
      };

      final entry = DidWebVhLogEntry.fromJson(json);

      expect(entry.versionId, equals('1-QmHash123'));
      expect(entry.versionTime, equals(DateTime.parse('2024-04-05T07:32:58Z')));
      expect(entry.parameters.method, equals('did:webvh:1.0'));
      expect(entry.parameters.scid, equals('QmScid123'));
      expect(entry.parameters.updateKeys, equals(['z6MkKey1', 'z6MkKey2']));
      expect(entry.parameters.portable, equals(true));
      expect(entry.parameters.ttl, equals(3600));
      expect(entry.state.id, equals('did:webvh:QmScid123:example.com'));
      expect(entry.proof.length, equals(1));
      expect(entry.proof[0].type, equals('DataIntegrityProof'));
    });

    test('should serialize timestamps as whole-second UTC values', () {
      final entry = DidWebVhLogEntry.fromJson({
        'versionId': '1-QmHash123',
        'versionTime': '2024-04-05T07:32:58Z',
        'parameters': {'method': 'did:webvh:1.0'},
        'state': {
          '@context': ['https://www.w3.org/ns/did/v1'],
          'id': 'did:webvh:QmScid123:example.com',
        },
        'proof': [
          {
            'type': 'DataIntegrityProof',
            'cryptosuite': 'eddsa-jcs-2022',
            'proofPurpose': 'assertionMethod',
            'verificationMethod': 'did:key:z6MkKey1',
            'proofValue': 'z5V1',
            'created': '2024-04-05T07:32:58Z',
          },
        ],
      });

      final proof = DidWebVhLogEntryProof(
        type: 'DataIntegrityProof',
        cryptosuite: 'eddsa-jcs-2022',
        proofPurpose: 'assertionMethod',
        proofValue: 'z5V1',
        verificationMethod: 'did:key:z6MkKey1',
        created: DateTime.parse('2024-04-05T09:32:58.987+02:00'),
        expires: DateTime.parse('2024-04-05T10:32:58.456+02:00'),
      );

      expect(entry.toJson()['versionTime'], equals('2024-04-05T07:32:58Z'));
      expect(proof.toJson()['created'], equals('2024-04-05T07:32:58Z'));
      expect(proof.toJson()['expires'], equals('2024-04-05T08:32:58Z'));
    });

    test('should extract version number from versionId', () {
      final json = {
        'versionId': '42-QmHash123',
        'versionTime': '2024-04-05T07:32:58Z',
        'parameters': <dynamic, dynamic>{},
        'state': {
          '@context': ['https://www.w3.org/ns/did/v1'],
          'id': 'did:webvh:scid:example.com',
        },
        'proof': <Map<String, dynamic>>[],
      };

      final entry = DidWebVhLogEntry.fromJson(json);

      expect(entry.versionNumber, equals(42));
    });

    test('should handle optional parameters', () {
      final json = {
        'versionId': '1-QmHash',
        'versionTime': '2024-04-05T07:32:58Z',
        'parameters': {'method': 'did:webvh:1.0'},
        'state': {
          '@context': ['https://www.w3.org/ns/did/v1'],
          'id': 'did:webvh:scid:example.com',
        },
        'proof': <Map<String, dynamic>>[],
      };

      final entry = DidWebVhLogEntry.fromJson(json);

      expect(entry.parameters.method, equals('did:webvh:1.0'));
      expect(entry.parameters.scid, isNull);
      expect(entry.parameters.updateKeys, isNull);
      expect(entry.parameters.nextKeyHashes, isNull);
      expect(entry.parameters.witness, isNull);
      expect(entry.parameters.watchers, isNull);
      expect(entry.parameters.portable, isNull);
      expect(entry.parameters.deactivated, isNull);
      expect(entry.parameters.ttl, isNull);
    });

    test('should parse witness parameter as Map', () {
      final json = {
        'versionId': '1-QmHash',
        'versionTime': '2024-04-05T07:32:58Z',
        'parameters': {
          'method': 'did:webvh:1.0',
          'witness': {
            'threshold': 2,
            'witnesses': [
              {'id': 'did:key:z6Mk1'},
              {'id': 'did:key:z6Mk2'},
            ],
          },
        },
        'state': {
          '@context': ['https://www.w3.org/ns/did/v1'],
          'id': 'did:webvh:scid:example.com',
        },
        'proof': <Map<String, dynamic>>[],
      };

      final entry = DidWebVhLogEntry.fromJson(json);

      expect(entry.parameters.witness, isA<WitnessParameter>());
      expect(entry.parameters.witness?.threshold, equals(2));
      expect(entry.parameters.witness?.witnesses, isA<List<Witness>>());
    });

    test('should parse watchers as List of Strings', () {
      final json = {
        'versionId': '1-QmHash',
        'versionTime': '2024-04-05T07:32:58Z',
        'parameters': {
          'method': 'did:webvh:1.0',
          'watchers': [
            'https://watcher1.example.com',
            'https://watcher2.example.com',
          ],
        },
        'state': {
          '@context': ['https://www.w3.org/ns/did/v1'],
          'id': 'did:webvh:scid:example.com',
        },
        'proof': <Map<String, dynamic>>[],
      };

      final entry = DidWebVhLogEntry.fromJson(json);

      expect(entry.parameters.watchers, isA<List<String>>());
      expect(entry.parameters.watchers?.length, equals(2));
      expect(
        entry.parameters.watchers?[0],
        equals('https://watcher1.example.com'),
      );
    });

    test('should parse multiple proofs', () {
      final json = {
        'versionId': '1-QmHash',
        'versionTime': '2024-04-05T07:32:58Z',
        'parameters': <dynamic, dynamic>{},
        'state': {
          '@context': <String>['https://www.w3.org/ns/did/v1'],
          'id': 'did:webvh:scid:example.com',
        },
        'proof': [
          {
            'type': 'DataIntegrityProof',
            'proofValue': 'z5V1',
            'cryptosuite': 'eddsa-jcs-2022',
            'proofPurpose': 'assertionMethod',
            'verificationMethod': 'did:key:z6MkKey1',
          },
          {
            'type': 'DataIntegrityProof',
            'proofValue': 'z5V2',
            'cryptosuite': 'eddsa-jcs-2022',
            'proofPurpose': 'assertionMethod',
            'verificationMethod': 'did:key:z6MkKey2',
          },
        ],
      };

      final entry = DidWebVhLogEntry.fromJson(json);

      expect(entry.proof.length, equals(2));
      expect(entry.proof[0].proofValue, equals('z5V1'));
      expect(entry.proof[1].proofValue, equals('z5V2'));
    });

    test('should throw error when versionId is missing', () {
      final json = {
        'versionTime': '2024-04-05T07:32:58Z',
        'parameters': <dynamic, dynamic>{},
        'state': {
          '@context': <String>['https://www.w3.org/ns/did/v1'],
          'id': 'did:webvh:scid:example.com',
        },
        'proof': <Map<String, dynamic>>[],
      };

      expect(() => DidWebVhLogEntry.fromJson(json), throwsA(isA<TypeError>()));
    });

    test('should throw error when versionTime is missing', () {
      final json = {
        'versionId': '1-QmHash',
        'parameters': <dynamic, dynamic>{},
        'state': {
          '@context': <String>['https://www.w3.org/ns/did/v1'],
          'id': 'did:webvh:scid:example.com',
        },
        'proof': <Map<String, dynamic>>[],
      };

      expect(() => DidWebVhLogEntry.fromJson(json), throwsA(isA<TypeError>()));
    });

    test('should throw error when parameters is missing', () {
      final json = {
        'versionId': '1-QmHash',
        'versionTime': '2024-04-05T07:32:58Z',
        'state': {
          '@context': <String>['https://www.w3.org/ns/did/v1'],
          'id': 'did:webvh:scid:example.com',
        },
        'proof': <Map<String, dynamic>>[],
      };

      expect(() => DidWebVhLogEntry.fromJson(json), throwsA(isA<TypeError>()));
    });

    test('should throw error when state is missing', () {
      final json = {
        'versionId': '1-QmHash',
        'versionTime': '2024-04-05T07:32:58Z',
        'parameters': <dynamic, dynamic>{},
        'proof': <Map<String, dynamic>>[],
      };

      expect(() => DidWebVhLogEntry.fromJson(json), throwsA(isA<TypeError>()));
    });

    test('should throw error when proof is missing', () {
      final json = {
        'versionId': '1-QmHash',
        'versionTime': '2024-04-05T07:32:58Z',
        'parameters': <dynamic, dynamic>{},
        'state': {
          '@context': <String>['https://www.w3.org/ns/did/v1'],
          'id': 'did:webvh:scid:example.com',
        },
      };

      expect(() => DidWebVhLogEntry.fromJson(json), throwsA(isA<TypeError>()));
    });

    test('should throw SsiException when versionTime has invalid format', () {
      final json = {
        'versionId': '1-QmHash',
        'versionTime': 'invalid-datetime-format',
        'parameters': <dynamic, dynamic>{},
        'state': {
          '@context': <String>['https://www.w3.org/ns/did/v1'],
          'id': 'did:webvh:scid:example.com',
        },
        'proof': <Map<String, dynamic>>[],
      };

      expect(
        () => DidWebVhLogEntry.fromJson(json),
        throwsA(
          isA<SsiDidResolutionException>().having(
            (e) => e.toString(),
            'message',
            contains('Invalid DID WebVh Log Entry versionTime format.'),
          ),
        ),
      );
    });

    test('should throw SsiException when versionTime is missing timezone', () {
      final json = {
        'versionId': '1-QmHash',
        'versionTime': '2024-04-05T07:32:58',
        'parameters': <dynamic, dynamic>{},
        'state': {
          '@context': <String>['https://www.w3.org/ns/did/v1'],
          'id': 'did:webvh:scid:example.com',
        },
        'proof': <Map<String, dynamic>>[],
      };

      expect(
        () => DidWebVhLogEntry.fromJson(json),
        throwsA(
          isA<SsiDidResolutionException>().having(
            (e) => e.toString(),
            'message',
            contains('Invalid DID WebVh Log Entry versionTime format.'),
          ),
        ),
      );
    });

    test(
      'should throw SsiException when versionTime has fractional seconds',
      () {
        final json = {
          'versionId': '1-QmHash',
          'versionTime': '2024-04-05T07:32:58.123Z',
          'parameters': <dynamic, dynamic>{},
          'state': {
            '@context': <String>['https://www.w3.org/ns/did/v1'],
            'id': 'did:webvh:scid:example.com',
          },
          'proof': <Map<String, dynamic>>[],
        };

        expect(
          () => DidWebVhLogEntry.fromJson(json),
          throwsA(
            isA<SsiDidResolutionException>().having(
              (e) => e.toString(),
              'message',
              contains('Invalid DID WebVh Log Entry versionTime format.'),
            ),
          ),
        );
      },
    );

    test(
      'should throw FormatException when proof timestamp has fractional seconds',
      () {
        expect(
          () => DidWebVhLogEntryProof.fromJson({
            'type': 'DataIntegrityProof',
            'cryptosuite': 'eddsa-jcs-2022',
            'proofPurpose': 'assertionMethod',
            'verificationMethod': 'did:key:z6MkKey1',
            'proofValue': 'z5V1',
            'created': '2024-04-05T07:32:58.123Z',
          }),
          throwsA(isA<FormatException>()),
        );
      },
    );
  });

  group('DidWebVhLog', () {
    test('should parse valid JSON Lines with single entry', () {
      final jsonLines = '''
{"versionId":"1-QmHash","versionTime":"2024-04-05T07:32:58Z","parameters":{"method":"did:webvh:1.0"},"state":{"@context": ["https://www.w3.org/ns/did/v1"],"id":"did:webvh:scid:example.com"},"proof":[]}
''';

      final log = DidWebVhLog.fromJsonLines(jsonLines);

      expect(log.entries.length, equals(1));
      expect(log.entries[0].versionId, equals('1-QmHash'));
      expect(log.entries[0].versionNumber, equals(1));
    });

    test('should parse multiple log entries', () {
      final jsonLines = '''
{"versionId":"1-QmHash1","versionTime":"2024-04-05T07:32:58Z","parameters":{"method":"did:webvh:1.0","scid":"QmScid"},"state":{"@context": ["https://www.w3.org/ns/did/v1"],"id":"did:webvh:QmScid:example.com"},"proof":[{"type":"DataIntegrityProof","cryptosuite":"eddsa-jcs-2022","proofPurpose":"assertionMethod","verificationMethod":"did:key:z6MkKey1","proofValue":"z5V1"}]}
{"versionId":"2-QmHash2","versionTime":"2024-04-05T08:00:00Z","parameters":{},"state":{"@context": ["https://www.w3.org/ns/did/v1"],"id":"did:webvh:QmScid:example.com"},"proof":[{"type":"DataIntegrityProof","cryptosuite":"eddsa-jcs-2022","proofPurpose":"assertionMethod","verificationMethod":"did:key:z6MkKey1","proofValue":"z5V1"}]}
{"versionId":"3-QmHash3","versionTime":"2024-04-05T09:00:00Z","parameters":{},"state":{"@context": ["https://www.w3.org/ns/did/v1"],"id":"did:webvh:QmScid:example.com"},"proof":[{"type":"DataIntegrityProof","cryptosuite":"eddsa-jcs-2022","proofPurpose":"assertionMethod","verificationMethod":"did:key:z6MkKey1","proofValue":"z5V1"}]}
''';

      final log = DidWebVhLog.fromJsonLines(jsonLines);

      expect(log.entries.length, equals(3));
      expect(log.entries[0].versionNumber, equals(1));
      expect(log.entries[1].versionNumber, equals(2));
      expect(log.entries[2].versionNumber, equals(3));
      expect(log.entries[1].parameters.method, isNull);
      expect(log.entries[2].parameters.method, isNull);
    });

    test('should handle empty lines in JSON Lines', () {
      final jsonLines = '''
{"versionId":"1-QmHash1","versionTime":"2024-04-05T07:32:58Z","parameters":{"method":"did:webvh:1.0"},"state":{"@context": ["https://www.w3.org/ns/did/v1"],"id":"did:webvh:scid:example.com"},"proof":[]}

{"versionId":"2-QmHash2","versionTime":"2024-04-05T08:00:00Z","parameters":{},"state":{"@context": ["https://www.w3.org/ns/did/v1"],"id":"did:webvh:scid:example.com"},"proof":[]}

''';

      final log = DidWebVhLog.fromJsonLines(jsonLines);

      expect(log.entries.length, equals(2));
      expect(
        log.entries[0].versionTime,
        equals(DateTime.parse('2024-04-05T07:32:58Z')),
      );
      expect(
        log.entries[1].versionTime,
        equals(DateTime.parse('2024-04-05T08:00:00Z')),
      );
    });

    test('should parse log with complete parameters', () {
      final jsonLines = '''
{"versionId":"1-QmHash","versionTime":"2024-04-05T07:32:58Z","parameters":{"method":"did:webvh:1.0","scid":"QmScid","updateKeys":["z6MkKey1"],"nextKeyHashes":["QmHash1"],"witness":{"threshold":1,"witnesses":[{"id":"did:key:z6Mk1"}]},"watchers":["https://watcher.com"],"portable":true,"deactivated":false,"ttl":7200},"state":{"@context": ["https://www.w3.org/ns/did/v1"],"id":"did:webvh:QmScid:example.com"},"proof":[{"type":"DataIntegrityProof","cryptosuite":"eddsa-jcs-2022","proofPurpose":"assertionMethod","verificationMethod":"did:key:z6MkKey1","proofValue":"z5V1"}]}
''';

      final log = DidWebVhLog.fromJsonLines(jsonLines);

      expect(log.entries.length, equals(1));
      final entry = log.entries[0];
      expect(entry.parameters.method, equals('did:webvh:1.0'));
      expect(entry.parameters.scid, equals('QmScid'));
      expect(entry.parameters.updateKeys?.length, equals(1));
      expect(entry.parameters.nextKeyHashes?.length, equals(1));
      expect(entry.parameters.witness!.threshold!, equals(1));
      expect(entry.parameters.watchers?.length, equals(1));
      expect(entry.parameters.portable, equals(true));
      expect(entry.parameters.deactivated, equals(false));
      expect(entry.parameters.ttl, equals(7200));
    });

    test('should handle log with deactivated DID', () {
      final jsonLines = '''
{"versionId":"5-QmHash","versionTime":"2024-04-05T10:00:00Z","parameters":{"deactivated":true},"state":{"@context": ["https://www.w3.org/ns/did/v1"],"id":"did:webvh:scid:example.com"},"proof":[]}
''';

      final log = DidWebVhLog.fromJsonLines(jsonLines);

      expect(log.entries.length, equals(1));
      expect(log.entries[0].parameters.deactivated, equals(true));
    });

    test('should preserve order of entries', () {
      final jsonLines = '''
{"versionId":"1-QmHash1","versionTime":"2024-01-01T00:00:00Z","parameters":{"method":"did:webvh:1.0"},"state":{"@context": ["https://www.w3.org/ns/did/v1"],"id":"did:webvh:scid:example.com"},"proof":[]}
{"versionId":"2-QmHash2","versionTime":"2024-02-01T00:00:00Z","parameters":{},"state":{"@context": ["https://www.w3.org/ns/did/v1"],"id":"did:webvh:scid:example.com"},"proof":[]}
{"versionId":"3-QmHash3","versionTime":"2024-03-01T00:00:00Z","parameters":{},"state":{"@context": ["https://www.w3.org/ns/did/v1"],"id":"did:webvh:scid:example.com"},"proof":[]}
''';

      final log = DidWebVhLog.fromJsonLines(jsonLines);

      expect(
        log.entries[0].versionTime,
        equals(DateTime.parse('2024-01-01T00:00:00Z')),
      );
      expect(
        log.entries[1].versionTime,
        equals(DateTime.parse('2024-02-01T00:00:00Z')),
      );
      expect(
        log.entries[2].versionTime,
        equals(DateTime.parse('2024-03-01T00:00:00Z')),
      );
    });

    test('should parse empty JSON Lines as empty log', () {
      final jsonLines = '';

      final log = DidWebVhLog.fromJsonLines(jsonLines);

      expect(log.entries.length, equals(0));
    });

    test('should handle whitespace-only lines', () {
      final jsonLines = '''
{"versionId":"1-QmHash","versionTime":"2024-04-05T07:32:58Z","parameters":{"method":"did:webvh:1.0"},"state":{"@context": ["https://www.w3.org/ns/did/v1"],"id":"did:webvh:scid:example.com"},"proof":[]}


{"versionId":"2-QmHash","versionTime":"2024-04-05T08:00:00Z","parameters":{},"state":{"@context": ["https://www.w3.org/ns/did/v1"],"id":"did:webvh:scid:example.com"},"proof":[]}
''';

      final log = DidWebVhLog.fromJsonLines(jsonLines);

      expect(log.entries.length, equals(2));
      expect(
        log.entries[0].versionTime,
        equals(DateTime.parse('2024-04-05T07:32:58Z')),
      );
      expect(
        log.entries[1].versionTime,
        equals(DateTime.parse('2024-04-05T08:00:00Z')),
      );
    });

    test(
      'should throw SsiException when verify is called with unsupported webvh version',
      () {
        final jsonLines = '''
{"versionId":"1-QmHash","versionTime":"2024-04-05T07:32:58Z","parameters":{"method":"did:webvh:2.0","scid":"QmScid123","updateKeys":["z6MkKey1"]},"state":{"@context": ["https://www.w3.org/ns/did/v1"],"id":"did:webvh:QmScid123:example.com"},"proof":[]}
''';

        final log = DidWebVhLog.fromJsonLines(jsonLines);

        expect(
          () async => await log.verify(
            options: DidWebVhResolutionOptions(resolvingDidUrl: _didUrlOf(log)),
          ),
          throwsA(
            isA<SsiException>().having(
              (e) => e.toString(),
              'message',
              contains('Only did:webvh:1.0 method is supported'),
            ),
          ),
        );
      },
    );

    test(
      'should throw SsiException when verify is called with non-sequential version numbers - 4',
      () {
        final jsonLines = '''
{"versionId":"1-QmVPmCDEjUSaENdG1yxk9NgY7igSwqwHzk2cYNVxZr1QPr","versionTime":"2025-07-13T23:43:58Z","parameters":{"method":"did:webvh:1.0","scid":"Qmd1FCL9Vj2vJ433UDfC9MBstK6W6QWSQvYyeNn8va2fai","updateKeys":["z6MkrA8fQayUTmk7E6dfY9N865vJcX5ZkQAKkDPGm1TXiXME","z6MkuyEmpLCctNgEuz53V1tbLfLXdE3HBVjg1ReNwk3UDunz"],"portable":true,"nextKeyHashes":["QmZZmfw1J2Addwy5JSAobLEjvy5dVSNj1bxpfsaebseSwx","QmWZKGATFXYRPdmhpaJcGPBMo9S6iEaDzbBJN4w4wxvhmg","QmVYgnhRF6n9P2b5vw6E2sDBBVWhYHuQ8L37yDDDtMkr1S"],"witness":{"threshold":3,"witnesses":[{"id":"did:key:z6Mkih1iaNrtSYkynhqsVBCsetmGpv1YnANyzGZHzZSZJeG1"},{"id":"did:key:z6MkqmMLmWAMs357diZ4wYJMEVwEsPjau8X5BktJNTRtTWEv"},{"id":"did:key:z6MkoWf85ozvizXJUqfb3CrzXTDVYRQkkhHDa29GErDivZ7U"},{"id":"did:key:z6MkknMS6hC8bWwpHFax1uBkHYzjd4qyaQJB3es12d12mTYH"}]},"watchers":["https://watcher1.affinidi.com/"],"ttl":300},"state":{"@context":["https://www.w3.org/ns/did/v1"],"assertionMethod":["did:webvh:Qmd1FCL9Vj2vJ433UDfC9MBstK6W6QWSQvYyeNn8va2fai:identity.foundation:didwebvh-implementations:implementations:affinidi-didwebvh-rs#key-0"],"authentication":["did:webvh:Qmd1FCL9Vj2vJ433UDfC9MBstK6W6QWSQvYyeNn8va2fai:identity.foundation:didwebvh-implementations:implementations:affinidi-didwebvh-rs#key-0"],"id":"did:webvh:Qmd1FCL9Vj2vJ433UDfC9MBstK6W6QWSQvYyeNn8va2fai:identity.foundation:didwebvh-implementations:implementations:affinidi-didwebvh-rs","keyAgreement":["did:webvh:Qmd1FCL9Vj2vJ433UDfC9MBstK6W6QWSQvYyeNn8va2fai:identity.foundation:didwebvh-implementations:implementations:affinidi-didwebvh-rs#key-0"],"verificationMethod":[{"controller":"did:webvh:Qmd1FCL9Vj2vJ433UDfC9MBstK6W6QWSQvYyeNn8va2fai:identity.foundation:didwebvh-implementations:implementations:affinidi-didwebvh-rs","id":"did:webvh:Qmd1FCL9Vj2vJ433UDfC9MBstK6W6QWSQvYyeNn8va2fai:identity.foundation:didwebvh-implementations:implementations:affinidi-didwebvh-rs#key-0","publicKeyMultibase":"z6MkmCx6AZNHKfJLZtdtWsPMWx26foZ8B6orqVqHwUEFsEWV","type":"Multikey"}]},"proof":[{"type":"DataIntegrityProof","cryptosuite":"eddsa-jcs-2022","created":"2025-07-13T23:43:58Z","verificationMethod":"did:key:z6MkrA8fQayUTmk7E6dfY9N865vJcX5ZkQAKkDPGm1TXiXME#z6MkrA8fQayUTmk7E6dfY9N865vJcX5ZkQAKkDPGm1TXiXME","proofPurpose":"assertionMethod","proofValue":"z2A5qRuCf83hz2KPJJ7nydCgumfBujPjKbHemqWQMNmy6UWcshbx6sA5XB4RctvbCeLp1vFRKcbnxjs7k3iEEomsj"}]}
{"versionId":"3-QmUCFFYYGBJhzZqyouAtvRJ7ULdd8FqSUvwb61FPTMH1Aj","versionTime":"2025-07-13T23:44:37Z","parameters":{"updateKeys":["z6MkwdX9kWL4qkZiQ1oG73WCKgWjcyCBX94EFF1PdeKoPEL7"],"nextKeyHashes":["QmfEfCsT5jfUc7YVHXXTTns3iB8PZyV9EZmuMRdeGxUmy8","QmXD1PK9KTmKz8roHfBkUFLS3h4Ha6NsrBVgdE8ARKWYyj","QmWNN2LiGANCwzBVf7r5ghB846wjCwSUtt6hsA16fSBLpW"],"ttl":60},"state":{"@context":["https://www.w3.org/ns/did/v1"],"assertionMethod":["did:webvh:Qmd1FCL9Vj2vJ433UDfC9MBstK6W6QWSQvYyeNn8va2fai:identity.foundation:didwebvh-implementations:implementations:affinidi-didwebvh-rs#key-0"],"authentication":["did:webvh:Qmd1FCL9Vj2vJ433UDfC9MBstK6W6QWSQvYyeNn8va2fai:identity.foundation:didwebvh-implementations:implementations:affinidi-didwebvh-rs#key-0"],"id":"did:webvh:Qmd1FCL9Vj2vJ433UDfC9MBstK6W6QWSQvYyeNn8va2fai:identity.foundation:didwebvh-implementations:implementations:affinidi-didwebvh-rs","keyAgreement":["did:webvh:Qmd1FCL9Vj2vJ433UDfC9MBstK6W6QWSQvYyeNn8va2fai:identity.foundation:didwebvh-implementations:implementations:affinidi-didwebvh-rs#key-0"],"verificationMethod":[{"controller":"did:webvh:Qmd1FCL9Vj2vJ433UDfC9MBstK6W6QWSQvYyeNn8va2fai:identity.foundation:didwebvh-implementations:implementations:affinidi-didwebvh-rs","id":"did:webvh:Qmd1FCL9Vj2vJ433UDfC9MBstK6W6QWSQvYyeNn8va2fai:identity.foundation:didwebvh-implementations:implementations:affinidi-didwebvh-rs#key-0","publicKeyMultibase":"z6MkmCx6AZNHKfJLZtdtWsPMWx26foZ8B6orqVqHwUEFsEWV","type":"Multikey"}]},"proof":[{"type":"DataIntegrityProof","cryptosuite":"eddsa-jcs-2022","created":"2025-07-13T23:44:37Z","verificationMethod":"did:key:z6MkwdX9kWL4qkZiQ1oG73WCKgWjcyCBX94EFF1PdeKoPEL7#z6MkwdX9kWL4qkZiQ1oG73WCKgWjcyCBX94EFF1PdeKoPEL7","proofPurpose":"assertionMethod","proofValue":"z3XG4m5mHcJLhdWCw9rxaGKf8u55rbhKfUDVkrQTQAyZ5NuC8fiKsrxh8BJ8fuQMQ3bkPkSuV2mYp2aYTc1WhxwyE"}]}
''';

        final log = DidWebVhLog.fromJsonLines(jsonLines);

        expect(
          () async => await log.verify(
            options: DidWebVhResolutionOptions(
              resolvingDidUrl: _didUrlOf(log),
              skipResolvedDidDocScidVerification: true,
              skipProofVerification: true,
            ),
          ),
          throwsA(
            isA<SsiException>().having(
              (e) => e.toString(),
              'message',
              contains('Invalid version number sequence'),
            ),
          ),
        );
      },
    );

    test(
      'should throw SsiException when verify is called with non-sequential version numbers - 3',
      () {
        final jsonLines = '''
{"versionId":"0-QmVPmCDEjUSaENdG1yxk9NgY7igSwqwHzk2cYNVxZr1QPr","versionTime":"2025-07-13T23:43:58Z","parameters":{"method":"did:webvh:1.0","scid":"Qmd1FCL9Vj2vJ433UDfC9MBstK6W6QWSQvYyeNn8va2fai","updateKeys":["z6MkrA8fQayUTmk7E6dfY9N865vJcX5ZkQAKkDPGm1TXiXME","z6MkuyEmpLCctNgEuz53V1tbLfLXdE3HBVjg1ReNwk3UDunz"],"portable":true,"nextKeyHashes":["QmZZmfw1J2Addwy5JSAobLEjvy5dVSNj1bxpfsaebseSwx","QmWZKGATFXYRPdmhpaJcGPBMo9S6iEaDzbBJN4w4wxvhmg","QmVYgnhRF6n9P2b5vw6E2sDBBVWhYHuQ8L37yDDDtMkr1S"],"witness":{"threshold":3,"witnesses":[{"id":"did:key:z6Mkih1iaNrtSYkynhqsVBCsetmGpv1YnANyzGZHzZSZJeG1"},{"id":"did:key:z6MkqmMLmWAMs357diZ4wYJMEVwEsPjau8X5BktJNTRtTWEv"},{"id":"did:key:z6MkoWf85ozvizXJUqfb3CrzXTDVYRQkkhHDa29GErDivZ7U"},{"id":"did:key:z6MkknMS6hC8bWwpHFax1uBkHYzjd4qyaQJB3es12d12mTYH"}]},"watchers":["https://watcher1.affinidi.com/"],"ttl":300},"state":{"@context":["https://www.w3.org/ns/did/v1"],"assertionMethod":["did:webvh:Qmd1FCL9Vj2vJ433UDfC9MBstK6W6QWSQvYyeNn8va2fai:identity.foundation:didwebvh-implementations:implementations:affinidi-didwebvh-rs#key-0"],"authentication":["did:webvh:Qmd1FCL9Vj2vJ433UDfC9MBstK6W6QWSQvYyeNn8va2fai:identity.foundation:didwebvh-implementations:implementations:affinidi-didwebvh-rs#key-0"],"id":"did:webvh:Qmd1FCL9Vj2vJ433UDfC9MBstK6W6QWSQvYyeNn8va2fai:identity.foundation:didwebvh-implementations:implementations:affinidi-didwebvh-rs","keyAgreement":["did:webvh:Qmd1FCL9Vj2vJ433UDfC9MBstK6W6QWSQvYyeNn8va2fai:identity.foundation:didwebvh-implementations:implementations:affinidi-didwebvh-rs#key-0"],"verificationMethod":[{"controller":"did:webvh:Qmd1FCL9Vj2vJ433UDfC9MBstK6W6QWSQvYyeNn8va2fai:identity.foundation:didwebvh-implementations:implementations:affinidi-didwebvh-rs","id":"did:webvh:Qmd1FCL9Vj2vJ433UDfC9MBstK6W6QWSQvYyeNn8va2fai:identity.foundation:didwebvh-implementations:implementations:affinidi-didwebvh-rs#key-0","publicKeyMultibase":"z6MkmCx6AZNHKfJLZtdtWsPMWx26foZ8B6orqVqHwUEFsEWV","type":"Multikey"}]},"proof":[{"type":"DataIntegrityProof","cryptosuite":"eddsa-jcs-2022","created":"2025-07-13T23:43:58Z","verificationMethod":"did:key:z6MkrA8fQayUTmk7E6dfY9N865vJcX5ZkQAKkDPGm1TXiXME#z6MkrA8fQayUTmk7E6dfY9N865vJcX5ZkQAKkDPGm1TXiXME","proofPurpose":"assertionMethod","proofValue":"z2A5qRuCf83hz2KPJJ7nydCgumfBujPjKbHemqWQMNmy6UWcshbx6sA5XB4RctvbCeLp1vFRKcbnxjs7k3iEEomsj"}]}
{"versionId":"3-QmUCFFYYGBJhzZqyouAtvRJ7ULdd8FqSUvwb61FPTMH1Aj","versionTime":"2025-07-13T23:44:37Z","parameters":{"updateKeys":["z6MkwdX9kWL4qkZiQ1oG73WCKgWjcyCBX94EFF1PdeKoPEL7"],"nextKeyHashes":["QmfEfCsT5jfUc7YVHXXTTns3iB8PZyV9EZmuMRdeGxUmy8","QmXD1PK9KTmKz8roHfBkUFLS3h4Ha6NsrBVgdE8ARKWYyj","QmWNN2LiGANCwzBVf7r5ghB846wjCwSUtt6hsA16fSBLpW"],"ttl":60},"state":{"@context":["https://www.w3.org/ns/did/v1"],"assertionMethod":["did:webvh:Qmd1FCL9Vj2vJ433UDfC9MBstK6W6QWSQvYyeNn8va2fai:identity.foundation:didwebvh-implementations:implementations:affinidi-didwebvh-rs#key-0"],"authentication":["did:webvh:Qmd1FCL9Vj2vJ433UDfC9MBstK6W6QWSQvYyeNn8va2fai:identity.foundation:didwebvh-implementations:implementations:affinidi-didwebvh-rs#key-0"],"id":"did:webvh:Qmd1FCL9Vj2vJ433UDfC9MBstK6W6QWSQvYyeNn8va2fai:identity.foundation:didwebvh-implementations:implementations:affinidi-didwebvh-rs","keyAgreement":["did:webvh:Qmd1FCL9Vj2vJ433UDfC9MBstK6W6QWSQvYyeNn8va2fai:identity.foundation:didwebvh-implementations:implementations:affinidi-didwebvh-rs#key-0"],"verificationMethod":[{"controller":"did:webvh:Qmd1FCL9Vj2vJ433UDfC9MBstK6W6QWSQvYyeNn8va2fai:identity.foundation:didwebvh-implementations:implementations:affinidi-didwebvh-rs","id":"did:webvh:Qmd1FCL9Vj2vJ433UDfC9MBstK6W6QWSQvYyeNn8va2fai:identity.foundation:didwebvh-implementations:implementations:affinidi-didwebvh-rs#key-0","publicKeyMultibase":"z6MkmCx6AZNHKfJLZtdtWsPMWx26foZ8B6orqVqHwUEFsEWV","type":"Multikey"}]},"proof":[{"type":"DataIntegrityProof","cryptosuite":"eddsa-jcs-2022","created":"2025-07-13T23:44:37Z","verificationMethod":"did:key:z6MkwdX9kWL4qkZiQ1oG73WCKgWjcyCBX94EFF1PdeKoPEL7#z6MkwdX9kWL4qkZiQ1oG73WCKgWjcyCBX94EFF1PdeKoPEL7","proofPurpose":"assertionMethod","proofValue":"z3XG4m5mHcJLhdWCw9rxaGKf8u55rbhKfUDVkrQTQAyZ5NuC8fiKsrxh8BJ8fuQMQ3bkPkSuV2mYp2aYTc1WhxwyE"}]}
''';

        final log = DidWebVhLog.fromJsonLines(jsonLines);

        expect(
          () async => await log.verify(
            options: DidWebVhResolutionOptions(resolvingDidUrl: _didUrlOf(log)),
          ),
          throwsA(
            isA<SsiException>().having(
              (e) => e.toString(),
              'message',
              contains('Invalid version number sequence'),
            ),
          ),
        );
      },
    );

    test(
      'should throw SsiException when verify is called with non-sequential version numbers - 1',
      () {
        final jsonLines = '''
{"versionId":"1-QmVPmCDEjUSaENdG1yxk9NgY7igSwqwHzk2cYNVxZr1QPr","versionTime":"2025-07-13T23:43:58Z","parameters":{"method":"did:webvh:1.0","scid":"Qmd1FCL9Vj2vJ433UDfC9MBstK6W6QWSQvYyeNn8va2fai","updateKeys":["z6MkrA8fQayUTmk7E6dfY9N865vJcX5ZkQAKkDPGm1TXiXME","z6MkuyEmpLCctNgEuz53V1tbLfLXdE3HBVjg1ReNwk3UDunz"],"portable":true,"nextKeyHashes":["QmZZmfw1J2Addwy5JSAobLEjvy5dVSNj1bxpfsaebseSwx","QmWZKGATFXYRPdmhpaJcGPBMo9S6iEaDzbBJN4w4wxvhmg","QmVYgnhRF6n9P2b5vw6E2sDBBVWhYHuQ8L37yDDDtMkr1S"],"witness":{"threshold":3,"witnesses":[{"id":"did:key:z6Mkih1iaNrtSYkynhqsVBCsetmGpv1YnANyzGZHzZSZJeG1"},{"id":"did:key:z6MkqmMLmWAMs357diZ4wYJMEVwEsPjau8X5BktJNTRtTWEv"},{"id":"did:key:z6MkoWf85ozvizXJUqfb3CrzXTDVYRQkkhHDa29GErDivZ7U"},{"id":"did:key:z6MkknMS6hC8bWwpHFax1uBkHYzjd4qyaQJB3es12d12mTYH"}]},"watchers":["https://watcher1.affinidi.com/"],"ttl":300},"state":{"@context":["https://www.w3.org/ns/did/v1"],"assertionMethod":["did:webvh:Qmd1FCL9Vj2vJ433UDfC9MBstK6W6QWSQvYyeNn8va2fai:identity.foundation:didwebvh-implementations:implementations:affinidi-didwebvh-rs#key-0"],"authentication":["did:webvh:Qmd1FCL9Vj2vJ433UDfC9MBstK6W6QWSQvYyeNn8va2fai:identity.foundation:didwebvh-implementations:implementations:affinidi-didwebvh-rs#key-0"],"id":"did:webvh:Qmd1FCL9Vj2vJ433UDfC9MBstK6W6QWSQvYyeNn8va2fai:identity.foundation:didwebvh-implementations:implementations:affinidi-didwebvh-rs","keyAgreement":["did:webvh:Qmd1FCL9Vj2vJ433UDfC9MBstK6W6QWSQvYyeNn8va2fai:identity.foundation:didwebvh-implementations:implementations:affinidi-didwebvh-rs#key-0"],"verificationMethod":[{"controller":"did:webvh:Qmd1FCL9Vj2vJ433UDfC9MBstK6W6QWSQvYyeNn8va2fai:identity.foundation:didwebvh-implementations:implementations:affinidi-didwebvh-rs","id":"did:webvh:Qmd1FCL9Vj2vJ433UDfC9MBstK6W6QWSQvYyeNn8va2fai:identity.foundation:didwebvh-implementations:implementations:affinidi-didwebvh-rs#key-0","publicKeyMultibase":"z6MkmCx6AZNHKfJLZtdtWsPMWx26foZ8B6orqVqHwUEFsEWV","type":"Multikey"}]},"proof":[{"type":"DataIntegrityProof","cryptosuite":"eddsa-jcs-2022","created":"2025-07-13T23:43:58Z","verificationMethod":"did:key:z6MkrA8fQayUTmk7E6dfY9N865vJcX5ZkQAKkDPGm1TXiXME#z6MkrA8fQayUTmk7E6dfY9N865vJcX5ZkQAKkDPGm1TXiXME","proofPurpose":"assertionMethod","proofValue":"z2A5qRuCf83hz2KPJJ7nydCgumfBujPjKbHemqWQMNmy6UWcshbx6sA5XB4RctvbCeLp1vFRKcbnxjs7k3iEEomsj"}]}
{"versionId":"0-QmUCFFYYGBJhzZqyouAtvRJ7ULdd8FqSUvwb61FPTMH1Aj","versionTime":"2025-07-13T23:44:37Z","parameters":{"updateKeys":["z6MkwdX9kWL4qkZiQ1oG73WCKgWjcyCBX94EFF1PdeKoPEL7"],"nextKeyHashes":["QmfEfCsT5jfUc7YVHXXTTns3iB8PZyV9EZmuMRdeGxUmy8","QmXD1PK9KTmKz8roHfBkUFLS3h4Ha6NsrBVgdE8ARKWYyj","QmWNN2LiGANCwzBVf7r5ghB846wjCwSUtt6hsA16fSBLpW"],"ttl":60},"state":{"@context":["https://www.w3.org/ns/did/v1"],"assertionMethod":["did:webvh:Qmd1FCL9Vj2vJ433UDfC9MBstK6W6QWSQvYyeNn8va2fai:identity.foundation:didwebvh-implementations:implementations:affinidi-didwebvh-rs#key-0"],"authentication":["did:webvh:Qmd1FCL9Vj2vJ433UDfC9MBstK6W6QWSQvYyeNn8va2fai:identity.foundation:didwebvh-implementations:implementations:affinidi-didwebvh-rs#key-0"],"id":"did:webvh:Qmd1FCL9Vj2vJ433UDfC9MBstK6W6QWSQvYyeNn8va2fai:identity.foundation:didwebvh-implementations:implementations:affinidi-didwebvh-rs","keyAgreement":["did:webvh:Qmd1FCL9Vj2vJ433UDfC9MBstK6W6QWSQvYyeNn8va2fai:identity.foundation:didwebvh-implementations:implementations:affinidi-didwebvh-rs#key-0"],"verificationMethod":[{"controller":"did:webvh:Qmd1FCL9Vj2vJ433UDfC9MBstK6W6QWSQvYyeNn8va2fai:identity.foundation:didwebvh-implementations:implementations:affinidi-didwebvh-rs","id":"did:webvh:Qmd1FCL9Vj2vJ433UDfC9MBstK6W6QWSQvYyeNn8va2fai:identity.foundation:didwebvh-implementations:implementations:affinidi-didwebvh-rs#key-0","publicKeyMultibase":"z6MkmCx6AZNHKfJLZtdtWsPMWx26foZ8B6orqVqHwUEFsEWV","type":"Multikey"}]},"proof":[{"type":"DataIntegrityProof","cryptosuite":"eddsa-jcs-2022","created":"2025-07-13T23:44:37Z","verificationMethod":"did:key:z6MkwdX9kWL4qkZiQ1oG73WCKgWjcyCBX94EFF1PdeKoPEL7#z6MkwdX9kWL4qkZiQ1oG73WCKgWjcyCBX94EFF1PdeKoPEL7","proofPurpose":"assertionMethod","proofValue":"z3XG4m5mHcJLhdWCw9rxaGKf8u55rbhKfUDVkrQTQAyZ5NuC8fiKsrxh8BJ8fuQMQ3bkPkSuV2mYp2aYTc1WhxwyE"}]}
''';

        final log = DidWebVhLog.fromJsonLines(jsonLines);

        expect(
          () async => await log.verify(
            options: DidWebVhResolutionOptions(
              resolvingDidUrl: _didUrlOf(log),
              skipResolvedDidDocScidVerification: true,
              skipProofVerification: true,
            ),
          ),
          throwsA(
            isA<SsiException>().having(
              (e) => e.toString(),
              'message',
              contains('Invalid version number sequence'),
            ),
          ),
        );
      },
    );

    test(
      'should throw SsiException when verify is called with non-sequential version numbers - 2',
      () {
        final jsonLines = '''
{"versionId":"1-QmVPmCDEjUSaENdG1yxk9NgY7igSwqwHzk2cYNVxZr1QPr","versionTime":"2025-07-13T23:43:58Z","parameters":{"method":"did:webvh:1.0","scid":"Qmd1FCL9Vj2vJ433UDfC9MBstK6W6QWSQvYyeNn8va2fai","updateKeys":["z6MkrA8fQayUTmk7E6dfY9N865vJcX5ZkQAKkDPGm1TXiXME","z6MkuyEmpLCctNgEuz53V1tbLfLXdE3HBVjg1ReNwk3UDunz"],"portable":true,"nextKeyHashes":["QmZZmfw1J2Addwy5JSAobLEjvy5dVSNj1bxpfsaebseSwx","QmWZKGATFXYRPdmhpaJcGPBMo9S6iEaDzbBJN4w4wxvhmg","QmVYgnhRF6n9P2b5vw6E2sDBBVWhYHuQ8L37yDDDtMkr1S"],"witness":{"threshold":3,"witnesses":[{"id":"did:key:z6Mkih1iaNrtSYkynhqsVBCsetmGpv1YnANyzGZHzZSZJeG1"},{"id":"did:key:z6MkqmMLmWAMs357diZ4wYJMEVwEsPjau8X5BktJNTRtTWEv"},{"id":"did:key:z6MkoWf85ozvizXJUqfb3CrzXTDVYRQkkhHDa29GErDivZ7U"},{"id":"did:key:z6MkknMS6hC8bWwpHFax1uBkHYzjd4qyaQJB3es12d12mTYH"}]},"watchers":["https://watcher1.affinidi.com/"],"ttl":300},"state":{"@context":["https://www.w3.org/ns/did/v1"],"assertionMethod":["did:webvh:Qmd1FCL9Vj2vJ433UDfC9MBstK6W6QWSQvYyeNn8va2fai:identity.foundation:didwebvh-implementations:implementations:affinidi-didwebvh-rs#key-0"],"authentication":["did:webvh:Qmd1FCL9Vj2vJ433UDfC9MBstK6W6QWSQvYyeNn8va2fai:identity.foundation:didwebvh-implementations:implementations:affinidi-didwebvh-rs#key-0"],"id":"did:webvh:Qmd1FCL9Vj2vJ433UDfC9MBstK6W6QWSQvYyeNn8va2fai:identity.foundation:didwebvh-implementations:implementations:affinidi-didwebvh-rs","keyAgreement":["did:webvh:Qmd1FCL9Vj2vJ433UDfC9MBstK6W6QWSQvYyeNn8va2fai:identity.foundation:didwebvh-implementations:implementations:affinidi-didwebvh-rs#key-0"],"verificationMethod":[{"controller":"did:webvh:Qmd1FCL9Vj2vJ433UDfC9MBstK6W6QWSQvYyeNn8va2fai:identity.foundation:didwebvh-implementations:implementations:affinidi-didwebvh-rs","id":"did:webvh:Qmd1FCL9Vj2vJ433UDfC9MBstK6W6QWSQvYyeNn8va2fai:identity.foundation:didwebvh-implementations:implementations:affinidi-didwebvh-rs#key-0","publicKeyMultibase":"z6MkmCx6AZNHKfJLZtdtWsPMWx26foZ8B6orqVqHwUEFsEWV","type":"Multikey"}]},"proof":[{"type":"DataIntegrityProof","cryptosuite":"eddsa-jcs-2022","created":"2025-07-13T23:43:58Z","verificationMethod":"did:key:z6MkrA8fQayUTmk7E6dfY9N865vJcX5ZkQAKkDPGm1TXiXME#z6MkrA8fQayUTmk7E6dfY9N865vJcX5ZkQAKkDPGm1TXiXME","proofPurpose":"assertionMethod","proofValue":"z2A5qRuCf83hz2KPJJ7nydCgumfBujPjKbHemqWQMNmy6UWcshbx6sA5XB4RctvbCeLp1vFRKcbnxjs7k3iEEomsj"}]}
{"versionId":"1-QmUCFFYYGBJhzZqyouAtvRJ7ULdd8FqSUvwb61FPTMH1Aj","versionTime":"2025-07-13T23:44:37Z","parameters":{"updateKeys":["z6MkwdX9kWL4qkZiQ1oG73WCKgWjcyCBX94EFF1PdeKoPEL7"],"nextKeyHashes":["QmfEfCsT5jfUc7YVHXXTTns3iB8PZyV9EZmuMRdeGxUmy8","QmXD1PK9KTmKz8roHfBkUFLS3h4Ha6NsrBVgdE8ARKWYyj","QmWNN2LiGANCwzBVf7r5ghB846wjCwSUtt6hsA16fSBLpW"],"ttl":60},"state":{"@context":["https://www.w3.org/ns/did/v1"],"assertionMethod":["did:webvh:Qmd1FCL9Vj2vJ433UDfC9MBstK6W6QWSQvYyeNn8va2fai:identity.foundation:didwebvh-implementations:implementations:affinidi-didwebvh-rs#key-0"],"authentication":["did:webvh:Qmd1FCL9Vj2vJ433UDfC9MBstK6W6QWSQvYyeNn8va2fai:identity.foundation:didwebvh-implementations:implementations:affinidi-didwebvh-rs#key-0"],"id":"did:webvh:Qmd1FCL9Vj2vJ433UDfC9MBstK6W6QWSQvYyeNn8va2fai:identity.foundation:didwebvh-implementations:implementations:affinidi-didwebvh-rs","keyAgreement":["did:webvh:Qmd1FCL9Vj2vJ433UDfC9MBstK6W6QWSQvYyeNn8va2fai:identity.foundation:didwebvh-implementations:implementations:affinidi-didwebvh-rs#key-0"],"verificationMethod":[{"controller":"did:webvh:Qmd1FCL9Vj2vJ433UDfC9MBstK6W6QWSQvYyeNn8va2fai:identity.foundation:didwebvh-implementations:implementations:affinidi-didwebvh-rs","id":"did:webvh:Qmd1FCL9Vj2vJ433UDfC9MBstK6W6QWSQvYyeNn8va2fai:identity.foundation:didwebvh-implementations:implementations:affinidi-didwebvh-rs#key-0","publicKeyMultibase":"z6MkmCx6AZNHKfJLZtdtWsPMWx26foZ8B6orqVqHwUEFsEWV","type":"Multikey"}]},"proof":[{"type":"DataIntegrityProof","cryptosuite":"eddsa-jcs-2022","created":"2025-07-13T23:44:37Z","verificationMethod":"did:key:z6MkwdX9kWL4qkZiQ1oG73WCKgWjcyCBX94EFF1PdeKoPEL7#z6MkwdX9kWL4qkZiQ1oG73WCKgWjcyCBX94EFF1PdeKoPEL7","proofPurpose":"assertionMethod","proofValue":"z3XG4m5mHcJLhdWCw9rxaGKf8u55rbhKfUDVkrQTQAyZ5NuC8fiKsrxh8BJ8fuQMQ3bkPkSuV2mYp2aYTc1WhxwyE"}]}
''';

        final log = DidWebVhLog.fromJsonLines(jsonLines);

        expect(
          () async => await log.verify(
            options: DidWebVhResolutionOptions(
              resolvingDidUrl: _didUrlOf(log),
              skipResolvedDidDocScidVerification: true,
              skipProofVerification: true,
            ),
          ),
          throwsA(
            isA<SsiException>().having(
              (e) => e.toString(),
              'message',
              contains('Invalid version number sequence'),
            ),
          ),
        );
      },
    );

    test(
      'should throw SsiException when verify is called with non-ascending versionTime values',
      () {
        final jsonLines = '''
{"versionId":"1-QmVPmCDEjUSaENdG1yxk9NgY7igSwqwHzk2cYNVxZr1QPr","versionTime":"2025-07-13T23:43:58Z","parameters":{"method":"did:webvh:1.0","scid":"Qmd1FCL9Vj2vJ433UDfC9MBstK6W6QWSQvYyeNn8va2fai","updateKeys":["z6MkrA8fQayUTmk7E6dfY9N865vJcX5ZkQAKkDPGm1TXiXME","z6MkuyEmpLCctNgEuz53V1tbLfLXdE3HBVjg1ReNwk3UDunz"],"portable":true,"nextKeyHashes":["QmZZmfw1J2Addwy5JSAobLEjvy5dVSNj1bxpfsaebseSwx","QmWZKGATFXYRPdmhpaJcGPBMo9S6iEaDzbBJN4w4wxvhmg","QmVYgnhRF6n9P2b5vw6E2sDBBVWhYHuQ8L37yDDDtMkr1S"],"witness":{"threshold":3,"witnesses":[{"id":"did:key:z6Mkih1iaNrtSYkynhqsVBCsetmGpv1YnANyzGZHzZSZJeG1"},{"id":"did:key:z6MkqmMLmWAMs357diZ4wYJMEVwEsPjau8X5BktJNTRtTWEv"},{"id":"did:key:z6MkoWf85ozvizXJUqfb3CrzXTDVYRQkkhHDa29GErDivZ7U"},{"id":"did:key:z6MkknMS6hC8bWwpHFax1uBkHYzjd4qyaQJB3es12d12mTYH"}]},"watchers":["https://watcher1.affinidi.com/"],"ttl":300},"state":{"@context":["https://www.w3.org/ns/did/v1"],"assertionMethod":["did:webvh:Qmd1FCL9Vj2vJ433UDfC9MBstK6W6QWSQvYyeNn8va2fai:identity.foundation:didwebvh-implementations:implementations:affinidi-didwebvh-rs#key-0"],"authentication":["did:webvh:Qmd1FCL9Vj2vJ433UDfC9MBstK6W6QWSQvYyeNn8va2fai:identity.foundation:didwebvh-implementations:implementations:affinidi-didwebvh-rs#key-0"],"id":"did:webvh:Qmd1FCL9Vj2vJ433UDfC9MBstK6W6QWSQvYyeNn8va2fai:identity.foundation:didwebvh-implementations:implementations:affinidi-didwebvh-rs","keyAgreement":["did:webvh:Qmd1FCL9Vj2vJ433UDfC9MBstK6W6QWSQvYyeNn8va2fai:identity.foundation:didwebvh-implementations:implementations:affinidi-didwebvh-rs#key-0"],"verificationMethod":[{"controller":"did:webvh:Qmd1FCL9Vj2vJ433UDfC9MBstK6W6QWSQvYyeNn8va2fai:identity.foundation:didwebvh-implementations:implementations:affinidi-didwebvh-rs","id":"did:webvh:Qmd1FCL9Vj2vJ433UDfC9MBstK6W6QWSQvYyeNn8va2fai:identity.foundation:didwebvh-implementations:implementations:affinidi-didwebvh-rs#key-0","publicKeyMultibase":"z6MkmCx6AZNHKfJLZtdtWsPMWx26foZ8B6orqVqHwUEFsEWV","type":"Multikey"}]},"proof":[{"type":"DataIntegrityProof","cryptosuite":"eddsa-jcs-2022","created":"2025-07-13T23:43:58Z","verificationMethod":"did:key:z6MkrA8fQayUTmk7E6dfY9N865vJcX5ZkQAKkDPGm1TXiXME#z6MkrA8fQayUTmk7E6dfY9N865vJcX5ZkQAKkDPGm1TXiXME","proofPurpose":"assertionMethod","proofValue":"z2A5qRuCf83hz2KPJJ7nydCgumfBujPjKbHemqWQMNmy6UWcshbx6sA5XB4RctvbCeLp1vFRKcbnxjs7k3iEEomsj"}]}
{"versionId":"2-QmUCFFYYGBJhzZqyouAtvRJ7ULdd8FqSUvwb61FPTMH1Aj","versionTime":"2025-07-13T22:44:37Z","parameters":{"updateKeys":["z6MkwdX9kWL4qkZiQ1oG73WCKgWjcyCBX94EFF1PdeKoPEL7"],"nextKeyHashes":["QmfEfCsT5jfUc7YVHXXTTns3iB8PZyV9EZmuMRdeGxUmy8","QmXD1PK9KTmKz8roHfBkUFLS3h4Ha6NsrBVgdE8ARKWYyj","QmWNN2LiGANCwzBVf7r5ghB846wjCwSUtt6hsA16fSBLpW"],"ttl":60},"state":{"@context":["https://www.w3.org/ns/did/v1"],"assertionMethod":["did:webvh:Qmd1FCL9Vj2vJ433UDfC9MBstK6W6QWSQvYyeNn8va2fai:identity.foundation:didwebvh-implementations:implementations:affinidi-didwebvh-rs#key-0"],"authentication":["did:webvh:Qmd1FCL9Vj2vJ433UDfC9MBstK6W6QWSQvYyeNn8va2fai:identity.foundation:didwebvh-implementations:implementations:affinidi-didwebvh-rs#key-0"],"id":"did:webvh:Qmd1FCL9Vj2vJ433UDfC9MBstK6W6QWSQvYyeNn8va2fai:identity.foundation:didwebvh-implementations:implementations:affinidi-didwebvh-rs","keyAgreement":["did:webvh:Qmd1FCL9Vj2vJ433UDfC9MBstK6W6QWSQvYyeNn8va2fai:identity.foundation:didwebvh-implementations:implementations:affinidi-didwebvh-rs#key-0"],"verificationMethod":[{"controller":"did:webvh:Qmd1FCL9Vj2vJ433UDfC9MBstK6W6QWSQvYyeNn8va2fai:identity.foundation:didwebvh-implementations:implementations:affinidi-didwebvh-rs","id":"did:webvh:Qmd1FCL9Vj2vJ433UDfC9MBstK6W6QWSQvYyeNn8va2fai:identity.foundation:didwebvh-implementations:implementations:affinidi-didwebvh-rs#key-0","publicKeyMultibase":"z6MkmCx6AZNHKfJLZtdtWsPMWx26foZ8B6orqVqHwUEFsEWV","type":"Multikey"}]},"proof":[{"type":"DataIntegrityProof","cryptosuite":"eddsa-jcs-2022","created":"2025-07-13T23:44:37Z","verificationMethod":"did:key:z6MkwdX9kWL4qkZiQ1oG73WCKgWjcyCBX94EFF1PdeKoPEL7#z6MkwdX9kWL4qkZiQ1oG73WCKgWjcyCBX94EFF1PdeKoPEL7","proofPurpose":"assertionMethod","proofValue":"z3XG4m5mHcJLhdWCw9rxaGKf8u55rbhKfUDVkrQTQAyZ5NuC8fiKsrxh8BJ8fuQMQ3bkPkSuV2mYp2aYTc1WhxwyE"}]}
''';

        final log = DidWebVhLog.fromJsonLines(jsonLines);

        expect(
          () async => await log.verify(
            options: DidWebVhResolutionOptions(
              resolvingDidUrl: _didUrlOf(log),
              skipResolvedDidDocScidVerification: true,
              skipProofVerification: true,
            ),
          ),
          throwsA(
            isA<SsiException>().having(
              (e) => e.toString(),
              'message',
              contains('Version timestamps must be strictly ascending'),
            ),
          ),
        );
      },
    );

    test(
      'should throw SsiException when deactivation is not the last version in log',
      () {
        final jsonLines = '''
{"versionId": "1-QmQWAdDpS6vJJcVNciAd2tSZh6gR4cGYTmbxWtupq19Mi4", "versionTime": "2026-02-02T13:39:29Z", "parameters": {"updateKeys": ["z6MkpEndPpqQXExnJsQqHpc71Bq3L844c2BJGw9sA4bqGRaV"], "method": "did:webvh:1.0", "scid": "QmePoeHMWNAGxwjuJ1VjBV2aqtY997KA2T8CREReLocWu7"}, "state": {"@context": ["https://www.w3.org/ns/did/v1"], "id": "did:webvh:QmePoeHMWNAGxwjuJ1VjBV2aqtY997KA2T8CREReLocWu7:domain.example"}, "proof": [{"type": "DataIntegrityProof", "cryptosuite": "eddsa-jcs-2022", "verificationMethod": "did:key:z6MkpEndPpqQXExnJsQqHpc71Bq3L844c2BJGw9sA4bqGRaV#z6MkpEndPpqQXExnJsQqHpc71Bq3L844c2BJGw9sA4bqGRaV", "created": "2026-02-02T13:39:29Z", "proofPurpose": "assertionMethod", "proofValue": "z3fjSjWbV8eaFMvBFmtyaJUBgenNrqXCXF8S1nAtCXcUpT37ZGrhDTSNfEAJbNsLSJ561vxvxA9LNVhgMjZmotkH6"}]}
{"versionId": "2-Qmch9MxPayzKtkoUsQSi8ihgDGbFDvGZF2RYuGyfEq6fcE", "versionTime": "2026-02-02T13:39:30Z", "parameters": {"deactivated": true}, "state": {"@context": ["https://www.w3.org/ns/did/v1"], "id": "did:webvh:QmePoeHMWNAGxwjuJ1VjBV2aqtY997KA2T8CREReLocWu7:domain.example"}, "proof": [{"type": "DataIntegrityProof", "cryptosuite": "eddsa-jcs-2022", "verificationMethod": "did:key:z6MkpEndPpqQXExnJsQqHpc71Bq3L844c2BJGw9sA4bqGRaV#z6MkpEndPpqQXExnJsQqHpc71Bq3L844c2BJGw9sA4bqGRaV", "created": "2026-02-02T13:39:30Z", "proofPurpose": "assertionMethod", "proofValue": "z53xk9p2Rub2eYs8jR65quHFJgH21HjPqJyRuKsQXEtyZKmXFzPsRSFS4otQXgcNTyjvv7F2YnN5Z6CuuM8J6RaXk"}]}
{"versionId": "3-QmSomeHash", "versionTime": "2026-02-02T13:39:31Z", "parameters": {}, "state": {"@context": ["https://www.w3.org/ns/did/v1"], "id": "did:webvh:QmePoeHMWNAGxwjuJ1VjBV2aqtY997KA2T8CREReLocWu7:domain.example"}, "proof": [{"type": "DataIntegrityProof", "cryptosuite": "eddsa-jcs-2022", "verificationMethod": "did:key:z6MkpEndPpqQXExnJsQqHpc71Bq3L844c2BJGw9sA4bqGRaV#z6MkpEndPpqQXExnJsQqHpc71Bq3L844c2BJGw9sA4bqGRaV", "created": "2026-02-02T13:39:31Z", "proofPurpose": "assertionMethod", "proofValue": "z53xk9p2Rub2eYs8jR65quHFJgH21HjPqJyRuKsQXEtyZKmXFzPsRSFS4otQXgcNTyjvv7F2YnN5Z6CuuM8J6RaXk"}]}
''';

        final log = DidWebVhLog.fromJsonLines(jsonLines);

        expect(
          () async => await log.verify(
            options: DidWebVhResolutionOptions(
              skipHashEntryVerification: true,
              skipProofVerification: true,
              resolvingDidUrl: _didUrlOf(log),
              skipResolvedDidDocScidVerification: true,
            ),
          ),
          throwsA(
            isA<SsiException>().having(
              (e) => e.toString(),
              'message',
              contains('No updates allowed after deactivation'),
            ),
          ),
        );
      },
    );

    test(
      'should throw SsiException when entry hash does not match with hash of entry content',
      () {
        final jsonLines = '''
{"versionId": "1-QmQWAdDpS6vJJcVNciAd2tSZh6gR4cGYTmbxWtupq19Mi4", "versionTime": "2026-02-02T13:39:29Z", "parameters": {"updateKeys": ["z6MkpEndPpqQXExnJsQqHpc71Bq3L844c2BJGw9sA4bqGRaV"], "method": "did:webvh:1.0", "scid": "QmePoeHMWNAGxwjuJ1VjBV2aqtY997KA2T8CREReLocWu7"}, "state": {"@context": ["https://www.w3.org/ns/did/v1"], "id": "did:webvh:QmePoeHMWNAGxwjuJ1VjBV2aqtY997KA2T8CREReLocWu7:domain.example"}, "proof": [{"type": "DataIntegrityProof", "cryptosuite": "eddsa-jcs-2022", "verificationMethod": "did:key:z6MkpEndPpqQXExnJsQqHpc71Bq3L844c2BJGw9sA4bqGRaV#z6MkpEndPpqQXExnJsQqHpc71Bq3L844c2BJGw9sA4bqGRaV", "created": "2026-02-02T13:39:29Z", "proofPurpose": "assertionMethod", "proofValue": "z3fjSjWbV8eaFMvBFmtyaJUBgenNrqXCXF8S1nAtCXcUpT37ZGrhDTSNfEAJbNsLSJ561vxvxA9LNVhgMjZmotkH6"}]}
{"versionId": "2-QmInvalidHashThatDoesNotMatch", "versionTime": "2026-02-02T13:39:30Z", "parameters": {}, "state": {"@context": ["https://www.w3.org/ns/did/v1"], "id": "did:webvh:QmePoeHMWNAGxwjuJ1VjBV2aqtY997KA2T8CREReLocWu7:domain.example"}, "proof": [{"type": "DataIntegrityProof", "cryptosuite": "eddsa-jcs-2022", "verificationMethod": "did:key:z6MkpEndPpqQXExnJsQqHpc71Bq3L844c2BJGw9sA4bqGRaV#z6MkpEndPpqQXExnJsQqHpc71Bq3L844c2BJGw9sA4bqGRaV", "created": "2026-02-02T13:39:30Z", "proofPurpose": "assertionMethod", "proofValue": "z53xk9p2Rub2eYs8jR65quHFJgH21HjPqJyRuKsQXEtyZKmXFzPsRSFS4otQXgcNTyjvv7F2YnN5Z6CuuM8J6RaXk"}]}
''';

        final log = DidWebVhLog.fromJsonLines(jsonLines);

        expect(
          () async => await log.verify(
            options: DidWebVhResolutionOptions(
              resolvingDidUrl: _didUrlOf(log),
              skipProofVerification: true,
              skipResolvedDidDocScidVerification: true,
            ),
          ),
          throwsA(
            isA<SsiException>().having(
              (e) => e.toString(),
              'message',
              contains('EntryHash verification failed'),
            ),
          ),
        );
      },
    );

    test(
      'should throw SsiException when method parameter is missing in the first version',
      () {
        final jsonLines = '''
{"versionId": "1-QmHash1", "versionTime": "2026-02-02T13:39:29Z", "parameters": {"scid": "QmScid123", "updateKeys": ["z6MkKey1"]}, "state": {"@context": ["https://www.w3.org/ns/did/v1"], "id": "did:webvh:QmScid123:example.com"}, "proof": []}
''';

        final log = DidWebVhLog.fromJsonLines(jsonLines);

        // Note: _parameterMethodMustBeVersion1 is called before _parameterMethodMustExistInFirstVersion
        // So when method is null, the version check fails first
        expect(
          () async => await log.verify(
            options: DidWebVhResolutionOptions(
              resolvingDidUrl: _didUrlOf(log),
              skipResolvedDidDocScidVerification: true,
            ),
          ),
          throwsA(
            isA<SsiException>().having(
              (e) => e.toString(),
              'message',
              contains('Only did:webvh:1.0 method is supported'),
            ),
          ),
        );
      },
    );

    test(
      'should throw SsiException when scid parameter is missing in the first version',
      () {
        final jsonLines = '''
{"versionId": "1-QmHash1", "versionTime": "2026-02-02T13:39:29Z", "parameters": {"method": "did:webvh:1.0", "updateKeys": ["z6MkKey1"]}, "state": {"@context": ["https://www.w3.org/ns/did/v1"], "id": "did:webvh:example.com"}, "proof": []}
''';

        final log = DidWebVhLog.fromJsonLines(jsonLines);

        expect(
          () async => await log.verify(
            options: DidWebVhResolutionOptions(
              resolvingDidUrl: _didUrlOf(log),
              skipResolvedDidDocScidVerification: true,
            ),
          ),
          throwsA(
            isA<SsiException>().having(
              (e) => e.toString(),
              'message',
              contains('First log entry must contain "scid" parameter'),
            ),
          ),
        );
      },
    );

    test(
      'should throw SsiException when updateKeys parameter is missing in the first version',
      () {
        final jsonLines = '''
{"versionId": "1-QmHash1", "versionTime": "2026-02-02T13:39:29Z", "parameters": {"method": "did:webvh:1.0", "scid": "QmScid123"}, "state": {"@context": ["https://www.w3.org/ns/did/v1"], "id": "did:webvh:QmScid123:example.com"}, "proof": []}
''';

        final log = DidWebVhLog.fromJsonLines(jsonLines);

        expect(
          () async => await log.verify(
            options: DidWebVhResolutionOptions(
              resolvingDidUrl: _didUrlOf(log),
              skipResolvedDidDocScidVerification: true,
            ),
          ),
          throwsA(
            isA<SsiException>().having(
              (e) => e.toString(),
              'message',
              contains('First log entry must contain "updateKeys" parameter'),
            ),
          ),
        );
      },
    );

    test(
      'should throw SsiException when scid parameter does not match with hash of first entry',
      () {
        final jsonLines = '''
{"versionId": "1-QmHash1", "versionTime": "2026-02-02T13:39:29Z", "parameters": {"method": "did:webvh:1.0", "scid": "QmWrongScidThatDoesNotMatch", "updateKeys": ["z6MkKey1"]}, "state": {"@context": ["https://www.w3.org/ns/did/v1"], "id": "did:webvh:QmWrongScidThatDoesNotMatch:example.com"}, "proof": []}
''';

        final log = DidWebVhLog.fromJsonLines(jsonLines);

        expect(
          () async => await log.verify(
            options: DidWebVhResolutionOptions(
              resolvingDidUrl: _didUrlOf(log),
              skipResolvedDidDocScidVerification: true,
            ),
          ),
          throwsA(
            isA<SsiException>().having(
              (e) => e.toString(),
              'message',
              contains('SCID verification failed'),
            ),
          ),
        );
      },
    );

    test(
      'should throw SsiException when scid parameter exists in later versions',
      () {
        final jsonLines = '''
{"versionId": "1-QmQWAdDpS6vJJcVNciAd2tSZh6gR4cGYTmbxWtupq19Mi4", "versionTime": "2026-02-02T13:39:29Z", "parameters": {"updateKeys": ["z6MkpEndPpqQXExnJsQqHpc71Bq3L844c2BJGw9sA4bqGRaV"], "method": "did:webvh:1.0", "scid": "QmePoeHMWNAGxwjuJ1VjBV2aqtY997KA2T8CREReLocWu7"}, "state": {"@context": ["https://www.w3.org/ns/did/v1"], "id": "did:webvh:QmePoeHMWNAGxwjuJ1VjBV2aqtY997KA2T8CREReLocWu7:domain.example"}, "proof": [{"type": "DataIntegrityProof", "cryptosuite": "eddsa-jcs-2022", "verificationMethod": "did:key:z6MkpEndPpqQXExnJsQqHpc71Bq3L844c2BJGw9sA4bqGRaV#z6MkpEndPpqQXExnJsQqHpc71Bq3L844c2BJGw9sA4bqGRaV", "created": "2026-02-02T13:39:29Z", "proofPurpose": "assertionMethod", "proofValue": "z3fjSjWbV8eaFMvBFmtyaJUBgenNrqXCXF8S1nAtCXcUpT37ZGrhDTSNfEAJbNsLSJ561vxvxA9LNVhgMjZmotkH6"}]}
{"versionId": "2-QmHash2", "versionTime": "2026-02-02T13:39:30Z", "parameters": {"scid": "QmShouldNotBeHere"}, "state": {"@context": ["https://www.w3.org/ns/did/v1"], "id": "did:webvh:QmePoeHMWNAGxwjuJ1VjBV2aqtY997KA2T8CREReLocWu7:domain.example"}, "proof": [{"type": "DataIntegrityProof", "cryptosuite": "eddsa-jcs-2022", "verificationMethod": "did:key:z6MkpEndPpqQXExnJsQqHpc71Bq3L844c2BJGw9sA4bqGRaV#z6MkpEndPpqQXExnJsQqHpc71Bq3L844c2BJGw9sA4bqGRaV", "created": "2026-02-02T13:39:30Z", "proofPurpose": "assertionMethod", "proofValue": "z53xk9p2Rub2eYs8jR65quHFJgH21HjPqJyRuKsQXEtyZKmXFzPsRSFS4otQXgcNTyjvv7F2YnN5Z6CuuM8J6RaXk"}]}
''';

        final log = DidWebVhLog.fromJsonLines(jsonLines);

        expect(
          () async => await log.verify(
            options: DidWebVhResolutionOptions(
              resolvingDidUrl: _didUrlOf(log),
              skipProofVerification: true,
              skipResolvedDidDocScidVerification: true,
            ),
          ),
          throwsA(
            isA<SsiException>().having(
              (e) => e.toString(),
              'message',
              contains('SCID parameter must only appear in first log entry'),
            ),
          ),
        );
      },
    );

    test(
      'should throw SsiException when portable parameter is true in later versions',
      () {
        // First entry without portable parameter (defaults to false)
        // Second entry tries to set portable to true (not allowed)
        final jsonLines = '''
{"versionId": "1-QmQWAdDpS6vJJcVNciAd2tSZh6gR4cGYTmbxWtupq19Mi4", "versionTime": "2026-02-02T13:39:29Z", "parameters": {"updateKeys": ["z6MkpEndPpqQXExnJsQqHpc71Bq3L844c2BJGw9sA4bqGRaV"], "method": "did:webvh:1.0", "scid": "QmePoeHMWNAGxwjuJ1VjBV2aqtY997KA2T8CREReLocWu7"}, "state": {"@context": ["https://www.w3.org/ns/did/v1"], "id": "did:webvh:QmePoeHMWNAGxwjuJ1VjBV2aqtY997KA2T8CREReLocWu7:domain.example"}, "proof": [{"type": "DataIntegrityProof", "cryptosuite": "eddsa-jcs-2022", "verificationMethod": "did:key:z6MkpEndPpqQXExnJsQqHpc71Bq3L844c2BJGw9sA4bqGRaV#z6MkpEndPpqQXExnJsQqHpc71Bq3L844c2BJGw9sA4bqGRaV", "created": "2026-02-02T13:39:29Z", "proofPurpose": "assertionMethod", "proofValue": "z3fjSjWbV8eaFMvBFmtyaJUBgenNrqXCXF8S1nAtCXcUpT37ZGrhDTSNfEAJbNsLSJ561vxvxA9LNVhgMjZmotkH6"}]}
{"versionId": "2-QmHash2", "versionTime": "2026-02-02T13:39:30Z", "parameters": {"portable": true}, "state": {"@context": ["https://www.w3.org/ns/did/v1"], "id": "did:webvh:QmePoeHMWNAGxwjuJ1VjBV2aqtY997KA2T8CREReLocWu7:domain.example"}, "proof": [{"type": "DataIntegrityProof", "cryptosuite": "eddsa-jcs-2022", "verificationMethod": "did:key:z6MkpEndPpqQXExnJsQqHpc71Bq3L844c2BJGw9sA4bqGRaV#z6MkpEndPpqQXExnJsQqHpc71Bq3L844c2BJGw9sA4bqGRaV", "created": "2026-02-02T13:39:30Z", "proofPurpose": "assertionMethod", "proofValue": "z53xk9p2Rub2eYs8jR65quHFJgH21HjPqJyRuKsQXEtyZKmXFzPsRSFS4otQXgcNTyjvv7F2YnN5Z6CuuM8J6RaXk"}]}
''';

        final log = DidWebVhLog.fromJsonLines(jsonLines);

        expect(
          () async => await log.verify(
            options: DidWebVhResolutionOptions(
              resolvingDidUrl: _didUrlOf(log),
              skipProofVerification: true,
              skipResolvedDidDocScidVerification: true,
            ),
          ),
          throwsA(
            isA<SsiException>().having(
              (e) => e.toString(),
              'message',
              contains(
                'Portable parameter can only be set to true in the first entry',
              ),
            ),
          ),
        );
      },
    );

    group('DID Document id changes', () {
      const scid = 'QmePoeHMWNAGxwjuJ1VjBV2aqtY997KA2T8CREReLocWu7';
      const updateKey = 'z6MkpEndPpqQXExnJsQqHpc71Bq3L844c2BJGw9sA4bqGRaV';

      // A log with one entry per item of [entries], each a pair of the
      // entry's parameters and the domain of its DID Document id. The SCID
      // stays the same in every id. Proofs and entry hashes are
      // placeholders: the tests skip those checks so that only the
      // portability rule decides.
      DidWebVhLog log(List<(String, String)> entries) {
        String entry(int version, String parameters, String domain) =>
            '{"versionId": "$version-QmHash$version", '
            '"versionTime": "2026-02-02T13:39:2${version}Z", '
            '"parameters": $parameters, '
            '"state": {"@context": ["https://www.w3.org/ns/did/v1"], '
            '"id": "did:webvh:$scid:$domain"}, '
            '"proof": [{"type": "DataIntegrityProof", '
            '"cryptosuite": "eddsa-jcs-2022", '
            '"verificationMethod": "did:key:$updateKey#$updateKey", '
            '"created": "2026-02-02T13:39:2${version}Z", '
            '"proofPurpose": "assertionMethod", "proofValue": "z1"}]}';
        return DidWebVhLog.fromJsonLines(
          [
            for (final (index, (parameters, domain)) in entries.indexed)
              entry(index + 1, parameters, domain),
            '',
          ].join('\n'),
        );
      }

      String firstParameters({bool? portable}) =>
          '{"updateKeys": ["$updateKey"], "method": "did:webvh:1.0", '
          '"scid": "$scid"'
          '${portable == null ? '' : ', "portable": $portable'}}';

      // A two-entry log whose second entry moves the DID to another domain.
      DidWebVhLog movedLog({required bool portable}) => log([
        (firstParameters(portable: portable ? true : null), 'domain.example'),
        ('{}', 'other.example'),
      ]);

      // Leaves skipDidDocPortabilityVerification out unless [skipPortability]
      // is set, so the tests check what callers get by default.
      DidWebVhResolutionOptions optionsFor(
        DidWebVhLog log, {
        bool skipPortability = false,
      }) => DidWebVhResolutionOptions(
        resolvingDidUrl: _didUrlOf(log),
        skipProofVerification: true,
        skipHashEntryVerification: true,
        skipScidVerification: true,
        skipDidDocPortabilityVerification: skipPortability ? true : null,
      );

      test('refuses an id change when the DID is not portable', () async {
        final log = movedLog(portable: false);

        await expectLater(
          log.verify(options: optionsFor(log)),
          throwsA(
            isA<SsiException>().having(
              (e) => e.message,
              'message',
              contains('active portable parameter is not set to true'),
            ),
          ),
        );
      });

      test(
        'skips the check when skipDidDocPortabilityVerification is set',
        () async {
          final log = movedLog(portable: false);

          await expectLater(
            log.verify(options: optionsFor(log, skipPortability: true)),
            completes,
          );
        },
      );

      test('accepts an id change when the DID is portable', () async {
        final log = movedLog(portable: true);

        await expectLater(log.verify(options: optionsFor(log)), completes);
      });

      test('refuses an id change after portable was turned off', () async {
        final turnedOff = log([
          (firstParameters(portable: true), 'domain.example'),
          ('{"portable": false}', 'domain.example'),
          ('{}', 'other.example'),
        ]);

        await expectLater(
          turnedOff.verify(options: optionsFor(turnedOff)),
          throwsA(
            isA<SsiException>().having(
              (e) => e.message,
              'message',
              contains('active portable parameter is not set to true'),
            ),
          ),
        );
      });
    });

    // Pre-rotation validation tests
    test('should validate pre-rotation with test data', () {
      final jsonLines = '''
{"versionId":"1-QmVPmCDEjUSaENdG1yxk9NgY7igSwqwHzk2cYNVxZr1QPr","versionTime":"2025-07-13T23:43:58Z","parameters":{"method":"did:webvh:1.0","scid":"Qmd1FCL9Vj2vJ433UDfC9MBstK6W6QWSQvYyeNn8va2fai","updateKeys":["z6MkrA8fQayUTmk7E6dfY9N865vJcX5ZkQAKkDPGm1TXiXME","z6MkuyEmpLCctNgEuz53V1tbLfLXdE3HBVjg1ReNwk3UDunz"],"portable":true,"nextKeyHashes":["QmZZmfw1J2Addwy5JSAobLEjvy5dVSNj1bxpfsaebseSwx","QmWZKGATFXYRPdmhpaJcGPBMo9S6iEaDzbBJN4w4wxvhmg","QmVYgnhRF6n9P2b5vw6E2sDBBVWhYHuQ8L37yDDDtMkr1S"],"witness":{"threshold":3,"witnesses":[{"id":"did:key:z6Mkih1iaNrtSYkynhqsVBCsetmGpv1YnANyzGZHzZSZJeG1"},{"id":"did:key:z6MkqmMLmWAMs357diZ4wYJMEVwEsPjau8X5BktJNTRtTWEv"},{"id":"did:key:z6MkoWf85ozvizXJUqfb3CrzXTDVYRQkkhHDa29GErDivZ7U"},{"id":"did:key:z6MkknMS6hC8bWwpHFax1uBkHYzjd4qyaQJB3es12d12mTYH"}]},"watchers":["https://watcher1.affinidi.com/"],"ttl":300},"state":{"@context":["https://www.w3.org/ns/did/v1"],"assertionMethod":["did:webvh:Qmd1FCL9Vj2vJ433UDfC9MBstK6W6QWSQvYyeNn8va2fai:identity.foundation:didwebvh-implementations:implementations:affinidi-didwebvh-rs#key-0"],"authentication":["did:webvh:Qmd1FCL9Vj2vJ433UDfC9MBstK6W6QWSQvYyeNn8va2fai:identity.foundation:didwebvh-implementations:implementations:affinidi-didwebvh-rs#key-0"],"id":"did:webvh:Qmd1FCL9Vj2vJ433UDfC9MBstK6W6QWSQvYyeNn8va2fai:identity.foundation:didwebvh-implementations:implementations:affinidi-didwebvh-rs","keyAgreement":["did:webvh:Qmd1FCL9Vj2vJ433UDfC9MBstK6W6QWSQvYyeNn8va2fai:identity.foundation:didwebvh-implementations:implementations:affinidi-didwebvh-rs#key-0"],"verificationMethod":[{"controller":"did:webvh:Qmd1FCL9Vj2vJ433UDfC9MBstK6W6QWSQvYyeNn8va2fai:identity.foundation:didwebvh-implementations:implementations:affinidi-didwebvh-rs","id":"did:webvh:Qmd1FCL9Vj2vJ433UDfC9MBstK6W6QWSQvYyeNn8va2fai:identity.foundation:didwebvh-implementations:implementations:affinidi-didwebvh-rs#key-0","publicKeyMultibase":"z6MkmCx6AZNHKfJLZtdtWsPMWx26foZ8B6orqVqHwUEFsEWV","type":"Multikey"}]},"proof":[{"type":"DataIntegrityProof","cryptosuite":"eddsa-jcs-2022","created":"2025-07-13T23:43:58Z","verificationMethod":"did:key:z6MkrA8fQayUTmk7E6dfY9N865vJcX5ZkQAKkDPGm1TXiXME#z6MkrA8fQayUTmk7E6dfY9N865vJcX5ZkQAKkDPGm1TXiXME","proofPurpose":"assertionMethod","proofValue":"z2A5qRuCf83hz2KPJJ7nydCgumfBujPjKbHemqWQMNmy6UWcshbx6sA5XB4RctvbCeLp1vFRKcbnxjs7k3iEEomsj"}]}
{"versionId":"2-QmUCFFYYGBJhzZqyouAtvRJ7ULdd8FqSUvwb61FPTMH1Aj","versionTime":"2025-07-13T23:44:37Z","parameters":{"updateKeys":["z6MkwdX9kWL4qkZiQ1oG73WCKgWjcyCBX94EFF1PdeKoPEL7"],"nextKeyHashes":["QmfEfCsT5jfUc7YVHXXTTns3iB8PZyV9EZmuMRdeGxUmy8","QmXD1PK9KTmKz8roHfBkUFLS3h4Ha6NsrBVgdE8ARKWYyj","QmWNN2LiGANCwzBVf7r5ghB846wjCwSUtt6hsA16fSBLpW"],"ttl":60},"state":{"@context":["https://www.w3.org/ns/did/v1"],"assertionMethod":["did:webvh:Qmd1FCL9Vj2vJ433UDfC9MBstK6W6QWSQvYyeNn8va2fai:identity.foundation:didwebvh-implementations:implementations:affinidi-didwebvh-rs#key-0"],"authentication":["did:webvh:Qmd1FCL9Vj2vJ433UDfC9MBstK6W6QWSQvYyeNn8va2fai:identity.foundation:didwebvh-implementations:implementations:affinidi-didwebvh-rs#key-0"],"id":"did:webvh:Qmd1FCL9Vj2vJ433UDfC9MBstK6W6QWSQvYyeNn8va2fai:identity.foundation:didwebvh-implementations:implementations:affinidi-didwebvh-rs","keyAgreement":["did:webvh:Qmd1FCL9Vj2vJ433UDfC9MBstK6W6QWSQvYyeNn8va2fai:identity.foundation:didwebvh-implementations:implementations:affinidi-didwebvh-rs#key-0"],"verificationMethod":[{"controller":"did:webvh:Qmd1FCL9Vj2vJ433UDfC9MBstK6W6QWSQvYyeNn8va2fai:identity.foundation:didwebvh-implementations:implementations:affinidi-didwebvh-rs","id":"did:webvh:Qmd1FCL9Vj2vJ433UDfC9MBstK6W6QWSQvYyeNn8va2fai:identity.foundation:didwebvh-implementations:implementations:affinidi-didwebvh-rs#key-0","publicKeyMultibase":"z6MkmCx6AZNHKfJLZtdtWsPMWx26foZ8B6orqVqHwUEFsEWV","type":"Multikey"}]},"proof":[{"type":"DataIntegrityProof","cryptosuite":"eddsa-jcs-2022","created":"2025-07-13T23:44:37Z","verificationMethod":"did:key:z6MkwdX9kWL4qkZiQ1oG73WCKgWjcyCBX94EFF1PdeKoPEL7#z6MkwdX9kWL4qkZiQ1oG73WCKgWjcyCBX94EFF1PdeKoPEL7","proofPurpose":"assertionMethod","proofValue":"z3XG4m5mHcJLhdWCw9rxaGKf8u55rbhKfUDVkrQTQAyZ5NuC8fiKsrxh8BJ8fuQMQ3bkPkSuV2mYp2aYTc1WhxwyE"}]}
''';

      final log = DidWebVhLog.fromJsonLines(jsonLines);
      expect(log.entries.length, equals(2));

      expect(
        log.entries[0].parameters.nextKeyHashes,
        contains('QmZZmfw1J2Addwy5JSAobLEjvy5dVSNj1bxpfsaebseSwx'),
      );
      expect(
        log.entries[1].parameters.updateKeys,
        contains('z6MkwdX9kWL4qkZiQ1oG73WCKgWjcyCBX94EFF1PdeKoPEL7'),
      );

      expect(
        () async => await log.verify(
          options: DidWebVhResolutionOptions(
            resolvingDidUrl: _didUrlOf(log),
            skipProofVerification: true,
            skipResolvedDidDocScidVerification: true,
            skipWitnessVerification: true,
          ),
        ),
        returnsNormally,
      );
    });

    test('should parse log with nextKeyHashes in parameters', () {
      final jsonLines = '''
{"versionId":"1-QmHash","versionTime":"2024-04-05T07:32:58Z","parameters":{"method":"did:webvh:1.0","scid":"QmScid","updateKeys":["z6MkKey1"],"nextKeyHashes":["QmHash1","QmHash2","QmHash3"]},"state":{"@context": ["https://www.w3.org/ns/did/v1"],"id":"did:webvh:QmScid:example.com"},"proof":[{"type":"DataIntegrityProof","cryptosuite":"eddsa-jcs-2022","created":"2024-04-05T07:32:58Z","verificationMethod":"did:key:adfdaf#key1","proofPurpose":"assertionMethod","proofValue":"z2A5qRuCf83hz2KPJJ7nydCgumfBujPjKbHemqWQMNmy6UWcshbx6sA5XB4RctvbCeLp1vFRKcbnxjs7k3iEEomsj"}]}
''';

      final log = DidWebVhLog.fromJsonLines(jsonLines);

      expect(log.entries.length, equals(1));
      expect(log.entries[0].parameters.nextKeyHashes?.length, equals(3));
      expect(log.entries[0].parameters.nextKeyHashes?[0], equals('QmHash1'));
      expect(log.entries[0].parameters.nextKeyHashes?[1], equals('QmHash2'));
      expect(log.entries[0].parameters.nextKeyHashes?[2], equals('QmHash3'));
    });

    test(
      'should parse log with empty nextKeyHashes (deactivates pre-rotation)',
      () {
        final jsonLines = '''
{"versionId":"1-QmHash","versionTime":"2024-04-05T07:32:58Z","parameters":{"method":"did:webvh:1.0","scid":"QmScid","updateKeys":["z6MkKey1"],"nextKeyHashes":[]},"state":{"@context": ["https://www.w3.org/ns/did/v1"],"id":"did:webvh:QmScid:example.com"},"proof":[{"type":"DataIntegrityProof","cryptosuite":"eddsa-jcs-2022","created":"2024-04-05T07:32:58Z","verificationMethod":"did:key:adfdaf#key1","proofPurpose":"assertionMethod","proofValue":"z2A5qRuCf83hz2KPJJ7nydCgumfBujPjKbHemqWQMNmy6UWcshbx6sA5XB4RctvbCeLp1vFRKcbnxjs7k3iEEomsj"}]}
''';

        final log = DidWebVhLog.fromJsonLines(jsonLines);

        expect(log.entries.length, equals(1));
        expect(log.entries[0].parameters.nextKeyHashes, isEmpty);
      },
    );

    test(
      'should parse log where pre-rotation is deactivated then reactivated',
      () {
        final jsonLines = '''
{"versionId":"1-QmHash1","versionTime":"2024-04-05T07:32:58Z","parameters":{"method":"did:webvh:1.0","scid":"QmScid","updateKeys":["z6MkKey1"],"nextKeyHashes":["QmHash1","QmHash2"]},"state":{"@context": ["https://www.w3.org/ns/did/v1"],"id":"did:webvh:QmScid:example.com"},"proof":[{"type":"DataIntegrityProof","cryptosuite":"eddsa-jcs-2022","created":"2024-04-05T07:32:58Z","verificationMethod":"did:key:adfdaf#key1","proofPurpose":"assertionMethod","proofValue":"z2A5qRuCf83hz2KPJJ7nydCgumfBujPjKbHemqWQMNmy6UWcshbx6sA5XB4RctvbCeLp1vFRKcbnxjs7k3iEEomsj"}]}
{"versionId":"2-QmHash2","versionTime":"2024-04-05T08:00:00Z","parameters":{"nextKeyHashes":[]},"state":{"@context": ["https://www.w3.org/ns/did/v1"],"id":"did:webvh:QmScid:example.com"},"proof":[{"type":"DataIntegrityProof","cryptosuite":"eddsa-jcs-2022","created":"2024-04-05T08:00:00Z","verificationMethod":"did:key:adfdaf#key2","proofPurpose":"assertionMethod","proofValue":"z2A5qRuCf83hz2KPJJ7nydCgumfBujPjKbHemqWQMNmy6UWcshbx6sA5XB4RctvbCeLp1vFRKcbnxjs7k3iEEomsj"}]}
{"versionId":"3-QmHash3","versionTime":"2024-04-05T09:00:00Z","parameters":{"nextKeyHashes":["QmHash3"]},"state":{"@context": ["https://www.w3.org/ns/did/v1"],"id":"did:webvh:QmScid:example.com"},"proof":[{"type":"DataIntegrityProof","cryptosuite":"eddsa-jcs-2022","created":"2024-04-05T09:00:00Z","verificationMethod":"did:key:adfdaf#key3","proofPurpose":"assertionMethod","proofValue":"z2A5qRuCf83hz2KPJJ7nydCgumfBujPjKbHemqWQMNmy6UWcshbx6sA5XB4RctvbCeLp1vFRKcbnxjs7k3iEEomsj"}]}
''';

        final log = DidWebVhLog.fromJsonLines(jsonLines);

        expect(log.entries.length, equals(3));
        expect(log.entries[0].parameters.nextKeyHashes, hasLength(2));
        expect(log.entries[1].parameters.nextKeyHashes, isEmpty); // Deactivated
        expect(
          log.entries[2].parameters.nextKeyHashes,
          hasLength(1),
        ); // Reactivated
      },
    );

    test('should demonstrate pre-rotation with multiple keys', () {
      final jsonLines = '''
{"versionId":"1-QmHash1","versionTime":"2024-04-05T07:32:58Z","parameters":{"method":"did:webvh:1.0","scid":"QmScid","updateKeys":["z6MkKey1","z6MkKey2"],"nextKeyHashes":["QmHash1","QmHash2","QmHash3"]},"state":{"@context": ["https://www.w3.org/ns/did/v1"],"id":"did:webvh:QmScid:example.com"},"proof":[{"type":"DataIntegrityProof","cryptosuite":"eddsa-jcs-2022","created":"2024-04-05T07:32:58Z","verificationMethod":"did:key:adfdaf#key1","proofPurpose":"assertionMethod","proofValue":"z2A5qRuCf83hz2KPJJ7nydCgumfBujPjKbHemqWQMNmy6UWcshbx6sA5XB4RctvbCeLp1vFRKcbnxjs7k3iEEomsj"}]}
{"versionId":"2-QmHash2","versionTime":"2024-04-05T08:00:00Z","parameters":{"updateKeys":["z6MkKey3"],"nextKeyHashes":["QmHash4","QmHash5"]},"state":{"@context": ["https://www.w3.org/ns/did/v1"],"id":"did:webvh:QmScid:example.com"},"proof":[{"type":"DataIntegrityProof","cryptosuite":"eddsa-jcs-2022","created":"2024-04-05T08:00:00Z","verificationMethod":"did:key:adfdaf#key3","proofPurpose":"assertionMethod","proofValue":"z2A5qRuCf83hz2KPJJ7nydCgumfBujPjKbHemqWQMNmy6UWcshbx6sA5XB4RctvbCeLp1vFRKcbnxjs7k3iEEomsj"}]}
''';

      final log = DidWebVhLog.fromJsonLines(jsonLines);

      expect(log.entries.length, equals(2));
      expect(log.entries[0].parameters.updateKeys, hasLength(2));
      expect(log.entries[0].parameters.nextKeyHashes, hasLength(3));
      expect(log.entries[1].parameters.updateKeys, hasLength(1));
      expect(log.entries[1].parameters.nextKeyHashes, hasLength(2));
    });

    test('should parse log with nextKeyHashes inheritance', () {
      final jsonLines = '''
{"versionId":"1-QmHash1","versionTime":"2024-04-05T07:32:58Z","parameters":{"method":"did:webvh:1.0","scid":"QmScid","updateKeys":["z6MkKey1"],"nextKeyHashes":["QmHash1","QmHash2"]},"state":{"@context": ["https://www.w3.org/ns/did/v1"],"id":"did:webvh:QmScid:example.com"},"proof":[{"type":"DataIntegrityProof","cryptosuite":"eddsa-jcs-2022","created":"2024-04-05T07:32:58Z","verificationMethod":"did:key:adfdaf#key1","proofPurpose":"assertionMethod","proofValue":"z2A5qRuCf83hz2KPJJ7nydCgumfBujPjKbHemqWQMNmy6UWcshbx6sA5XB4RctvbCeLp1vFRKcbnxjs7k3iEEomsj"}]}
{"versionId":"2-QmHash2","versionTime":"2024-04-05T08:00:00Z","parameters":{"updateKeys":["z6MkKey2"]},"state":{"@context": ["https://www.w3.org/ns/did/v1"],"id":"did:webvh:QmScid:example.com"},"proof":[{"type":"DataIntegrityProof","cryptosuite":"eddsa-jcs-2022","created":"2024-04-05T08:00:00Z","verificationMethod":"did:key:adfdaf#key2","proofPurpose":"assertionMethod","proofValue":"z2A5qRuCf83hz2KPJJ7nydCgumfBujPjKbHemqWQMNmy6UWcshbx6sA5XB4RctvbCeLp1vFRKcbnxjs7k3iEEomsj"}]}
''';

      final log = DidWebVhLog.fromJsonLines(jsonLines);

      expect(log.entries.length, equals(2));
      expect(log.entries[0].parameters.nextKeyHashes, hasLength(2));
      expect(log.entries[1].parameters.nextKeyHashes, isNull);
    });

    test(
      'should throw SsiException when updateKey is not pre-committed in nextKeyHashes',
      () {
        final jsonLines = '''
{"versionId":"1-QmHash1","versionTime":"2024-04-05T07:32:58Z","parameters":{"method":"did:webvh:1.0","scid":"QmScid","updateKeys":["z6MkKey1"],"nextKeyHashes":["QmHashA","QmHashB"]},"state":{"@context": ["https://www.w3.org/ns/did/v1"],"id":"did:webvh:QmScid:example.com"},"proof":[{"type":"DataIntegrityProof","cryptosuite":"eddsa-jcs-2022","created":"2024-04-05T07:32:58Z","verificationMethod":"did:key:adfdaf#key1","proofPurpose":"assertionMethod","proofValue":"z2A5qRuCf83hz2KPJJ7nydCgumfBujPjKbHemqWQMNmy6UWcshbx6sA5XB4RctvbCeLp1vFRKcbnxjs7k3iEEomsj"}]}
{"versionId":"2-QmHash2","versionTime":"2024-04-05T08:00:00Z","parameters":{"updateKeys":["z6MkKeyUnauthorized"],"nextKeyHashes":["QmHashC"]},"state":{"@context": ["https://www.w3.org/ns/did/v1"],"id":"did:webvh:QmScid:example.com"},"proof":[{"type":"DataIntegrityProof","cryptosuite":"eddsa-jcs-2022","created":"2024-04-05T08:00:00Z","verificationMethod":"did:key:adfdaf#key2","proofPurpose":"assertionMethod","proofValue":"z2A5qRuCf83hz2KPJJ7nydCgumfBujPjKbHemqWQMNmy6UWcshbx6sA5XB4RctvbCeLp1vFRKcbnxjs7k3iEEomsj"}]}
''';

        final log = DidWebVhLog.fromJsonLines(jsonLines);

        expect(
          () => log.verify(
            options: DidWebVhResolutionOptions(
              skipHashEntryVerification: true,
              skipAllProofRelatedVerification: true,
              skipScidVerification: true,
              resolvingDidUrl: _didUrlOf(log),
              skipResolvedDidDocScidVerification: true,
            ),
          ),
          throwsA(
            isA<SsiException>().having(
              (e) => e.toString(),
              'message',
              contains(
                'Pre-rotation: updateKey z6MkKeyUnauthorized in entry 2 is not present as a hash in previous entry\'s nextKeyHashes',
              ),
            ),
          ),
        );
      },
    );

    test(
      'should throw SsiException when nextKeyHashes is missing while pre-rotation is active',
      () {
        final jsonLines = '''
{"versionId":"1-QmHash1","versionTime":"2024-04-05T07:32:58Z","parameters":{"method":"did:webvh:1.0","scid":"QmScid","updateKeys":["z6MkKey1"],"nextKeyHashes":["QmHashA","QmHashB"]},"state":{"@context": ["https://www.w3.org/ns/did/v1"],"id":"did:webvh:QmScid:example.com"},"proof":[{"type":"DataIntegrityProof","cryptosuite":"eddsa-jcs-2022","created":"2024-04-05T07:32:58Z","verificationMethod":"did:key:adfdaf#key1","proofPurpose":"assertionMethod","proofValue":"z2A5qRuCf83hz2KPJJ7nydCgumfBujPjKbHemqWQMNmy6UWcshbx6sA5XB4RctvbCeLp1vFRKcbnxjs7k3iEEomsj"}]}
{"versionId":"2-QmHash2","versionTime":"2024-04-05T08:00:00Z","parameters":{"updateKeys":["z6MkKey2"]},"state":{"@context": ["https://www.w3.org/ns/did/v1"],"id":"did:webvh:QmScid:example.com"},"proof":[{"type":"DataIntegrityProof","cryptosuite":"eddsa-jcs-2022","created":"2024-04-05T08:00:00Z","verificationMethod":"did:key:adfdaf#key2","proofPurpose":"assertionMethod","proofValue":"z2A5qRuCf83hz2KPJJ7nydCgumfBujPjKbHemqWQMNmy6UWcshbx6sA5XB4RctvbCeLp1vFRKcbnxjs7k3iEEomsj"}]}
''';

        final log = DidWebVhLog.fromJsonLines(jsonLines);

        expect(
          () => log.verify(
            options: DidWebVhResolutionOptions(
              skipHashEntryVerification: true,
              skipAllProofRelatedVerification: true,
              skipScidVerification: true,
              resolvingDidUrl: _didUrlOf(log),
              skipResolvedDidDocScidVerification: true,
            ),
          ),
          throwsA(
            isA<SsiException>().having(
              (e) => e.toString(),
              'message',
              contains(
                'Pre-rotation active: nextKeyHashes must be present in entry 2',
              ),
            ),
          ),
        );
      },
    );

    test(
      'should throw SsiException when updateKeys is missing while pre-rotation is active',
      () {
        final jsonLines = '''
{"versionId":"1-QmHash1","versionTime":"2024-04-05T07:32:58Z","parameters":{"method":"did:webvh:1.0","scid":"QmScid","updateKeys":["z6MkKey1"],"nextKeyHashes":["QmHashA","QmHashB"]},"state":{"@context": ["https://www.w3.org/ns/did/v1"],"id":"did:webvh:QmScid:example.com"},"proof":[{"type":"DataIntegrityProof","cryptosuite":"eddsa-jcs-2022","created":"2024-04-05T07:32:58Z","verificationMethod":"did:key:adfdaf#key1","proofPurpose":"assertionMethod","proofValue":"z2A5qRuCf83hz2KPJJ7nydCgumfBujPjKbHemqWQMNmy6UWcshbx6sA5XB4RctvbCeLp1vFRKcbnxjs7k3iEEomsj"}]}
{"versionId":"2-QmHash2","versionTime":"2024-04-05T08:00:00Z","parameters":{"nextKeyHashes":["QmHashC"]},"state":{"@context": ["https://www.w3.org/ns/did/v1"],"id":"did:webvh:QmScid:example.com"},"proof":[{"type":"DataIntegrityProof","cryptosuite":"eddsa-jcs-2022","created":"2024-04-05T08:00:00Z","verificationMethod":"did:key:adfdaf#key2","proofPurpose":"assertionMethod","proofValue":"z2A5qRuCf83hz2KPJJ7nydCgumfBujPjKbHemqWQMNmy6UWcshbx6sA5XB4RctvbCeLp1vFRKcbnxjs7k3iEEomsj"}]}
''';

        final log = DidWebVhLog.fromJsonLines(jsonLines);

        expect(
          () => log.verify(
            options: DidWebVhResolutionOptions(
              skipHashEntryVerification: true,
              skipAllProofRelatedVerification: true,
              skipScidVerification: true,
              resolvingDidUrl: _didUrlOf(log),
              skipResolvedDidDocScidVerification: true,
            ),
          ),
          throwsA(
            isA<SsiException>().having(
              (e) => e.toString(),
              'message',
              contains(
                'Pre-rotation active: updateKeys must be present in entry 2',
              ),
            ),
          ),
        );
      },
    );

    test(
      'should throw SsiException when multiple updateKeys have hashes not in nextKeyHashes',
      () {
        final jsonLines = '''
{"versionId":"1-QmHash1","versionTime":"2024-04-05T07:32:58Z","parameters":{"method":"did:webvh:1.0","scid":"QmScid","updateKeys":["z6MkKey1"],"nextKeyHashes":["QmHashA"]},"state":{"@context": ["https://www.w3.org/ns/did/v1"],"id":"did:webvh:QmScid:example.com"},"proof":[{"type":"DataIntegrityProof","cryptosuite":"eddsa-jcs-2022","created":"2024-04-05T07:32:58Z","verificationMethod":"did:key:adfdaf#key1","proofPurpose":"assertionMethod","proofValue":"z2A5qRuCf83hz2KPJJ7nydCgumfBujPjKbHemqWQMNmy6UWcshbx6sA5XB4RctvbCeLp1vFRKcbnxjs7k3iEEomsj"}]}
{"versionId":"2-QmHash2","versionTime":"2024-04-05T08:00:00Z","parameters":{"updateKeys":["z6MkKey2","z6MkKey3","z6MkKey4"],"nextKeyHashes":["QmHashB"]},"state":{"@context": ["https://www.w3.org/ns/did/v1"],"id":"did:webvh:QmScid:example.com"},"proof":[{"type":"DataIntegrityProof","cryptosuite":"eddsa-jcs-2022","created":"2024-04-05T08:00:00Z","verificationMethod":"did:key:adfdaf#key2","proofPurpose":"assertionMethod","proofValue":"z2A5qRuCf83hz2KPJJ7nydCgumfBujPjKbHemqWQMNmy6UWcshbx6sA5XB4RctvbCeLp1vFRKcbnxjs7k3iEEomsj"}]}
''';

        final log = DidWebVhLog.fromJsonLines(jsonLines);

        expect(
          () async => await log.verify(
            options: DidWebVhResolutionOptions(
              skipHashEntryVerification: true,
              skipAllProofRelatedVerification: true,
              skipScidVerification: true,
              resolvingDidUrl: _didUrlOf(log),
              skipResolvedDidDocScidVerification: true,
            ),
          ),
          throwsA(
            isA<SsiException>().having(
              (e) => e.toString(),
              'message',
              contains(
                'is not present as a hash in previous entry\'s nextKeyHashes',
              ),
            ),
          ),
        );
      },
    );

    test(
      'should throw SsiException when pre-rotation constraint violated with empty updateKeys',
      () {
        final jsonLines = '''
{"versionId":"1-QmHash1","versionTime":"2024-04-05T07:32:58Z","parameters":{"method":"did:webvh:1.0","scid":"QmScid","updateKeys":["z6MkKey1"],"nextKeyHashes":["QmHashA"]},"state":{"@context": ["https://www.w3.org/ns/did/v1"],"id":"did:webvh:QmScid:example.com"},"proof":[{"type":"DataIntegrityProof","cryptosuite":"eddsa-jcs-2022","created":"2024-04-05T07:32:58Z","verificationMethod":"did:key:adfdaf#key1","proofPurpose":"assertionMethod","proofValue":"z2A5qRuCf83hz2KPJJ7nydCgumfBujPjKbHemqWQMNmy6UWcshbx6sA5XB4RctvbCeLp1vFRKcbnxjs7k3iEEomsj"}]}
{"versionId":"2-QmHash2","versionTime":"2024-04-05T08:00:00Z","parameters":{"updateKeys":[],"nextKeyHashes":["QmHashB"]},"state":{"@context": ["https://www.w3.org/ns/did/v1"],"id":"did:webvh:QmScid:example.com"},"proof":[{"type":"DataIntegrityProof","cryptosuite":"eddsa-jcs-2022","created":"2024-04-05T08:00:00Z","verificationMethod":"did:key:adfdaf#key2","proofPurpose":"assertionMethod","proofValue":"z2A5qRuCf83hz2KPJJ7nydCgumfBujPjKbHemqWQMNmy6UWcshbx6sA5XB4RctvbCeLp1vFRKcbnxjs7k3iEEomsj"}]}
''';

        final log = DidWebVhLog.fromJsonLines(jsonLines);

        expect(
          () async => await log.verify(
            options: DidWebVhResolutionOptions(
              skipHashEntryVerification: true,
              skipAllProofRelatedVerification: true,
              skipScidVerification: true,
              resolvingDidUrl: _didUrlOf(log),
              skipResolvedDidDocScidVerification: true,
            ),
          ),
          returnsNormally,
        );
      },
    );

    test(
      'should validate pre-rotation chain across multiple key rotations',
      () {
        final jsonLines = '''
{"versionId":"1-QmHash1","versionTime":"2024-04-05T07:00:00Z","parameters":{"method":"did:webvh:1.0","scid":"QmScid","updateKeys":["z6MkKey1"],"nextKeyHashes":["QmHashForKey2"]},"state":{"@context": ["https://www.w3.org/ns/did/v1"],"id":"did:webvh:QmScid:example.com"},"proof":[{"type":"DataIntegrityProof","cryptosuite":"eddsa-jcs-2022","created":"2024-04-05T07:00:00Z","verificationMethod":"did:key:adfdaf#key1","proofPurpose":"assertionMethod","proofValue":"z2A5qRuCf83hz2KPJJ7nydCgumfBujPjKbHemqWQMNmy6UWcshbx6sA5XB4RctvbCeLp1vFRKcbnxjs7k3iEEomsj"}]}
{"versionId":"2-QmHash2","versionTime":"2024-04-05T08:00:00Z","parameters":{"updateKeys":["z6MkKey2"],"nextKeyHashes":["QmHashForKey3"]},"state":{"@context": ["https://www.w3.org/ns/did/v1"],"id":"did:webvh:QmScid:example.com"},"proof":[{"type":"DataIntegrityProof","cryptosuite":"eddsa-jcs-2022","created":"2024-04-05T08:00:00Z","verificationMethod":"did:key:adfdaf#key2","proofPurpose":"assertionMethod","proofValue":"z2A5qRuCf83hz2KPJJ7nydCgumfBujPjKbHemqWQMNmy6UWcshbx6sA5XB4RctvbCeLp1vFRKcbnxjs7k3iEEomsj"}]}
{"versionId":"3-QmHash3","versionTime":"2024-04-05T09:00:00Z","parameters":{"updateKeys":["z6MkKeyWrong"],"nextKeyHashes":["QmHashForKey4"]},"state":{"@context": ["https://www.w3.org/ns/did/v1"],"id":"did:webvh:QmScid:example.com"},"proof":[{"type":"DataIntegrityProof","cryptosuite":"eddsa-jcs-2022","created":"2024-04-05T09:00:00Z","verificationMethod":"did:key:adfdaf#key3","proofPurpose":"assertionMethod","proofValue":"z2A5qRuCf83hz2KPJJ7nydCgumfBujPjKbHemqWQMNmy6UWcshbx6sA5XB4RctvbCeLp1vFRKcbnxjs7k3iEEomsj"}]}
''';

        final log = DidWebVhLog.fromJsonLines(jsonLines);

        expect(
          () async => await log.verify(
            options: DidWebVhResolutionOptions(
              skipHashEntryVerification: true,
              skipAllProofRelatedVerification: true,
              skipScidVerification: true,
              resolvingDidUrl: _didUrlOf(log),
              skipResolvedDidDocScidVerification: true,
            ),
          ),
          throwsA(
            isA<SsiException>().having(
              (e) => e.toString(),
              'message',
              allOf([
                contains('Pre-rotation'),
                contains(
                  'is not present as a hash in previous entry\'s nextKeyHashes',
                ),
              ]),
            ),
          ),
        );
      },
    );

    test(
      'should throw SsiException when first entry has nextKeyHashes but second entry violates it',
      () {
        final jsonLines = '''
{"versionId":"1-QmHash1","versionTime":"2024-04-05T07:32:58Z","parameters":{"method":"did:webvh:1.0","scid":"QmScid","updateKeys":["z6MkKey1"],"nextKeyHashes":["QmOnlyThisHashAllowed"]},"state":{"@context": ["https://www.w3.org/ns/did/v1"],"id":"did:webvh:QmScid:example.com"},"proof":[{"type":"DataIntegrityProof","cryptosuite":"eddsa-jcs-2022","created":"2024-04-05T07:32:58Z","verificationMethod":"did:key:adfdaf#key1","proofPurpose":"assertionMethod","proofValue":"z2A5qRuCf83hz2KPJJ7nydCgumfBujPjKbHemqWQMNmy6UWcshbx6sA5XB4RctvbCeLp1vFRKcbnxjs7k3iEEomsj"}]}
{"versionId":"2-QmHash2","versionTime":"2024-04-05T08:00:00Z","parameters":{"updateKeys":["z6MkKeyNotInNextKeyHashes"],"nextKeyHashes":["QmSomeOtherHash"]},"state":{"@context": ["https://www.w3.org/ns/did/v1"],"id":"did:webvh:QmScid:example.com"},"proof":[{"type":"DataIntegrityProof","cryptosuite":"eddsa-jcs-2022","created":"2024-04-05T08:00:00Z","verificationMethod":"did:key:adfdaf#key2","proofPurpose":"assertionMethod","proofValue":"z2A5qRuCf83hz2KPJJ7nydCgumfBujPjKbHemqWQMNmy6UWcshbx6sA5XB4RctvbCeLp1vFRKcbnxjs7k3iEEomsj"}]}
''';

        final log = DidWebVhLog.fromJsonLines(jsonLines);

        expect(
          () async => await log.verify(
            options: DidWebVhResolutionOptions(
              skipHashEntryVerification: true,
              skipAllProofRelatedVerification: true,
              skipScidVerification: true,
              resolvingDidUrl: _didUrlOf(log),
              skipResolvedDidDocScidVerification: true,
            ),
          ),
          throwsA(
            isA<SsiException>().having(
              (e) => e.toString(),
              'message',
              contains(
                'Pre-rotation: updateKey z6MkKeyNotInNextKeyHashes in entry 2 is not present as a hash in previous entry\'s nextKeyHashes',
              ),
            ),
          ),
        );
      },
    );

    test('should validate real data: pre-rotation key rotation cycle', () {
      final jsonLines = '''
{"versionId":"1-QmVPmCDEjUSaENdG1yxk9NgY7igSwqwHzk2cYNVxZr1QPr","versionTime":"2025-07-13T23:43:58Z","parameters":{"method":"did:webvh:1.0","scid":"Qmd1FCL9Vj2vJ433UDfC9MBstK6W6QWSQvYyeNn8va2fai","updateKeys":["z6MkrA8fQayUTmk7E6dfY9N865vJcX5ZkQAKkDPGm1TXiXME","z6MkuyEmpLCctNgEuz53V1tbLfLXdE3HBVjg1ReNwk3UDunz"],"portable":true,"nextKeyHashes":["QmZZmfw1J2Addwy5JSAobLEjvy5dVSNj1bxpfsaebseSwx","QmWZKGATFXYRPdmhpaJcGPBMo9S6iEaDzbBJN4w4wxvhmg","QmVYgnhRF6n9P2b5vw6E2sDBBVWhYHuQ8L37yDDDtMkr1S"],"witness":{"threshold":3,"witnesses":[{"id":"did:key:z6Mkih1iaNrtSYkynhqsVBCsetmGpv1YnANyzGZHzZSZJeG1"},{"id":"did:key:z6MkqmMLmWAMs357diZ4wYJMEVwEsPjau8X5BktJNTRtTWEv"},{"id":"did:key:z6MkoWf85ozvizXJUqfb3CrzXTDVYRQkkhHDa29GErDivZ7U"},{"id":"did:key:z6MkknMS6hC8bWwpHFax1uBkHYzjd4qyaQJB3es12d12mTYH"}]},"watchers":["https://watcher1.affinidi.com/"],"ttl":300},"state":{"@context":["https://www.w3.org/ns/did/v1"],"assertionMethod":["did:webvh:Qmd1FCL9Vj2vJ433UDfC9MBstK6W6QWSQvYyeNn8va2fai:identity.foundation:didwebvh-implementations:implementations:affinidi-didwebvh-rs#key-0"],"authentication":["did:webvh:Qmd1FCL9Vj2vJ433UDfC9MBstK6W6QWSQvYyeNn8va2fai:identity.foundation:didwebvh-implementations:implementations:affinidi-didwebvh-rs#key-0"],"id":"did:webvh:Qmd1FCL9Vj2vJ433UDfC9MBstK6W6QWSQvYyeNn8va2fai:identity.foundation:didwebvh-implementations:implementations:affinidi-didwebvh-rs","keyAgreement":["did:webvh:Qmd1FCL9Vj2vJ433UDfC9MBstK6W6QWSQvYyeNn8va2fai:identity.foundation:didwebvh-implementations:implementations:affinidi-didwebvh-rs#key-0"],"verificationMethod":[{"controller":"did:webvh:Qmd1FCL9Vj2vJ433UDfC9MBstK6W6QWSQvYyeNn8va2fai:identity.foundation:didwebvh-implementations:implementations:affinidi-didwebvh-rs","id":"did:webvh:Qmd1FCL9Vj2vJ433UDfC9MBstK6W6QWSQvYyeNn8va2fai:identity.foundation:didwebvh-implementations:implementations:affinidi-didwebvh-rs#key-0","publicKeyMultibase":"z6MkmCx6AZNHKfJLZtdtWsPMWx26foZ8B6orqVqHwUEFsEWV","type":"Multikey"}]},"proof":[{"type":"DataIntegrityProof","cryptosuite":"eddsa-jcs-2022","created":"2025-07-13T23:43:58Z","verificationMethod":"did:key:z6MkrA8fQayUTmk7E6dfY9N865vJcX5ZkQAKkDPGm1TXiXME#z6MkrA8fQayUTmk7E6dfY9N865vJcX5ZkQAKkDPGm1TXiXME","proofPurpose":"assertionMethod","proofValue":"z2A5qRuCf83hz2KPJJ7nydCgumfBujPjKbHemqWQMNmy6UWcshbx6sA5XB4RctvbCeLp1vFRKcbnxjs7k3iEEomsj"}]}
{"versionId":"2-QmUCFFYYGBJhzZqyouAtvRJ7ULdd8FqSUvwb61FPTMH1Aj","versionTime":"2025-07-13T23:44:37Z","parameters":{"updateKeys":["z6MkwdX9kWL4qkZiQ1oG73WCKgWjcyCBX94EFF1PdeKoPEL7"],"nextKeyHashes":["QmfEfCsT5jfUc7YVHXXTTns3iB8PZyV9EZmuMRdeGxUmy8","QmXD1PK9KTmKz8roHfBkUFLS3h4Ha6NsrBVgdE8ARKWYyj","QmWNN2LiGANCwzBVf7r5ghB846wjCwSUtt6hsA16fSBLpW"],"ttl":60},"state":{"@context":["https://www.w3.org/ns/did/v1"],"assertionMethod":["did:webvh:Qmd1FCL9Vj2vJ433UDfC9MBstK6W6QWSQvYyeNn8va2fai:identity.foundation:didwebvh-implementations:implementations:affinidi-didwebvh-rs#key-0"],"authentication":["did:webvh:Qmd1FCL9Vj2vJ433UDfC9MBstK6W6QWSQvYyeNn8va2fai:identity.foundation:didwebvh-implementations:implementations:affinidi-didwebvh-rs#key-0"],"id":"did:webvh:Qmd1FCL9Vj2vJ433UDfC9MBstK6W6QWSQvYyeNn8va2fai:identity.foundation:didwebvh-implementations:implementations:affinidi-didwebvh-rs","keyAgreement":["did:webvh:Qmd1FCL9Vj2vJ433UDfC9MBstK6W6QWSQvYyeNn8va2fai:identity.foundation:didwebvh-implementations:implementations:affinidi-didwebvh-rs#key-0"],"verificationMethod":[{"controller":"did:webvh:Qmd1FCL9Vj2vJ433UDfC9MBstK6W6QWSQvYyeNn8va2fai:identity.foundation:didwebvh-implementations:implementations:affinidi-didwebvh-rs","id":"did:webvh:Qmd1FCL9Vj2vJ433UDfC9MBstK6W6QWSQvYyeNn8va2fai:identity.foundation:didwebvh-implementations:implementations:affinidi-didwebvh-rs#key-0","publicKeyMultibase":"z6MkmCx6AZNHKfJLZtdtWsPMWx26foZ8B6orqVqHwUEFsEWV","type":"Multikey"}]},"proof":[{"type":"DataIntegrityProof","cryptosuite":"eddsa-jcs-2022","created":"2025-07-13T23:44:37Z","verificationMethod":"did:key:z6MkwdX9kWL4qkZiQ1oG73WCKgWjcyCBX94EFF1PdeKoPEL7#z6MkwdX9kWL4qkZiQ1oG73WCKgWjcyCBX94EFF1PdeKoPEL7","proofPurpose":"assertionMethod","proofValue":"z3XG4m5mHcJLhdWCw9rxaGKf8u55rbhKfUDVkrQTQAyZ5NuC8fiKsrxh8BJ8fuQMQ3bkPkSuV2mYp2aYTc1WhxwyE"}]}
''';

      final log = DidWebVhLog.fromJsonLines(jsonLines);

      // Verify key rotation: entry 2 uses a key that was pre-committed in entry 1
      final entry1NextKeyHashes = log.entries[0].parameters.nextKeyHashes!;
      final entry2UpdateKeys = log.entries[1].parameters.updateKeys!;
      final entry2NextKeyHashes = log.entries[1].parameters.nextKeyHashes!;

      expect(entry1NextKeyHashes, hasLength(3));
      expect(entry2UpdateKeys, hasLength(1));
      expect(entry2NextKeyHashes, hasLength(3));
      expect(
        entry1NextKeyHashes,
        contains('QmZZmfw1J2Addwy5JSAobLEjvy5dVSNj1bxpfsaebseSwx'),
      );
      expect(
        entry2UpdateKeys,
        contains('z6MkwdX9kWL4qkZiQ1oG73WCKgWjcyCBX94EFF1PdeKoPEL7'),
      );
      expect(
        entry2NextKeyHashes,
        contains('QmfEfCsT5jfUc7YVHXXTTns3iB8PZyV9EZmuMRdeGxUmy8'),
      );

      expect(
        () async => await log.verify(
          options: DidWebVhResolutionOptions(
            resolvingDidUrl: _didUrlOf(log),
            skipProofVerification: true,
            skipResolvedDidDocScidVerification: true,
            skipWitnessVerification: true,
          ),
        ),
        returnsNormally,
      );
    });

    test(
      'should verify log up to specific versionId and return document with that versionId',
      () async {
        final jsonLines = '''
{"versionId": "1-QmQWAdDpS6vJJcVNciAd2tSZh6gR4cGYTmbxWtupq19Mi4", "versionTime": "2026-02-02T13:39:29Z", "parameters": {"updateKeys": ["z6MkpEndPpqQXExnJsQqHpc71Bq3L844c2BJGw9sA4bqGRaV"], "method": "did:webvh:1.0", "scid": "QmePoeHMWNAGxwjuJ1VjBV2aqtY997KA2T8CREReLocWu7"}, "state": {"@context": ["https://www.w3.org/ns/did/v1"], "id": "did:webvh:QmePoeHMWNAGxwjuJ1VjBV2aqtY997KA2T8CREReLocWu7:domain.example"}, "proof": [{"type": "DataIntegrityProof", "cryptosuite": "eddsa-jcs-2022", "verificationMethod": "did:key:z6MkpEndPpqQXExnJsQqHpc71Bq3L844c2BJGw9sA4bqGRaV#z6MkpEndPpqQXExnJsQqHpc71Bq3L844c2BJGw9sA4bqGRaV", "created": "2026-02-02T13:39:29Z", "proofPurpose": "assertionMethod", "proofValue": "z3fjSjWbV8eaFMvBFmtyaJUBgenNrqXCXF8S1nAtCXcUpT37ZGrhDTSNfEAJbNsLSJ561vxvxA9LNVhgMjZmotkH6"}]}
{"versionId": "2-Qmch9MxPayzKtkoUsQSi8ihgDGbFDvGZF2RYuGyfEq6fcE", "versionTime": "2026-02-02T13:39:30Z", "parameters": {}, "state": {"@context": ["https://www.w3.org/ns/did/v1", "https://w3id.org/security/multikey/v1", "https://identity.foundation/.well-known/did-configuration/v1"], "id": "did:webvh:QmePoeHMWNAGxwjuJ1VjBV2aqtY997KA2T8CREReLocWu7:domain.example", "authentication": ["did:webvh:QmePoeHMWNAGxwjuJ1VjBV2aqtY997KA2T8CREReLocWu7:domain.example#z6MkqswfEZyUVEhq16WFeTPYhyPCr5iBt7SbqyyUHjEZQd7F"], "assertionMethod": ["did:webvh:QmePoeHMWNAGxwjuJ1VjBV2aqtY997KA2T8CREReLocWu7:domain.example#z6MkqswfEZyUVEhq16WFeTPYhyPCr5iBt7SbqyyUHjEZQd7F"], "verificationMethod": [{"id": "did:webvh:QmePoeHMWNAGxwjuJ1VjBV2aqtY997KA2T8CREReLocWu7:domain.example#z6MkqswfEZyUVEhq16WFeTPYhyPCr5iBt7SbqyyUHjEZQd7F", "controller": "did:webvh:QmePoeHMWNAGxwjuJ1VjBV2aqtY997KA2T8CREReLocWu7:domain.example", "type": "Multikey", "publicKeyMultibase": "z6MkqswfEZyUVEhq16WFeTPYhyPCr5iBt7SbqyyUHjEZQd7F"}], "service": [{"id": "did:webvh:QmePoeHMWNAGxwjuJ1VjBV2aqtY997KA2T8CREReLocWu7:domain.example#domain", "type": "LinkedDomains", "serviceEndpoint": "https://domain.example"}]}, "proof": [{"type": "DataIntegrityProof", "cryptosuite": "eddsa-jcs-2022", "verificationMethod": "did:key:z6MkpEndPpqQXExnJsQqHpc71Bq3L844c2BJGw9sA4bqGRaV#z6MkpEndPpqQXExnJsQqHpc71Bq3L844c2BJGw9sA4bqGRaV", "created": "2026-02-02T13:39:30Z", "proofPurpose": "assertionMethod", "proofValue": "z53xk9p2Rub2eYs8jR65quHFJgH21HjPqJyRuKsQXEtyZKmXFzPsRSFS4otQXgcNTyjvv7F2YnN5Z6CuuM8J6RaXk"}]}
{"versionId": "3-QmXYZ789Hash3Example", "versionTime": "2026-02-02T13:39:31Z", "parameters": {}, "state": {"@context": ["https://www.w3.org/ns/did/v1", "https://w3id.org/security/multikey/v1"], "id": "did:webvh:QmePoeHMWNAGxwjuJ1VjBV2aqtY997KA2T8CREReLocWu7:domain.example", "service": [{"id": "did:webvh:QmePoeHMWNAGxwjuJ1VjBV2aqtY997KA2T8CREReLocWu7:domain.example#service3", "type": "Service3", "serviceEndpoint": "https://service3.example"}], "verificationMethod": [{"id": "did:webvh:QmePoeHMWNAGxwjuJ1VjBV2aqtY997KA2T8CREReLocWu7:domain.example#z6MkuXZdvxqN4W1KK4gtBqH2vFJwJ8sUZH6YP9hzN3Zh5Jt2", "controller": "did:webvh:QmePoeHMWNAGxwjuJ1VjBV2aqtY997KA2T8CREReLocWu7:domain.example", "type": "Multikey", "publicKeyMultibase": "z6MkuXZdvxqN4W1KK4gtBqH2vFJwJ8sUZH6YP9hzN3Zh5Jt2"}]}, "proof": [{"type": "DataIntegrityProof", "cryptosuite": "eddsa-jcs-2022", "verificationMethod": "did:key:z6MkpEndPpqQXExnJsQqHpc71Bq3L844c2BJGw9sA4bqGRaV#z6MkpEndPpqQXExnJsQqHpc71Bq3L844c2BJGw9sA4bqGRaV", "created": "2026-02-02T13:39:31Z", "proofPurpose": "assertionMethod", "proofValue": "z5ExampleProofValue3"}]}
''';

        final log = DidWebVhLog.fromJsonLines(jsonLines);

        expect(log.entries.length, equals(3));

        final (didDoc, _, _) = await log.verify(
          options: DidWebVhResolutionOptions(
            versionId: '2-Qmch9MxPayzKtkoUsQSi8ihgDGbFDvGZF2RYuGyfEq6fcE',
            skipHashEntryVerification: true,
            skipProofVerification: true,
            resolvingDidUrl: _didUrlOf(log),
            skipResolvedDidDocScidVerification: true,
          ),
        );
        expect(didDoc.service[0].id, contains('#domain'));
        expect(didDoc.service[0].id, isNot(contains('#service3')));
      },
    );

    test('should throw SsiException when versionId is not found in log', () {
      final jsonLines = '''
{"versionId": "1-QmQWAdDpS6vJJcVNciAd2tSZh6gR4cGYTmbxWtupq19Mi4", "versionTime": "2026-02-02T13:39:29Z", "parameters": {"updateKeys": ["z6MkpEndPpqQXExnJsQqHpc71Bq3L844c2BJGw9sA4bqGRaV"], "method": "did:webvh:1.0", "scid": "QmePoeHMWNAGxwjuJ1VjBV2aqtY997KA2T8CREReLocWu7"}, "state": {"@context": ["https://www.w3.org/ns/did/v1"], "id": "did:webvh:QmePoeHMWNAGxwjuJ1VjBV2aqtY997KA2T8CREReLocWu7:domain.example"}, "proof": [{"type": "DataIntegrityProof", "cryptosuite": "eddsa-jcs-2022", "verificationMethod": "did:key:z6MkpEndPpqQXExnJsQqHpc71Bq3L844c2BJGw9sA4bqGRaV#z6MkpEndPpqQXExnJsQqHpc71Bq3L844c2BJGw9sA4bqGRaV", "created": "2026-02-02T13:39:29Z", "proofPurpose": "assertionMethod", "proofValue": "z3fjSjWbV8eaFMvBFmtyaJUBgenNrqXCXF8S1nAtCXcUpT37ZGrhDTSNfEAJbNsLSJ561vxvxA9LNVhgMjZmotkH6"}]}
{"versionId": "2-Qmch9MxPayzKtkoUsQSi8ihgDGbFDvGZF2RYuGyfEq6fcE", "versionTime": "2026-02-02T13:39:30Z", "parameters": {}, "state": {"@context": ["https://www.w3.org/ns/did/v1"], "id": "did:webvh:QmePoeHMWNAGxwjuJ1VjBV2aqtY997KA2T8CREReLocWu7:domain.example"}, "proof": [{"type": "DataIntegrityProof", "cryptosuite": "eddsa-jcs-2022", "verificationMethod": "did:key:z6MkpEndPpqQXExnJsQqHpc71Bq3L844c2BJGw9sA4bqGRaV#z6MkpEndPpqQXExnJsQqHpc71Bq3L844c2BJGw9sA4bqGRaV", "created": "2026-02-02T13:39:30Z", "proofPurpose": "assertionMethod", "proofValue": "z53xk9p2Rub2eYs8jR65quHFJgH21HjPqJyRuKsQXEtyZKmXFzPsRSFS4otQXgcNTyjvv7F2YnN5Z6CuuM8J6RaXk"}]}
''';

      final log = DidWebVhLog.fromJsonLines(jsonLines);

      expect(
        () async => await log.verify(
          options: DidWebVhResolutionOptions(
            versionId: '99-QmNonExistentVersionId',
            resolvingDidUrl: _didUrlOf(log),
            skipResolvedDidDocScidVerification: true,
          ),
        ),
        throwsA(
          isA<SsiException>().having(
            (e) => e.toString(),
            'message',
            contains('not found in log'),
          ),
        ),
      );
    });

    test(
      'should throw SsiException when versionId is found but that version is invalid',
      () {
        final jsonLines = '''
{"versionId": "1-QmQWAdDpS6vJJcVNciAd2tSZh6gR4cGYTmbxWtupq19Mi4", "versionTime": "2026-02-02T13:39:29Z", "parameters": {"updateKeys": ["z6MkpEndPpqQXExnJsQqHpc71Bq3L844c2BJGw9sA4bqGRaV"], "method": "did:webvh:1.0", "scid": "QmePoeHMWNAGxwjuJ1VjBV2aqtY997KA2T8CREReLocWu7"}, "state": {"@context": ["https://www.w3.org/ns/did/v1"], "id": "did:webvh:QmePoeHMWNAGxwjuJ1VjBV2aqtY997KA2T8CREReLocWu7:domain.example"}, "proof": [{"type": "DataIntegrityProof", "cryptosuite": "eddsa-jcs-2022", "verificationMethod": "did:key:z6MkpEndPpqQXExnJsQqHpc71Bq3L844c2BJGw9sA4bqGRaV#z6MkpEndPpqQXExnJsQqHpc71Bq3L844c2BJGw9sA4bqGRaV", "created": "2026-02-02T13:39:29Z", "proofPurpose": "assertionMethod", "proofValue": "z3fjSjWbV8eaFMvBFmtyaJUBgenNrqXCXF8S1nAtCXcUpT37ZGrhDTSNfEAJbNsLSJ561vxvxA9LNVhgMjZmotkH6"}]}
{"versionId": "2-QmInvalidHashForVersion2", "versionTime": "2026-02-02T13:39:30Z", "parameters": {}, "state": {"@context": ["https://www.w3.org/ns/did/v1"], "id": "did:webvh:QmePoeHMWNAGxwjuJ1VjBV2aqtY997KA2T8CREReLocWu7:domain.example"}, "proof": [{"type": "DataIntegrityProof", "cryptosuite": "eddsa-jcs-2022", "verificationMethod": "did:key:z6MkpEndPpqQXExnJsQqHpc71Bq3L844c2BJGw9sA4bqGRaV#z6MkpEndPpqQXExnJsQqHpc71Bq3L844c2BJGw9sA4bqGRaV", "created": "2026-02-02T13:39:30Z", "proofPurpose": "assertionMethod", "proofValue": "z53xk9p2Rub2eYs8jR65quHFJgH21HjPqJyRuKsQXEtyZKmXFzPsRSFS4otQXgcNTyjvv7F2YnN5Z6CuuM8J6RaXk"}]}
{"versionId": "3-Qmch9MxPayzKtkoUsQSi8ihgDGbFDvGZF2RYuGyfEq6fcE", "versionTime": "2026-02-02T13:39:31Z", "parameters": {}, "state": {"@context": ["https://www.w3.org/ns/did/v1"], "id": "did:webvh:QmePoeHMWNAGxwjuJ1VjBV2aqtY997KA2T8CREReLocWu7:domain.example"}, "proof": [{"type": "DataIntegrityProof", "cryptosuite": "eddsa-jcs-2022", "verificationMethod": "did:key:z6MkpEndPpqQXExnJsQqHpc71Bq3L844c2BJGw9sA4bqGRaV#z6MkpEndPpqQXExnJsQqHpc71Bq3L844c2BJGw9sA4bqGRaV", "created": "2026-02-02T13:39:31Z", "proofPurpose": "assertionMethod", "proofValue": "z5ExampleProofValue3"}]}
''';

        final log = DidWebVhLog.fromJsonLines(jsonLines);

        expect(
          () async => await log.verify(
            options: DidWebVhResolutionOptions(
              versionId: '2-QmInvalidHashForVersion2',
              resolvingDidUrl: _didUrlOf(log),
              skipProofVerification: true,
              skipResolvedDidDocScidVerification: true,
            ),
          ),
          throwsA(
            isA<SsiException>().having(
              (e) => e.toString(),
              'message',
              contains('EntryHash verification failed'),
            ),
          ),
        );
      },
    );

    test(
      'should verify log up to specific versionTime and return last document at or before that time',
      () async {
        final jsonLines = '''
{"versionId": "1-QmQWAdDpS6vJJcVNciAd2tSZh6gR4cGYTmbxWtupq19Mi4", "versionTime": "2026-02-02T13:39:29Z", "parameters": {"updateKeys": ["z6MkpEndPpqQXExnJsQqHpc71Bq3L844c2BJGw9sA4bqGRaV"], "method": "did:webvh:1.0", "scid": "QmePoeHMWNAGxwjuJ1VjBV2aqtY997KA2T8CREReLocWu7"}, "state": {"@context": ["https://www.w3.org/ns/did/v1"], "id": "did:webvh:QmePoeHMWNAGxwjuJ1VjBV2aqtY997KA2T8CREReLocWu7:domain.example"}, "proof": [{"type": "DataIntegrityProof", "cryptosuite": "eddsa-jcs-2022", "verificationMethod": "did:key:z6MkpEndPpqQXExnJsQqHpc71Bq3L844c2BJGw9sA4bqGRaV#z6MkpEndPpqQXExnJsQqHpc71Bq3L844c2BJGw9sA4bqGRaV", "created": "2026-02-02T13:39:29Z", "proofPurpose": "assertionMethod", "proofValue": "z3fjSjWbV8eaFMvBFmtyaJUBgenNrqXCXF8S1nAtCXcUpT37ZGrhDTSNfEAJbNsLSJ561vxvxA9LNVhgMjZmotkH6"}]}
{"versionId": "2-Qmch9MxPayzKtkoUsQSi8ihgDGbFDvGZF2RYuGyfEq6fcE", "versionTime": "2026-02-02T13:39:30Z", "parameters": {}, "state": {"@context": ["https://www.w3.org/ns/did/v1"], "id": "did:webvh:QmePoeHMWNAGxwjuJ1VjBV2aqtY997KA2T8CREReLocWu7:domain.example", "service": [{"id": "did:webvh:QmePoeHMWNAGxwjuJ1VjBV2aqtY997KA2T8CREReLocWu7:domain.example#service2", "type": "Service2", "serviceEndpoint": "https://service2.example"}]}, "proof": [{"type": "DataIntegrityProof", "cryptosuite": "eddsa-jcs-2022", "verificationMethod": "did:key:z6MkpEndPpqQXExnJsQqHpc71Bq3L844c2BJGw9sA4bqGRaV#z6MkpEndPpqQXExnJsQqHpc71Bq3L844c2BJGw9sA4bqGRaV", "created": "2026-02-02T13:39:30Z", "proofPurpose": "assertionMethod", "proofValue": "z53xk9p2Rub2eYs8jR65quHFJgH21HjPqJyRuKsQXEtyZKmXFzPsRSFS4otQXgcNTyjvv7F2YnN5Z6CuuM8J6RaXk"}]}
{"versionId": "3-QmXYZ789Hash3Example", "versionTime": "2026-02-02T13:39:31Z", "parameters": {}, "state": {"@context": ["https://www.w3.org/ns/did/v1"], "id": "did:webvh:QmePoeHMWNAGxwjuJ1VjBV2aqtY997KA2T8CREReLocWu7:domain.example", "service": [{"id": "did:webvh:QmePoeHMWNAGxwjuJ1VjBV2aqtY997KA2T8CREReLocWu7:domain.example#service3", "type": "Service3", "serviceEndpoint": "https://service3.example"}]}, "proof": [{"type": "DataIntegrityProof", "cryptosuite": "eddsa-jcs-2022", "verificationMethod": "did:key:z6MkpEndPpqQXExnJsQqHpc71Bq3L844c2BJGw9sA4bqGRaV#z6MkpEndPpqQXExnJsQqHpc71Bq3L844c2BJGw9sA4bqGRaV", "created": "2026-02-02T13:39:31Z", "proofPurpose": "assertionMethod", "proofValue": "z5ExampleProofValue3"}]}
''';

        final log = DidWebVhLog.fromJsonLines(jsonLines);

        expect(log.entries.length, equals(3));
        final (didDoc, _, _) = await log.verify(
          options: DidWebVhResolutionOptions(
            versionTime: DateTime.parse('2026-02-02T13:39:30Z'),
            skipHashEntryVerification: true,
            skipProofVerification: true,
            resolvingDidUrl: _didUrlOf(log),
            skipResolvedDidDocScidVerification: true,
          ),
        );
        expect(didDoc.service[0].id, contains('#service2'));
      },
    );

    test(
      'should throw SsiException when no entries found at or before versionTime',
      () {
        final jsonLines = '''
{"versionId": "1-QmQWAdDpS6vJJcVNciAd2tSZh6gR4cGYTmbxWtupq19Mi4", "versionTime": "2026-02-02T13:39:29Z", "parameters": {"updateKeys": ["z6MkpEndPpqQXExnJsQqHpc71Bq3L844c2BJGw9sA4bqGRaV"], "method": "did:webvh:1.0", "scid": "QmePoeHMWNAGxwjuJ1VjBV2aqtY997KA2T8CREReLocWu7"}, "state": {"@context": ["https://www.w3.org/ns/did/v1"], "id": "did:webvh:QmePoeHMWNAGxwjuJ1VjBV2aqtY997KA2T8CREReLocWu7:domain.example"}, "proof": [{"type": "DataIntegrityProof", "cryptosuite": "eddsa-jcs-2022", "verificationMethod": "did:key:z6MkpEndPpqQXExnJsQqHpc71Bq3L844c2BJGw9sA4bqGRaV#z6MkpEndPpqQXExnJsQqHpc71Bq3L844c2BJGw9sA4bqGRaV", "created": "2026-02-02T13:39:29Z", "proofPurpose": "assertionMethod", "proofValue": "z3fjSjWbV8eaFMvBFmtyaJUBgenNrqXCXF8S1nAtCXcUpT37ZGrhDTSNfEAJbNsLSJ561vxvxA9LNVhgMjZmotkH6"}]}
{"versionId": "2-Qmch9MxPayzKtkoUsQSi8ihgDGbFDvGZF2RYuGyfEq6fcE", "versionTime": "2026-02-02T13:39:30Z", "parameters": {}, "state": {"@context": ["https://www.w3.org/ns/did/v1"], "id": "did:webvh:QmePoeHMWNAGxwjuJ1VjBV2aqtY997KA2T8CREReLocWu7:domain.example", "service": [{"id": "did:webvh:QmePoeHMWNAGxwjuJ1VjBV2aqtY997KA2T8CREReLocWu7:domain.example#service2", "type": "Service2", "serviceEndpoint": "https://service2.example"}]}, "proof": [{"type": "DataIntegrityProof", "cryptosuite": "eddsa-jcs-2022", "verificationMethod": "did:key:z6MkpEndPpqQXExnJsQqHpc71Bq3L844c2BJGw9sA4bqGRaV#z6MkpEndPpqQXExnJsQqHpc71Bq3L844c2BJGw9sA4bqGRaV", "created": "2026-02-02T13:39:30Z", "proofPurpose": "assertionMethod", "proofValue": "z53xk9p2Rub2eYs8jR65quHFJgH21HjPqJyRuKsQXEtyZKmXFzPsRSFS4otQXgcNTyjvv7F2YnN5Z6CuuM8J6RaXk"}]}
''';

        final log = DidWebVhLog.fromJsonLines(jsonLines);

        expect(
          () async => await log.verify(
            options: DidWebVhResolutionOptions(
              versionTime: DateTime.parse('2026-02-02T13:39:28Z'),
              skipHashEntryVerification: true,
              skipProofVerification: true,
              resolvingDidUrl: _didUrlOf(log),
              skipResolvedDidDocScidVerification: true,
            ),
          ),
          throwsA(
            isA<SsiException>().having(
              (e) => e.toString(),
              'message',
              contains('No entries found at or before versionTime'),
            ),
          ),
        );
      },
    );

    test(
      'should verify log up to specific versionNumber and return document with that versionNumber',
      () async {
        final jsonLines = '''
{"versionId": "1-QmQWAdDpS6vJJcVNciAd2tSZh6gR4cGYTmbxWtupq19Mi4", "versionTime": "2026-02-02T13:39:29Z", "parameters": {"updateKeys": ["z6MkpEndPpqQXExnJsQqHpc71Bq3L844c2BJGw9sA4bqGRaV"], "method": "did:webvh:1.0", "scid": "QmePoeHMWNAGxwjuJ1VjBV2aqtY997KA2T8CREReLocWu7"}, "state": {"@context": ["https://www.w3.org/ns/did/v1"], "id": "did:webvh:QmePoeHMWNAGxwjuJ1VjBV2aqtY997KA2T8CREReLocWu7:domain.example"}, "proof": [{"type": "DataIntegrityProof", "cryptosuite": "eddsa-jcs-2022", "verificationMethod": "did:key:z6MkpEndPpqQXExnJsQqHpc71Bq3L844c2BJGw9sA4bqGRaV#z6MkpEndPpqQXExnJsQqHpc71Bq3L844c2BJGw9sA4bqGRaV", "created": "2026-02-02T13:39:29Z", "proofPurpose": "assertionMethod", "proofValue": "z3fjSjWbV8eaFMvBFmtyaJUBgenNrqXCXF8S1nAtCXcUpT37ZGrhDTSNfEAJbNsLSJ561vxvxA9LNVhgMjZmotkH6"}]}
{"versionId": "2-Qmch9MxPayzKtkoUsQSi8ihgDGbFDvGZF2RYuGyfEq6fcE", "versionTime": "2026-02-02T13:39:30Z", "parameters": {}, "state": {"@context": ["https://www.w3.org/ns/did/v1"], "id": "did:webvh:QmePoeHMWNAGxwjuJ1VjBV2aqtY997KA2T8CREReLocWu7:domain.example", "service": [{"id": "did:webvh:QmePoeHMWNAGxwjuJ1VjBV2aqtY997KA2T8CREReLocWu7:domain.example#service2", "type": "Service2", "serviceEndpoint": "https://service2.example"}]}, "proof": [{"type": "DataIntegrityProof", "cryptosuite": "eddsa-jcs-2022", "verificationMethod": "did:key:z6MkpEndPpqQXExnJsQqHpc71Bq3L844c2BJGw9sA4bqGRaV#z6MkpEndPpqQXExnJsQqHpc71Bq3L844c2BJGw9sA4bqGRaV", "created": "2026-02-02T13:39:30Z", "proofPurpose": "assertionMethod", "proofValue": "z53xk9p2Rub2eYs8jR65quHFJgH21HjPqJyRuKsQXEtyZKmXFzPsRSFS4otQXgcNTyjvv7F2YnN5Z6CuuM8J6RaXk"}]}
{"versionId": "3-QmXYZ789Hash3Example", "versionTime": "2026-02-02T13:39:31Z", "parameters": {}, "state": {"@context": ["https://www.w3.org/ns/did/v1"], "id": "did:webvh:QmePoeHMWNAGxwjuJ1VjBV2aqtY997KA2T8CREReLocWu7:domain.example", "service": [{"id": "did:webvh:QmePoeHMWNAGxwjuJ1VjBV2aqtY997KA2T8CREReLocWu7:domain.example#service3", "type": "Service3", "serviceEndpoint": "https://service3.example"}]}, "proof": [{"type": "DataIntegrityProof", "cryptosuite": "eddsa-jcs-2022", "verificationMethod": "did:key:z6MkpEndPpqQXExnJsQqHpc71Bq3L844c2BJGw9sA4bqGRaV#z6MkpEndPpqQXExnJsQqHpc71Bq3L844c2BJGw9sA4bqGRaV", "created": "2026-02-02T13:39:31Z", "proofPurpose": "assertionMethod", "proofValue": "z5ExampleProofValue3"}]}
''';

        final log = DidWebVhLog.fromJsonLines(jsonLines);

        expect(log.entries.length, equals(3));
        final (didDoc, _, _) = await log.verify(
          options: DidWebVhResolutionOptions(
            versionNumber: 2,
            skipHashEntryVerification: true,
            skipProofVerification: true,
            resolvingDidUrl: _didUrlOf(log),
            skipResolvedDidDocScidVerification: true,
          ),
        );
        expect(didDoc.service[0].id, contains('#service2'));
      },
    );

    test(
      'should throw SsiException when versionNumber is not found in log',
      () {
        final jsonLines = '''
{"versionId": "1-QmQWAdDpS6vJJcVNciAd2tSZh6gR4cGYTmbxWtupq19Mi4", "versionTime": "2026-02-02T13:39:29Z", "parameters": {"updateKeys": ["z6MkpEndPpqQXExnJsQqHpc71Bq3L844c2BJGw9sA4bqGRaV"], "method": "did:webvh:1.0", "scid": "QmePoeHMWNAGxwjuJ1VjBV2aqtY997KA2T8CREReLocWu7"}, "state": {"@context": ["https://www.w3.org/ns/did/v1"], "id": "did:webvh:QmePoeHMWNAGxwjuJ1VjBV2aqtY997KA2T8CREReLocWu7:domain.example"}, "proof": [{"type": "DataIntegrityProof", "cryptosuite": "eddsa-jcs-2022", "verificationMethod": "did:key:z6MkpEndPpqQXExnJsQqHpc71Bq3L844c2BJGw9sA4bqGRaV#z6MkpEndPpqQXExnJsQqHpc71Bq3L844c2BJGw9sA4bqGRaV", "created": "2026-02-02T13:39:29Z", "proofPurpose": "assertionMethod", "proofValue": "z3fjSjWbV8eaFMvBFmtyaJUBgenNrqXCXF8S1nAtCXcUpT37ZGrhDTSNfEAJbNsLSJ561vxvxA9LNVhgMjZmotkH6"}]}
{"versionId": "2-Qmch9MxPayzKtkoUsQSi8ihgDGbFDvGZF2RYuGyfEq6fcE", "versionTime": "2026-02-02T13:39:30Z", "parameters": {}, "state": {"@context": ["https://www.w3.org/ns/did/v1"], "id": "did:webvh:QmePoeHMWNAGxwjuJ1VjBV2aqtY997KA2T8CREReLocWu7:domain.example", "service": [{"id": "did:webvh:QmePoeHMWNAGxwjuJ1VjBV2aqtY997KA2T8CREReLocWu7:domain.example#service2", "type": "Service2", "serviceEndpoint": "https://service2.example"}]}, "proof": [{"type": "DataIntegrityProof", "cryptosuite": "eddsa-jcs-2022", "verificationMethod": "did:key:z6MkpEndPpqQXExnJsQqHpc71Bq3L844c2BJGw9sA4bqGRaV#z6MkpEndPpqQXExnJsQqHpc71Bq3L844c2BJGw9sA4bqGRaV", "created": "2026-02-02T13:39:30Z", "proofPurpose": "assertionMethod", "proofValue": "z53xk9p2Rub2eYs8jR65quHFJgH21HjPqJyRuKsQXEtyZKmXFzPsRSFS4otQXgcNTyjvv7F2YnN5Z6CuuM8J6RaXk"}]}
''';

        final log = DidWebVhLog.fromJsonLines(jsonLines);

        expect(
          () async => await log.verify(
            options: DidWebVhResolutionOptions(
              versionNumber: 99,
              resolvingDidUrl: _didUrlOf(log),
              skipResolvedDidDocScidVerification: true,
            ),
          ),
          throwsA(
            isA<SsiException>().having(
              (e) => e.toString(),
              'message',
              contains('not found in log'),
            ),
          ),
        );
      },
    );

    test('_proofMustBeValid throws if cryptosuite is missing from proof', () {
      final jsonLines = '''
{"versionId": "1-QmQWAdDpS6vJJcVNciAd2tSZh6gR4cGYTmbxWtupq19Mi4", "versionTime": "2026-02-02T13:39:29Z", "parameters": {"updateKeys": ["z6MkpEndPpqQXExnJsQqHpc71Bq3L844c2BJGw9sA4bqGRaV"], "method": "did:webvh:1.0", "scid": "QmePoeHMWNAGxwjuJ1VjBV2aqtY997KA2T8CREReLocWu7"}, "state": {"@context": ["https://www.w3.org/ns/did/v1"], "id": "did:webvh:QmePoeHMWNAGxwjuJ1VjBV2aqtY997KA2T8CREReLocWu7:domain.example"}, "proof": [{"type": "DataIntegrityProof", "verificationMethod": "did:key:z6MkpEndPpqQXExnJsQqHpc71Bq3L844c2BJGw9sA4bqGRaV#z6MkpEndPpqQXExnJsQqHpc71Bq3L844c2BJGw9sA4bqGRaV", "created": "2026-02-02T13:39:29Z", "proofPurpose": "assertionMethod", "proofValue": "z3fjSjWbV8eaFMvBFmtyaJUBgenNrqXCXF8S1nAtCXcUpT37ZGrhDTSNfEAJbNsLSJ561vxvxA9LNVhgMjZmotkH6"}]}
''';

      expect(
        () => DidWebVhLog.fromJsonLines(jsonLines),
        throwsA(
          isA<SsiException>().having(
            (e) => e.toString(),
            'message',
            contains('Invalid cryptosuite'),
          ),
        ),
      );
    });

    test(
      '_proofMustBeValid throws if verificationMethod is missing from proof',
      () {
        final jsonLines = '''
{"versionId": "1-QmQWAdDpS6vJJcVNciAd2tSZh6gR4cGYTmbxWtupq19Mi4", "versionTime": "2026-02-02T13:39:29Z", "parameters": {"updateKeys": ["z6MkpEndPpqQXExnJsQqHpc71Bq3L844c2BJGw9sA4bqGRaV"], "method": "did:webvh:1.0", "scid": "QmePoeHMWNAGxwjuJ1VjBV2aqtY997KA2T8CREReLocWu7"}, "state": {"@context": ["https://www.w3.org/ns/did/v1"], "id": "did:webvh:QmePoeHMWNAGxwjuJ1VjBV2aqtY997KA2T8CREReLocWu7:domain.example"}, "proof": [{"type": "DataIntegrityProof", "cryptosuite": "eddsa-jcs-2022", "created": "2026-02-02T13:39:29Z", "proofPurpose": "assertionMethod", "proofValue": "z3fjSjWbV8eaFMvBFmtyaJUBgenNrqXCXF8S1nAtCXcUpT37ZGrhDTSNfEAJbNsLSJ561vxvxA9LNVhgMjZmotkH6"}]}
''';

        expect(
          () => DidWebVhLog.fromJsonLines(jsonLines),
          throwsA(
            isA<TypeError>().having(
              (e) => e.toString(),
              'message',
              contains('\'Null\' is not a subtype of type \'String\''),
            ),
          ),
        );
      },
    );

    test('_proofMustBeValid throws if proofValue is missing from proof', () {
      final jsonLines = '''
{"versionId": "1-QmQWAdDpS6vJJcVNciAd2tSZh6gR4cGYTmbxWtupq19Mi4", "versionTime": "2026-02-02T13:39:29Z", "parameters": {"updateKeys": ["z6MkpEndPpqQXExnJsQqHpc71Bq3L844c2BJGw9sA4bqGRaV"], "method": "did:webvh:1.0", "scid": "QmePoeHMWNAGxwjuJ1VjBV2aqtY997KA2T8CREReLocWu7"}, "state": {"@context": ["https://www.w3.org/ns/did/v1"], "id": "did:webvh:QmePoeHMWNAGxwjuJ1VjBV2aqtY997KA2T8CREReLocWu7:domain.example"}, "proof": [{"type": "DataIntegrityProof", "cryptosuite": "eddsa-jcs-2022", "verificationMethod": "did:key:z6MkpEndPpqQXExnJsQqHpc71Bq3L844c2BJGw9sA4bqGRaV#z6MkpEndPpqQXExnJsQqHpc71Bq3L844c2BJGw9sA4bqGRaV", "created": "2026-02-02T13:39:29Z", "proofPurpose": "assertionMethod"}]}
''';

      expect(
        () => DidWebVhLog.fromJsonLines(jsonLines),
        throwsA(
          isA<TypeError>().having(
            (e) => e.toString(),
            'message',
            contains('\'Null\' is not a subtype of type \'String\''),
          ),
        ),
      );
    });

    test('_proofMustBeValid throws if cryptosuite is not supported', () {
      final jsonLines = '''
{"versionId": "1-QmQWAdDpS6vJJcVNciAd2tSZh6gR4cGYTmbxWtupq19Mi4", "versionTime": "2026-02-02T13:39:29Z", "parameters": {"updateKeys": ["z6MkpEndPpqQXExnJsQqHpc71Bq3L844c2BJGw9sA4bqGRaV"], "method": "did:webvh:1.0", "scid": "QmePoeHMWNAGxwjuJ1VjBV2aqtY997KA2T8CREReLocWu7"}, "state": {"@context": ["https://www.w3.org/ns/did/v1"], "id": "did:webvh:QmePoeHMWNAGxwjuJ1VjBV2aqtY997KA2T8CREReLocWu7:domain.example"}, "proof": [{"type": "DataIntegrityProof", "cryptosuite": "unsupported-cryptosuite", "verificationMethod": "did:key:z6MkpEndPpqQXExnJsQqHpc71Bq3L844c2BJGw9sA4bqGRaV#z6MkpEndPpqQXExnJsQqHpc71Bq3L844c2BJGw9sA4bqGRaV", "created": "2026-02-02T13:39:29Z", "proofPurpose": "assertionMethod", "proofValue": "z3fjSjWbV8eaFMvBFmtyaJUBgenNrqXCXF8S1nAtCXcUpT37ZGrhDTSNfEAJbNsLSJ561vxvxA9LNVhgMjZmotkH6"}]}
''';

      expect(
        () => DidWebVhLog.fromJsonLines(jsonLines),
        throwsA(
          isA<SsiException>().having(
            (e) => e.toString(),
            'message',
            contains(
              'Invalid cryptosuite: unsupported-cryptosuite. Expected "eddsa-jcs-2022"',
            ),
          ),
        ),
      );
    });

    test(
      '_proofMustBeValid throws if signing key is not in authorized updateKeys list',
      () {
        // The verificationMethod uses z6MkpEndPpqQXExnJsQqHpc71Bq3L844c2BJGw9sA4bqGRaV
        // but updateKeys only contains z6MkDifferentKeyNotInUpdateKeys
        final jsonLines = '''
{"versionId": "1-QmQWAdDpS6vJJcVNciAd2tSZh6gR4cGYTmbxWtupq19Mi4", "versionTime": "2026-02-02T13:39:29Z", "parameters": {"updateKeys": ["z6MkDifferentKeyNotInUpdateKeys"], "method": "did:webvh:1.0", "scid": "QmePoeHMWNAGxwjuJ1VjBV2aqtY997KA2T8CREReLocWu7"}, "state": {"@context": ["https://www.w3.org/ns/did/v1"], "id": "did:webvh:QmePoeHMWNAGxwjuJ1VjBV2aqtY997KA2T8CREReLocWu7:domain.example"}, "proof": [{"type": "DataIntegrityProof", "cryptosuite": "eddsa-jcs-2022", "verificationMethod": "did:key:z6MkpEndPpqQXExnJsQqHpc71Bq3L844c2BJGw9sA4bqGRaV#z6MkpEndPpqQXExnJsQqHpc71Bq3L844c2BJGw9sA4bqGRaV", "created": "2026-02-02T13:39:29Z", "proofPurpose": "assertionMethod", "proofValue": "z3fjSjWbV8eaFMvBFmtyaJUBgenNrqXCXF8S1nAtCXcUpT37ZGrhDTSNfEAJbNsLSJ561vxvxA9LNVhgMjZmotkH6"}]}
''';

        final log = DidWebVhLog.fromJsonLines(jsonLines);

        expect(
          () async => await log.verify(
            options: DidWebVhResolutionOptions(
              skipHashEntryVerification: true,
              skipScidVerification: true,
              skipProofVerification: true,
              resolvingDidUrl: _didUrlOf(log),
              skipResolvedDidDocScidVerification: true,
            ),
          ),
          throwsA(
            isA<SsiException>().having(
              (e) => e.toString(),
              'message',
              contains('is not in authorized updateKeys list'),
            ),
          ),
        );
      },
    );

    test('_proofMustBeValid throws if signature verification fails', () {
      // Valid structure but proofValue is tampered (last char changed from 6 to 7)
      final jsonLines = '''
{"versionId": "1-QmQWAdDpS6vJJcVNciAd2tSZh6gR4cGYTmbxWtupq19Mi4", "versionTime": "2026-02-02T13:39:29Z", "parameters": {"updateKeys": ["z6MkpEndPpqQXExnJsQqHpc71Bq3L844c2BJGw9sA4bqGRaV"], "method": "did:webvh:1.0", "scid": "QmePoeHMWNAGxwjuJ1VjBV2aqtY997KA2T8CREReLocWu7"}, "state": {"@context": ["https://www.w3.org/ns/did/v1"], "id": "did:webvh:QmePoeHMWNAGxwjuJ1VjBV2aqtY997KA2T8CREReLocWu7:domain.example"}, "proof": [{"type": "DataIntegrityProof", "cryptosuite": "eddsa-jcs-2022", "verificationMethod": "did:key:z6MkpEndPpqQXExnJsQqHpc71Bq3L844c2BJGw9sA4bqGRaV#z6MkpEndPpqQXExnJsQqHpc71Bq3L844c2BJGw9sA4bqGRaV", "created": "2026-02-02T13:39:29Z", "proofPurpose": "assertionMethod", "proofValue": "z3fjSjWbV8eaFMvBFmtyaJUBgenNrqXCXF8S1nAtCXcUpT37ZGrhDTSNfEAJbNsLSJ561vxvxA9LNVhgMjZmotkH7"}]}
''';

      final log = DidWebVhLog.fromJsonLines(jsonLines);

      expect(
        () async => await log.verify(
          options: DidWebVhResolutionOptions(
            skipHashEntryVerification: true,
            skipScidVerification: true,
            resolvingDidUrl: _didUrlOf(log),
            skipResolvedDidDocScidVerification: true,
          ),
        ),
        throwsA(
          isA<SsiDidResolutionException>().having(
            (e) => e.toString(),
            'message',
            contains('Signature verification failed'),
          ),
        ),
      );
    });

    test(
      '_addDefaultServicesToDidDocument adds #whois service if not existing',
      () async {
        final jsonLines = '''
{"versionId": "1-QmQWAdDpS6vJJcVNciAd2tSZh6gR4cGYTmbxWtupq19Mi4", "versionTime": "2026-02-02T13:39:29Z", "parameters": {"updateKeys": ["z6MkpEndPpqQXExnJsQqHpc71Bq3L844c2BJGw9sA4bqGRaV"], "method": "did:webvh:1.0", "scid": "QmePoeHMWNAGxwjuJ1VjBV2aqtY997KA2T8CREReLocWu7"}, "state": {"@context": ["https://www.w3.org/ns/did/v1"], "id": "did:webvh:QmePoeHMWNAGxwjuJ1VjBV2aqtY997KA2T8CREReLocWu7:domain.example"}, "proof": [{"type": "DataIntegrityProof", "cryptosuite": "eddsa-jcs-2022", "verificationMethod": "did:key:z6MkpEndPpqQXExnJsQqHpc71Bq3L844c2BJGw9sA4bqGRaV#z6MkpEndPpqQXExnJsQqHpc71Bq3L844c2BJGw9sA4bqGRaV", "created": "2026-02-02T13:39:29Z", "proofPurpose": "assertionMethod", "proofValue": "z3fjSjWbV8eaFMvBFmtyaJUBgenNrqXCXF8S1nAtCXcUpT37ZGrhDTSNfEAJbNsLSJ561vxvxA9LNVhgMjZmotkH6"}]}
''';

        final log = DidWebVhLog.fromJsonLines(jsonLines);

        final (didDoc, _, _) = await log.verify(
          options: DidWebVhResolutionOptions(
            resolvingDidUrl: _didUrlOf(log),
            skipProofVerification: true,
            skipResolvedDidDocScidVerification: true,
          ),
        );

        // Check that #whois service was added
        final whoisService = didDoc.service.firstWhere(
          (s) => s.id == '#whois',
          orElse: () => throw Exception('#whois service not found'),
        );

        expect(
          whoisService.type.toString(),
          contains('LinkedVerifiablePresentation'),
        );
        final endpoint = whoisService.serviceEndpoint as StringEndpoint;
        expect(
          endpoint.url,
          equals('https://domain.example/.well-known/whois.vp'),
        );
      },
    );

    test(
      '_addDefaultServicesToDidDocument adds #files service if not existing',
      () async {
        final jsonLines = '''
{"versionId": "1-QmQWAdDpS6vJJcVNciAd2tSZh6gR4cGYTmbxWtupq19Mi4", "versionTime": "2026-02-02T13:39:29Z", "parameters": {"updateKeys": ["z6MkpEndPpqQXExnJsQqHpc71Bq3L844c2BJGw9sA4bqGRaV"], "method": "did:webvh:1.0", "scid": "QmePoeHMWNAGxwjuJ1VjBV2aqtY997KA2T8CREReLocWu7"}, "state": {"@context": ["https://www.w3.org/ns/did/v1"], "id": "did:webvh:QmePoeHMWNAGxwjuJ1VjBV2aqtY997KA2T8CREReLocWu7:domain.example"}, "proof": [{"type": "DataIntegrityProof", "cryptosuite": "eddsa-jcs-2022", "verificationMethod": "did:key:z6MkpEndPpqQXExnJsQqHpc71Bq3L844c2BJGw9sA4bqGRaV#z6MkpEndPpqQXExnJsQqHpc71Bq3L844c2BJGw9sA4bqGRaV", "created": "2026-02-02T13:39:29Z", "proofPurpose": "assertionMethod", "proofValue": "z3fjSjWbV8eaFMvBFmtyaJUBgenNrqXCXF8S1nAtCXcUpT37ZGrhDTSNfEAJbNsLSJ561vxvxA9LNVhgMjZmotkH6"}]}
''';

        final log = DidWebVhLog.fromJsonLines(jsonLines);

        final (didDoc, _, _) = await log.verify(
          options: DidWebVhResolutionOptions(
            resolvingDidUrl: _didUrlOf(log),
            skipResolvedDidDocScidVerification: true,
            skipProofVerification: true,
          ),
        );

        // Check that #files service was added
        final filesService = didDoc.service.firstWhere(
          (s) => s.id == '#files',
          orElse: () => throw Exception('#files service not found'),
        );

        expect(filesService.type.toString(), contains('relativeRef'));
        final endpoint = filesService.serviceEndpoint as StringEndpoint;
        expect(endpoint.url, equals('https://domain.example'));
      },
    );

    test(
      '_addDefaultServicesToDidDocument does not add duplicates if default services exist',
      () async {
        // DID document already includes #whois and #files services
        final jsonLines = '''
{"versionId": "1-QmQWAdDpS6vJJcVNciAd2tSZh6gR4cGYTmbxWtupq19Mi4", "versionTime": "2026-02-02T13:39:29Z", "parameters": {"updateKeys": ["z6MkpEndPpqQXExnJsQqHpc71Bq3L844c2BJGw9sA4bqGRaV"], "method": "did:webvh:1.0", "scid": "QmePoeHMWNAGxwjuJ1VjBV2aqtY997KA2T8CREReLocWu7"}, "state": {"@context": ["https://www.w3.org/ns/did/v1"], "id": "did:webvh:QmePoeHMWNAGxwjuJ1VjBV2aqtY997KA2T8CREReLocWu7:domain.example", "service": [{"id": "#whois", "type": "LinkedVerifiablePresentation", "serviceEndpoint": "https://custom.example/whois.vp"}, {"id": "did:webvh:QmePoeHMWNAGxwjuJ1VjBV2aqtY997KA2T8CREReLocWu7:domain.example#files", "type": "relativeRef", "serviceEndpoint": "https://custom.example"}]}, "proof": [{"type": "DataIntegrityProof", "cryptosuite": "eddsa-jcs-2022", "verificationMethod": "did:key:z6MkpEndPpqQXExnJsQqHpc71Bq3L844c2BJGw9sA4bqGRaV#z6MkpEndPpqQXExnJsQqHpc71Bq3L844c2BJGw9sA4bqGRaV", "created": "2026-02-02T13:39:29Z", "proofPurpose": "assertionMethod", "proofValue": "z3fjSjWbV8eaFMvBFmtyaJUBgenNrqXCXF8S1nAtCXcUpT37ZGrhDTSNfEAJbNsLSJ561vxvxA9LNVhgMjZmotkH6"}]}
''';

        final log = DidWebVhLog.fromJsonLines(jsonLines);

        final (didDoc, _, _) = await log.verify(
          options: DidWebVhResolutionOptions(
            skipHashEntryVerification: true,
            skipScidVerification: true,
            skipProofVerification: true,
            resolvingDidUrl: _didUrlOf(log),
            skipResolvedDidDocScidVerification: true,
          ),
        );

        // Verify that only 2 services exist (no duplicates were added)
        expect(didDoc.service.length, equals(2));

        // Verify the services are the original ones
        final whoisService = didDoc.service.firstWhere((s) => s.id == '#whois');
        final whoisEndpoint = whoisService.serviceEndpoint as StringEndpoint;
        expect(whoisEndpoint.url, equals('https://custom.example/whois.vp'));

        final filesService = didDoc.service.firstWhere(
          (s) =>
              s.id ==
              'did:webvh:QmePoeHMWNAGxwjuJ1VjBV2aqtY997KA2T8CREReLocWu7:domain.example#files',
        );
        final filesEndpoint = filesService.serviceEndpoint as StringEndpoint;
        expect(filesEndpoint.url, equals('https://custom.example'));
      },
    );
    test(
      'should reject a self-consistent log whose SCID is not the SCID of the DID being resolved',
      () {
        // The log is valid on its own (its SCID matches its first entry),
        // but it belongs to another DID. Serving it for a different DID
        // must not take that DID over.
        final log = DidWebVhLog.fromJsonLines('''
{"versionId": "1-QmQWAdDpS6vJJcVNciAd2tSZh6gR4cGYTmbxWtupq19Mi4", "versionTime": "2026-02-02T13:39:29Z", "parameters": {"updateKeys": ["z6MkpEndPpqQXExnJsQqHpc71Bq3L844c2BJGw9sA4bqGRaV"], "method": "did:webvh:1.0", "scid": "QmePoeHMWNAGxwjuJ1VjBV2aqtY997KA2T8CREReLocWu7"}, "state": {"@context": ["https://www.w3.org/ns/did/v1"], "id": "did:webvh:QmePoeHMWNAGxwjuJ1VjBV2aqtY997KA2T8CREReLocWu7:domain.example"}, "proof": [{"type": "DataIntegrityProof", "cryptosuite": "eddsa-jcs-2022", "verificationMethod": "did:key:z6MkpEndPpqQXExnJsQqHpc71Bq3L844c2BJGw9sA4bqGRaV#z6MkpEndPpqQXExnJsQqHpc71Bq3L844c2BJGw9sA4bqGRaV", "created": "2026-02-02T13:39:29Z", "proofPurpose": "assertionMethod", "proofValue": "z3fjSjWbV8eaFMvBFmtyaJUBgenNrqXCXF8S1nAtCXcUpT37ZGrhDTSNfEAJbNsLSJ561vxvxA9LNVhgMjZmotkH6"}]}
''');

        expect(
          () async => await log.verify(
            options: DidWebVhResolutionOptions(
              resolvingDidUrl: DidWebVhUrl.fromUrlString(
                'did:webvh:QmVictimScid111111111111111111111111111111111:domain.example',
              ),
              skipProofVerification: true,
              skipResolvedDidDocScidVerification: true,
            ),
          ),
          throwsA(
            isA<SsiException>().having(
              (e) => e.message,
              'message',
              contains('SCID mismatch: the log has SCID'),
            ),
          ),
        );
      },
    );
  });

  group('temp tests', () {
    test('temp test 1 - verify jsonlines from affinidi', () async {
      final jsonLines = '''
{"versionId":"1-QmVPmCDEjUSaENdG1yxk9NgY7igSwqwHzk2cYNVxZr1QPr","versionTime":"2025-07-13T23:43:58Z","parameters":{"method":"did:webvh:1.0","scid":"Qmd1FCL9Vj2vJ433UDfC9MBstK6W6QWSQvYyeNn8va2fai","updateKeys":["z6MkrA8fQayUTmk7E6dfY9N865vJcX5ZkQAKkDPGm1TXiXME","z6MkuyEmpLCctNgEuz53V1tbLfLXdE3HBVjg1ReNwk3UDunz"],"portable":true,"nextKeyHashes":["QmZZmfw1J2Addwy5JSAobLEjvy5dVSNj1bxpfsaebseSwx","QmWZKGATFXYRPdmhpaJcGPBMo9S6iEaDzbBJN4w4wxvhmg","QmVYgnhRF6n9P2b5vw6E2sDBBVWhYHuQ8L37yDDDtMkr1S"],"witness":{"threshold":3,"witnesses":[{"id":"did:key:z6Mkih1iaNrtSYkynhqsVBCsetmGpv1YnANyzGZHzZSZJeG1"},{"id":"did:key:z6MkqmMLmWAMs357diZ4wYJMEVwEsPjau8X5BktJNTRtTWEv"},{"id":"did:key:z6MkoWf85ozvizXJUqfb3CrzXTDVYRQkkhHDa29GErDivZ7U"},{"id":"did:key:z6MkknMS6hC8bWwpHFax1uBkHYzjd4qyaQJB3es12d12mTYH"}]},"watchers":["https://watcher1.affinidi.com/"],"ttl":300},"state":{"@context":["https://www.w3.org/ns/did/v1"],"assertionMethod":["did:webvh:Qmd1FCL9Vj2vJ433UDfC9MBstK6W6QWSQvYyeNn8va2fai:identity.foundation:didwebvh-implementations:implementations:affinidi-didwebvh-rs#key-0"],"authentication":["did:webvh:Qmd1FCL9Vj2vJ433UDfC9MBstK6W6QWSQvYyeNn8va2fai:identity.foundation:didwebvh-implementations:implementations:affinidi-didwebvh-rs#key-0"],"id":"did:webvh:Qmd1FCL9Vj2vJ433UDfC9MBstK6W6QWSQvYyeNn8va2fai:identity.foundation:didwebvh-implementations:implementations:affinidi-didwebvh-rs","keyAgreement":["did:webvh:Qmd1FCL9Vj2vJ433UDfC9MBstK6W6QWSQvYyeNn8va2fai:identity.foundation:didwebvh-implementations:implementations:affinidi-didwebvh-rs#key-0"],"verificationMethod":[{"controller":"did:webvh:Qmd1FCL9Vj2vJ433UDfC9MBstK6W6QWSQvYyeNn8va2fai:identity.foundation:didwebvh-implementations:implementations:affinidi-didwebvh-rs","id":"did:webvh:Qmd1FCL9Vj2vJ433UDfC9MBstK6W6QWSQvYyeNn8va2fai:identity.foundation:didwebvh-implementations:implementations:affinidi-didwebvh-rs#key-0","publicKeyMultibase":"z6MkmCx6AZNHKfJLZtdtWsPMWx26foZ8B6orqVqHwUEFsEWV","type":"Multikey"}]},"proof":[{"type":"DataIntegrityProof","cryptosuite":"eddsa-jcs-2022","created":"2025-07-13T23:43:58Z","verificationMethod":"did:key:z6MkrA8fQayUTmk7E6dfY9N865vJcX5ZkQAKkDPGm1TXiXME#z6MkrA8fQayUTmk7E6dfY9N865vJcX5ZkQAKkDPGm1TXiXME","proofPurpose":"assertionMethod","proofValue":"z2A5qRuCf83hz2KPJJ7nydCgumfBujPjKbHemqWQMNmy6UWcshbx6sA5XB4RctvbCeLp1vFRKcbnxjs7k3iEEomsj"}]}
{"versionId":"2-QmUCFFYYGBJhzZqyouAtvRJ7ULdd8FqSUvwb61FPTMH1Aj","versionTime":"2025-07-13T23:44:37Z","parameters":{"updateKeys":["z6MkwdX9kWL4qkZiQ1oG73WCKgWjcyCBX94EFF1PdeKoPEL7"],"nextKeyHashes":["QmfEfCsT5jfUc7YVHXXTTns3iB8PZyV9EZmuMRdeGxUmy8","QmXD1PK9KTmKz8roHfBkUFLS3h4Ha6NsrBVgdE8ARKWYyj","QmWNN2LiGANCwzBVf7r5ghB846wjCwSUtt6hsA16fSBLpW"],"ttl":60},"state":{"@context":["https://www.w3.org/ns/did/v1"],"assertionMethod":["did:webvh:Qmd1FCL9Vj2vJ433UDfC9MBstK6W6QWSQvYyeNn8va2fai:identity.foundation:didwebvh-implementations:implementations:affinidi-didwebvh-rs#key-0"],"authentication":["did:webvh:Qmd1FCL9Vj2vJ433UDfC9MBstK6W6QWSQvYyeNn8va2fai:identity.foundation:didwebvh-implementations:implementations:affinidi-didwebvh-rs#key-0"],"id":"did:webvh:Qmd1FCL9Vj2vJ433UDfC9MBstK6W6QWSQvYyeNn8va2fai:identity.foundation:didwebvh-implementations:implementations:affinidi-didwebvh-rs","keyAgreement":["did:webvh:Qmd1FCL9Vj2vJ433UDfC9MBstK6W6QWSQvYyeNn8va2fai:identity.foundation:didwebvh-implementations:implementations:affinidi-didwebvh-rs#key-0"],"verificationMethod":[{"controller":"did:webvh:Qmd1FCL9Vj2vJ433UDfC9MBstK6W6QWSQvYyeNn8va2fai:identity.foundation:didwebvh-implementations:implementations:affinidi-didwebvh-rs","id":"did:webvh:Qmd1FCL9Vj2vJ433UDfC9MBstK6W6QWSQvYyeNn8va2fai:identity.foundation:didwebvh-implementations:implementations:affinidi-didwebvh-rs#key-0","publicKeyMultibase":"z6MkmCx6AZNHKfJLZtdtWsPMWx26foZ8B6orqVqHwUEFsEWV","type":"Multikey"}]},"proof":[{"type":"DataIntegrityProof","cryptosuite":"eddsa-jcs-2022","created":"2025-07-13T23:44:37Z","verificationMethod":"did:key:z6MkwdX9kWL4qkZiQ1oG73WCKgWjcyCBX94EFF1PdeKoPEL7#z6MkwdX9kWL4qkZiQ1oG73WCKgWjcyCBX94EFF1PdeKoPEL7","proofPurpose":"assertionMethod","proofValue":"z3XG4m5mHcJLhdWCw9rxaGKf8u55rbhKfUDVkrQTQAyZ5NuC8fiKsrxh8BJ8fuQMQ3bkPkSuV2mYp2aYTc1WhxwyE"}]}
''';

      final log = DidWebVhLog.fromJsonLines(jsonLines);

      expect(log.entries.length, equals(2));
      expect(
        log.entries[0].versionTime,
        equals(DateTime.parse('2025-07-13T23:43:58Z')),
      );
      expect(
        log.entries[1].versionTime,
        equals(DateTime.parse('2025-07-13T23:44:37Z')),
      );

      expect(
        () async => await log.verify(
          options: DidWebVhResolutionOptions(
            resolvingDidUrl: _didUrlOf(log),
            skipResolvedDidDocScidVerification: true,
            skipWitnessVerification: true,
          ),
        ),
        returnsNormally,
      );
    });

    test('temp test 2 - verify jsonlines from python script', () async {
      final jsonLines = '''
{"versionId": "1-QmQWAdDpS6vJJcVNciAd2tSZh6gR4cGYTmbxWtupq19Mi4", "versionTime": "2026-02-02T13:39:29Z", "parameters": {"updateKeys": ["z6MkpEndPpqQXExnJsQqHpc71Bq3L844c2BJGw9sA4bqGRaV"], "method": "did:webvh:1.0", "scid": "QmePoeHMWNAGxwjuJ1VjBV2aqtY997KA2T8CREReLocWu7"}, "state": {"@context": ["https://www.w3.org/ns/did/v1"], "id": "did:webvh:QmePoeHMWNAGxwjuJ1VjBV2aqtY997KA2T8CREReLocWu7:domain.example"}, "proof": [{"type": "DataIntegrityProof", "cryptosuite": "eddsa-jcs-2022", "verificationMethod": "did:key:z6MkpEndPpqQXExnJsQqHpc71Bq3L844c2BJGw9sA4bqGRaV#z6MkpEndPpqQXExnJsQqHpc71Bq3L844c2BJGw9sA4bqGRaV", "created": "2026-02-02T13:39:29Z", "proofPurpose": "assertionMethod", "proofValue": "z3fjSjWbV8eaFMvBFmtyaJUBgenNrqXCXF8S1nAtCXcUpT37ZGrhDTSNfEAJbNsLSJ561vxvxA9LNVhgMjZmotkH6"}]}
{"versionId": "2-Qmch9MxPayzKtkoUsQSi8ihgDGbFDvGZF2RYuGyfEq6fcE", "versionTime": "2026-02-02T13:39:30Z", "parameters": {}, "state": {"@context": ["https://www.w3.org/ns/did/v1", "https://w3id.org/security/multikey/v1", "https://identity.foundation/.well-known/did-configuration/v1"], "id": "did:webvh:QmePoeHMWNAGxwjuJ1VjBV2aqtY997KA2T8CREReLocWu7:domain.example", "authentication": ["did:webvh:QmePoeHMWNAGxwjuJ1VjBV2aqtY997KA2T8CREReLocWu7:domain.example#z6MkqswfEZyUVEhq16WFeTPYhyPCr5iBt7SbqyyUHjEZQd7F"], "assertionMethod": ["did:webvh:QmePoeHMWNAGxwjuJ1VjBV2aqtY997KA2T8CREReLocWu7:domain.example#z6MkqswfEZyUVEhq16WFeTPYhyPCr5iBt7SbqyyUHjEZQd7F"], "verificationMethod": [{"id": "did:webvh:QmePoeHMWNAGxwjuJ1VjBV2aqtY997KA2T8CREReLocWu7:domain.example#z6MkqswfEZyUVEhq16WFeTPYhyPCr5iBt7SbqyyUHjEZQd7F", "controller": "did:webvh:QmePoeHMWNAGxwjuJ1VjBV2aqtY997KA2T8CREReLocWu7:domain.example", "type": "Multikey", "publicKeyMultibase": "z6MkqswfEZyUVEhq16WFeTPYhyPCr5iBt7SbqyyUHjEZQd7F"}], "service": [{"id": "did:webvh:QmePoeHMWNAGxwjuJ1VjBV2aqtY997KA2T8CREReLocWu7:domain.example#domain", "type": "LinkedDomains", "serviceEndpoint": "https://domain.example"}]}, "proof": [{"type": "DataIntegrityProof", "cryptosuite": "eddsa-jcs-2022", "verificationMethod": "did:key:z6MkpEndPpqQXExnJsQqHpc71Bq3L844c2BJGw9sA4bqGRaV#z6MkpEndPpqQXExnJsQqHpc71Bq3L844c2BJGw9sA4bqGRaV", "created": "2026-02-02T13:39:30Z", "proofPurpose": "assertionMethod", "proofValue": "z53xk9p2Rub2eYs8jR65quHFJgH21HjPqJyRuKsQXEtyZKmXFzPsRSFS4otQXgcNTyjvv7F2YnN5Z6CuuM8J6RaXk"}]}''';

      final log = DidWebVhLog.fromJsonLines(jsonLines);

      expect(log.entries.length, equals(2));
      expect(
        log.entries[0].versionTime,
        equals(DateTime.parse('2026-02-02T13:39:29Z')),
      );
      expect(
        log.entries[1].versionTime,
        equals(DateTime.parse('2026-02-02T13:39:30Z')),
      );

      expect(
        () async => await log.verify(
          options: DidWebVhResolutionOptions(
            resolvingDidUrl: _didUrlOf(log),
            skipResolvedDidDocScidVerification: true,
          ),
        ),
        returnsNormally,
      );
    });

    test('concurrent resolutions sharing one options object stay apart and '
        'leave it unchanged', () async {
      const base =
          'raw.githubusercontent.com:affinidi:affinidi-ssi-dart:refs:heads:main:example:dids:didwebvh';
      const aliceDid =
          'did:webvh:QmWufN4thhDrVPsnUXF7JjxvaexfA5N1C69R2rmtyTmHDP:$base:alice';
      const bobDid =
          'did:webvh:QmRcnRLQ5GGA3JUtCMyEdMEkssSg8Hkvjj9EfKaRQw4YbZ:$base:bob';
      String logOf(String name) =>
          File('example/dids/didwebvh/$name/did.jsonl').readAsStringSync();

      final client = MockClient((request) async {
        final path = request.url.path;
        if (path.endsWith('/alice/did.jsonl')) {
          // Answer alice last, so bob's resolution starts while alice's
          // download is still pending.
          await Future<void>.delayed(const Duration(milliseconds: 20));
          return http.Response(logOf('alice'), 200);
        }
        if (path.endsWith('/bob/did.jsonl')) {
          return http.Response(logOf('bob'), 200);
        }
        return http.Response('', 404);
      });
      final options = DidWebVhResolutionOptions(
        httpClient: client,
        skipResolvedDidDocScidVerification: true,
        skipWitnessVerification: true,
      );

      final documents = await Future.wait([
        DidWebVhUrl.fromUrlString(aliceDid).resolveDid(options: options),
        DidWebVhUrl.fromUrlString(bobDid).resolveDid(options: options),
      ]);

      expect(documents[0].id, aliceDid);
      expect(documents[1].id, bobDid);
      expect(options.resolvingDidUrl, isNull);
      expect(options.versionId, isNull);
    });

    test('should resolve DID from GitHub repo and verify structure', () async {
      final did1 =
          'did:webvh:QmRcnRLQ5GGA3JUtCMyEdMEkssSg8Hkvjj9EfKaRQw4YbZ:raw.githubusercontent.com:affinidi:affinidi-ssi-dart:refs:heads:main:example:dids:didwebvh:bob';

      // final did2 =
      //     'did:webvh:scid123:identity.foundation:didwebvh-implementations:implementations:affinidi-didwebvh-rs';

      final didwebvh = DidWebVhUrl.fromUrlString(did1);
      final (didDoc, didDocMeta, didResMeta) = await didwebvh
          .resolveDidWithMetadata(
            options: DidWebVhResolutionOptions(
              skipResolvedDidDocScidVerification: true,
            ),
          );
      expect(
        didwebvh.jsonLogFileHttpsUrlString,
        'https://raw.githubusercontent.com/affinidi/affinidi-ssi-dart/refs/heads/main/example/dids/didwebvh/bob/did.jsonl',
      );
      expect(didDoc.id, equals(did1));
      expect(didDoc.verificationMethod, isNotEmpty);
      expect(didDoc.verificationMethod.first.type, 'Multikey');
    });
  });
}
