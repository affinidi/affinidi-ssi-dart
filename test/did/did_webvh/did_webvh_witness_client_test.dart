import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:ssi/ssi.dart';
import 'package:test/test.dart';

void main() {
  test('fetches the witness file with the caller-supplied client', () async {
    const jsonLines =
        '{"versionId":"1-QmHash","versionTime":"2024-04-05T07:32:58Z",'
        '"parameters":{"method":"did:webvh:1.0","scid":"QmScid",'
        '"updateKeys":["z6MkKey1"],'
        '"witness":{"threshold":1,"witnesses":[{"id":"did:key:z6Mk1"}]}},'
        '"state":{"@context":["https://www.w3.org/ns/did/v1"],'
        '"id":"did:webvh:QmScid:example.com"},'
        '"proof":[{"type":"DataIntegrityProof","cryptosuite":"eddsa-jcs-2022",'
        '"proofPurpose":"assertionMethod","verificationMethod":"did:key:z6MkKey1",'
        '"proofValue":"z5V1"}]}';
    final log = DidWebVhLog.fromJsonLines(jsonLines);

    final requested = <Uri>[];
    final client = MockClient((request) async {
      requested.add(request.url);
      return http.Response('[]', 200);
    });

    // The witness file has no proofs, so verification fails once it has
    // been fetched; the point is which client fetched it.
    await expectLater(
      log.verify(
        options: DidWebVhResolutionOptions(
          resolvingDidUrl: DidWebVhUrl.fromUrlString(
            'did:webvh:QmScid:example.com',
          ),
          httpClient: client,
          skipHashEntryVerification: true,
          skipScidVerification: true,
          skipAllProofRelatedVerification: true,
          skipResolvedDidDocScidVerification: true,
        ),
      ),
      throwsA(isA<SsiException>()),
    );

    expect(requested, [
      Uri.parse('https://example.com/.well-known/did-witness.json'),
    ]);
  });
}
