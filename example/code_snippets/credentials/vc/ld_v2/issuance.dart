// ignore_for_file: avoid_print
import 'dart:convert';

import 'package:ssi/ssi.dart';

import '../../../../utility.dart';
import '../../../did/did_signer.dart';

Future<void> main() async {
  final seed = randomSeed();

  // Initialize signer using the seed
  final signer = await initSigner(seed);

  // Create a sample verifiable credential
  final credential = MutableVcDataModelV2(
    context: MutableJsonLdContext.fromJson([
      dmV2ContextUrl,
      'https://schema.affinidi.com/UserProfileV1-0.jsonld',
    ]),
    id: Uri.parse('uuid:123456abcd'),
    type: {'VerifiableCredential', 'UserProfile'},
    issuer: Issuer.uri(signer.did),
    credentialSubject: [
      MutableCredentialSubject({
        'Fname': 'Fname',
        'Lname': 'Lame',
        'Age': '22',
        'Address': 'Eihhornstr',
      }),
    ],
    credentialSchema: [
      MutableCredentialSchema(
        id: Uri.parse('https://schema.affinidi.com/UserProfileV1-0.json'),
        type: 'JsonSchemaValidator2018',
      ),
    ],
  );

  // Issue VC with LD proof
  final proofGenerator = Secp256k1Signature2019Generator(signer: signer);
  final issuedCredential = await LdVcDm2Suite().issue(
    unsignedData: VcDataModelV2.fromMutable(credential),
    proofGenerator: proofGenerator,
  );

  // VC as JSON string
  final json = jsonEncode(issuedCredential.toJson());
  print('Issued VC JSON:\n$json');
}
