import 'dart:convert';
import 'dart:typed_data';
import 'package:archive/archive.dart';

import '../../../ssi.dart';
import '../models/field_types/credential_status/revocation_list_2020.dart';

/// Verifier that checks if a Verifiable Credential is revoked using RevocationList2020Status.
class RevocationList2020Verifier implements VcVerifier {
  /// A function that fetches the status list credential from the given [Uri].
  ///
  /// The status list credential must contain a `credentialSubject.encodedList`
  /// field encoded as base64-url.
  final Future<Map<String, dynamic>> Function(Uri uri)?
  fetchStatusListCredential;

  /// Custom document loader for loading external resources.
  final DocumentLoader? customDocumentLoader;

  /// Custom DID resolver (currently unused by this verifier).
  ///
  /// Included for API consistency with other verifiers.
  final DidResolver? didResolver;

  /// Creates a new [RevocationList2020Verifier] with optional fetch function, document loader,
  /// and DID resolver.
  ///
  /// If [fetchStatusListCredential] is not provided, the verifier will use
  /// [customDocumentLoader] or the default document loader to fetch status lists.
  ///
  /// The [didResolver] parameter is currently unused but included for API consistency.
  RevocationList2020Verifier({
    this.fetchStatusListCredential,
    this.customDocumentLoader,
    this.didResolver,
  });

  /// Largest accepted revocation bitstring after decompression (16 MiB,
  /// about 134 million entries). Larger lists are rejected instead of being
  /// inflated, so a small compressed list cannot exhaust memory.
  static const maxDecompressedListBytes = 16 * 1024 * 1024;

  /// Fetches the status list credential using the configured loader.
  Future<Map<String, dynamic>> _fetchStatusList(Uri uri) async {
    if (fetchStatusListCredential != null) {
      return await fetchStatusListCredential!(uri);
    }

    if (customDocumentLoader == null) {
      throw Exception('No document loader available to fetch status list');
    }

    final document = await customDocumentLoader!(uri);

    if (document == null) {
      throw Exception('Could not load RevocationList2020Credential from $uri');
    }

    return document;
  }

  @override
  Future<VerificationResult> verify(ParsedVerifiableCredential vc) async {
    final statuses = getCredentialStatusFromVc(vc);

    if (statuses.isEmpty) {
      return VerificationResult.ok();
    }

    final errors = <String>[];

    for (final status in statuses) {
      final listUri = Uri.tryParse(status.revocationListCredential);
      final index = int.tryParse(status.revocationListIndex);

      if (listUri == null || index == null) {
        errors.add(
          '${SsiExceptionType.invalidVC.code} ${vc.id} for status ${status.id}',
        );
        continue;
      }

      Map<String, dynamic> statusListVc;
      try {
        final revocationDocument = await _fetchStatusList(listUri);
        statusListVc =
            revocationDocument['revocationListCredential'] ??
            revocationDocument;
      } catch (e) {
        errors.add(
          '${SsiExceptionType.failedToFetchRevocationList.code} for VC ${vc.id} status ${status.id}: $e',
        );
        continue;
      }

      final encodedList = statusListVc['credentialSubject']?['encodedList'];
      if (encodedList == null || encodedList is! String) {
        errors.add(
          '${SsiExceptionType.invalidVC.code} ${vc.id} for status ${status.id}',
        );
        continue;
      }

      Uint8List bitstring;
      try {
        final normalizedList = base64Url.normalize(encodedList);
        final compressed = base64Url.decode(normalizedList);
        bitstring = _inflateCapped(compressed);
      } catch (_) {
        errors.add(
          '${SsiExceptionType.invalidEncoding.code} for VC ${vc.id} status ${status.id}',
        );
        continue;
      }

      final byteIndex = index ~/ 8;
      final bitOffset = index % 8;

      if (byteIndex >= bitstring.length) {
        errors.add(
          '${SsiExceptionType.revocationIndexOutOfBounds.code} for VC ${vc.id} status ${status.id}',
        );
        continue;
      }

      final byte = bitstring[byteIndex];
      final isRevoked = (byte & (1 << bitOffset)) != 0;

      if (isRevoked) {
        errors.add(
          '${SsiExceptionType.revokedVC.code} ${vc.id} for status ${status.id}',
        );
      }
    }

    return errors.isEmpty
        ? VerificationResult.ok()
        : VerificationResult.invalid(errors: errors);
  }
}

/// Inflates a gzip [compressed] list, failing once the output would exceed
/// [RevocationList2020Verifier.maxDecompressedListBytes].
Uint8List _inflateCapped(Uint8List compressed) {
  final output = _CappedOutputStream(
    RevocationList2020Verifier.maxDecompressedListBytes,
  );
  // The pure-Dart decoder writes into [output] as it inflates, so the cap is
  // enforced while decompressing rather than after. Newer archive versions
  // catch the exception thrown by [_CappedOutputStream] and report failure
  // through the return value instead, so both the result and the flag are
  // checked: a truncated list must never be read as complete.
  final complete = const GZipDecoderWeb().decodeStream(
    InputMemoryStream(compressed),
    output,
  );
  if (!complete || output.exceeded) {
    throw const FormatException('Revocation list is invalid or too large');
  }
  return output.getBytes();
}

class _CappedOutputStream extends OutputMemoryStream {
  _CappedOutputStream(this._maxLength);

  final int _maxLength;

  /// Whether a write was refused because it would exceed the limit.
  bool exceeded = false;

  void _ensureRoom(int extra) {
    if (length + extra > _maxLength) {
      exceeded = true;
      throw const FormatException('Revocation list is too large');
    }
  }

  @override
  void writeByte(int value) {
    _ensureRoom(1);
    super.writeByte(value);
  }

  @override
  void writeBytes(List<int> bytes, {int? length}) {
    _ensureRoom(length ?? bytes.length);
    super.writeBytes(bytes, length: length);
  }

  @override
  void writeStream(InputStream stream) {
    _ensureRoom(stream.length);
    super.writeStream(stream);
  }

  // Inflate expands repeated data through back references, so this is where
  // most of a compression bomb's output is written.
  @override
  void writeBackReference(int distance, int count) {
    _ensureRoom(count);
    super.writeBackReference(distance, count);
  }
}

/// Extracts and parses all [RevocationList2020Status] entries from a VC.
///
/// This function normalizes the `credentialStatus` field from all supported
/// credential models and returns a list of [RevocationList2020Status] entries
/// found in the VC.
///
/// Note: DoS protection via credentialStatus count validation is enforced at
/// the parsing level (max 5 items for V2 data models). V1 models use a single
/// credentialStatus object, so no additional validation is needed here.
///
/// Returns an empty list if no valid entries are found.
List getCredentialStatusFromVc(ParsedVerifiableCredential vc) {
  List<Map<String, dynamic>> credentialStatus;

  switch (vc) {
    case LdVcDataModelV1():
      final status = vc.credentialStatus;
      credentialStatus = status == null ? [] : [status.toJson()];
      break;
    case LdVcDataModelV2():
      credentialStatus = vc.credentialStatus
          .map((status) => status.toJson())
          .toList();
      break;
    case JwtVcDataModelV1():
      final status = vc.credentialStatus;
      credentialStatus = status == null ? [] : [status.toJson()];
      break;
    case SdJwtDataModelV2():
      credentialStatus = vc.credentialStatus
          .map((status) => status.toJson())
          .toList();
      break;
    default:
      return [];
  }

  final statuses = <RevocationList2020Status>[];
  for (final status in credentialStatus) {
    final type = status['type'];
    if (type == 'RevocationList2020Status') {
      final revocationStatus = RevocationList2020Status.fromJson(status);
      statuses.add(revocationStatus);
    }
  }
  return statuses;
}
