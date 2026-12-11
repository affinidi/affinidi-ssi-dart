import 'dart:convert';
import 'dart:typed_data';

import 'package:base_codecs/base_codecs.dart';
import 'package:http/http.dart' as http;

import '../../../ssi.dart';
import '../../digest_utils.dart';
import '../../util/http/remote_fetch.dart';
import 'did_webvh_timestamp.dart';

/// Default cap on a downloaded did:webvh log or witness file.
const int defaultMaxWebVhDocumentBytes = 16 * 1024 * 1024;

/// Downloads a document from the specified URL and returns the response body.
///
/// Performs an HTTP GET request with appropriate headers for JSON content
/// and returns the raw response body as a string.
///
/// Only `https` URLs to public hosts are fetched. Redirects are followed at
/// most three times and each target is checked the same way, and the body
/// may be at most [maxBytes] long.
///
/// Parameters:
/// - [url]: The URI to fetch the document from
/// - [client]: Optional HTTP client for connection reuse or testing. A
///   caller-provided client is responsible for its own name resolution and
///   connection policy; without one, host names that resolve to non-public
///   addresses are refused on `dart:io`.
/// - [timeout]: Request timeout duration (default: 30 seconds)
/// - [maxBytes]: Largest accepted response body (default: 16 MiB)
///
/// Returns the response body as a string.
///
/// Throws [SsiException] if:
/// - The URL is not https or names a non-public host
/// - The response status code is not 2xx
/// - The response body is larger than [maxBytes] or is not valid UTF-8
/// - A network error, timeout, or other HTTP error occurs
Future<String> downloadDocument(
  Uri url, {
  http.Client? client,
  Duration timeout = const Duration(seconds: 30),
  int maxBytes = defaultMaxWebVhDocumentBytes,
}) async {
  final response = await fetchRemote(
    url,
    client: client,
    headers: {'Accept': 'application/json, application/jsonl'},
    timeout: timeout,
    maxBytes: maxBytes,
    errorCode: SsiExceptionType.invalidDidWebVh.code,
  );
  if (!response.isSuccess) {
    throw SsiException(
      message: 'HTTP ${response.statusCode} error fetching $url',
      code: SsiExceptionType.invalidDidWebVh.code,
    );
  }
  try {
    return response.body;
  } on FormatException {
    throw SsiException(
      message: 'Document at $url is not valid UTF-8',
      code: SsiExceptionType.invalidDidWebVh.code,
    );
  }
}

final _webVhDateFormat = DidWebVhTimestamp();

/// A Data Integrity proof attached to a DID WebVH log entry.
///
/// Each log entry carries one or more proofs that cryptographically bind the
/// entry content to an authorized update key. The proof type MUST be
/// `"DataIntegrityProof"` and the cryptosuite MUST be `"eddsa-jcs-2022"` as
/// required by the did:webvh:1.0 specification.
class DidWebVhLogEntryProof {
  /// Optional identifier for this proof (URI string).
  ///
  /// May be used to reference the proof from external documents. Not required
  /// by the did:webvh specification.
  final String? id;

  /// The type of the proof. MUST be `"DataIntegrityProof"`.
  final String type;

  /// The cryptographic suite used to generate the proof.
  ///
  /// MUST be `"eddsa-jcs-2022"` as required by the did:webvh:1.0 specification.
  /// This suite uses EdDSA signatures over JCS-canonicalized content.
  ///
  /// Note: the field name has a typo in the spec (`cyrptosuite` instead of
  /// `cryptosuite`) and is preserved here for wire-format compatibility.
  final String cryptosuite;

  /// The purpose of this proof. MUST be `"assertionMethod"`.
  ///
  /// Declares the relationship between the signing key and the subject,
  /// confirming the key is used in its assertionMethod capacity.
  final String proofPurpose;

  /// The multibase-encoded EdDSA signature bytes.
  ///
  /// Contains the base58-btc encoded signature over the JCS-canonicalized
  /// log entry (with the proof field removed).
  final String proofValue;

  /// The verification method used to sign the entry.
  ///
  /// References the public key that produced the [proofValue]. For did:webvh
  /// log entries the value is `"assertionMethod"`, which is resolved against
  /// the active `updateKeys` to confirm the signing key is authorized.
  final String verificationMethod;

  /// Optional UTC timestamp indicating when the proof was created.
  ///
  /// When present, formatted as `"yyyy-MM-ddTHH:mm:ssZ"` (ISO 8601, UTC only).
  final DateTime? created;

  /// Optional UTC timestamp after which the proof is no longer valid.
  ///
  /// When present, formatted as `"yyyy-MM-ddTHH:mm:ssZ"` (ISO 8601, UTC only).
  /// Resolvers MAY reject proofs whose expiry has passed.
  final DateTime? expires;

  /// Creates a [DidWebVhLogEntryProof] with the given proof fields.
  ///
  /// - [id]: Optional URI identifier for the proof.
  /// - [type]: Proof type; must be `"DataIntegrityProof"`.
  /// - [cryptosuite]: Cryptographic suite; must be `"eddsa-jcs-2022"`.
  /// - [proofPurpose]: Proof purpose; must be `"assertionMethod"`.
  /// - [proofValue]: Multibase-encoded EdDSA signature.
  /// - [verificationMethod]: Reference to the signing key.
  /// - [created]: Optional timestamp when the proof was created.
  /// - [expires]: Optional timestamp after which the proof expires.
  DidWebVhLogEntryProof({
    this.id,
    required this.type,
    required this.cryptosuite,
    required this.proofPurpose,
    required this.proofValue,
    required this.verificationMethod,
    this.created,
    this.expires,
  });

  /// Creates a [DidWebVhLogEntryProof] from a JSON map.
  ///
  /// Validates that [type] is `"DataIntegrityProof"`, [cryptosuite] is
  /// `"eddsa-jcs-2022"`, and [verificationMethod] is `"assertionMethod"`.
  ///
  /// Throws [SsiException] if any required field has an unexpected value.
  factory DidWebVhLogEntryProof.fromJson(Map<String, dynamic> json) {
    final pType = json['type'] as String?;
    if (pType != 'DataIntegrityProof') {
      throw SsiException(
        message: 'Invalid proof type: $pType. Expected "DataIntegrityProof".',
        code: SsiExceptionType.invalidDidWebVh.code,
      );
    }

    // TODO: When we add older spec version resolution support, we will need to check the cryptosuite value
    // and use the appropriate verifier for that spec version. For now, we will just check that the cryptosuite
    // is eddsa-jcs-2022 as that is the only supported cryptosuite in did:webvh:1.0 spec.

    final pCryptoSuite = json['cryptosuite'] as String?;
    if (pCryptoSuite != 'eddsa-jcs-2022') {
      throw SsiException(
        message:
            'Invalid cryptosuite: $pCryptoSuite. Expected "eddsa-jcs-2022".',
        code: SsiExceptionType.invalidDidWebVh.code,
      );
    }

    final pProofPurpose = json['proofPurpose'] as String?;
    if (pProofPurpose != 'assertionMethod') {
      throw SsiException(
        message:
            'Invalid proof purpose: $pProofPurpose. Expected "assertionMethod".',
        code: SsiExceptionType.invalidDidWebVh.code,
      );
    }

    return DidWebVhLogEntryProof(
      id: json['id'] as String?,
      type: pType!,
      cryptosuite: pCryptoSuite!,
      proofPurpose: pProofPurpose!,
      proofValue: json['proofValue'] as String,
      verificationMethod: json['verificationMethod'] as String,
      created: json['created'] != null
          ? _webVhDateFormat.parse(json['created'] as String)
          : null,
      expires: json['expires'] != null
          ? _webVhDateFormat.parse(json['expires'] as String)
          : null,
    );
  }

  /// Serializes this proof to a JSON map suitable for inclusion in a log entry.
  ///
  /// Optional fields ([id], [created], [expires]) are omitted when null.
  Map<String, dynamic> toJson() {
    return {
      if (id != null) 'id': id!,
      'type': type,
      'cryptosuite': cryptosuite,
      'proofPurpose': proofPurpose,
      'proofValue': proofValue,
      'verificationMethod': verificationMethod,
      if (created != null) 'created': _webVhDateFormat.format(created!),
      if (expires != null) 'expires': _webVhDateFormat.format(expires!),
    };
  }
}

/// A single witness identified by their DID.
///
/// Witnesses are external parties that co-sign DID log entries to provide
/// additional assurance about the validity of DID updates. When witnessing
/// is active (configured via [WitnessParameter]), a threshold number of
/// witnesses from the authorized list must provide proofs for each entry.
class Witness {
  /// The DID of this witness (e.g., `"did:key:z6Mk..."`).
  ///
  /// Used to look up and verify witness proofs attached to log entries.
  final String id;

  /// Creates a [Witness] with the given [id].
  ///
  /// - [id]: The DID identifying the witness.
  Witness({required this.id});

  /// Creates a [Witness] from a JSON map.
  ///
  /// Expects a map with an `"id"` key whose value is the witness DID string.
  ///
  /// Throws [TypeError] if the `"id"` field is missing or not a string.
  factory Witness.fromJson(Map<String, dynamic> json) {
    return Witness(id: json['id'] as String);
  }

  /// Serializes this witness to a JSON map.
  ///
  /// Returns `{"id": "<did>"}`.
  Map<String, dynamic> toJson() {
    return {'id': id};
  }
}

/// Represents a witness parameter used in the DID WebVH log verification process.
///
/// This class encapsulates the parameters associated with a witness that validates
/// the integrity and authenticity of entries in the WebVH (Web Verifiable History) log.
class WitnessParameter {
  /// The minimum number of witnesses required to approve a DID log entry update.
  ///
  /// When witnessing is active, at least this many witnesses from the [witnesses]
  /// list must provide valid proofs for the entry to be considered valid.
  /// A threshold of 0 or null means witnessing is not enforced.
  final int? threshold;

  /// The list of witnesses authorized to attest to DID log entry updates.
  ///
  /// Each witness is identified by their DID. When [threshold] is set, at least
  /// that many witnesses from this list must sign each log entry for it to be valid.
  final List<Witness>? witnesses;

  /// A parameter object for witness configuration.
  ///
  /// Contains the necessary information to configure and initialize a witness
  /// in the DID WebVH log system.
  WitnessParameter({this.threshold, this.witnesses});

  /// Creates a [WitnessParameter] instance from a JSON map.
  ///
  /// The JSON map should contain the necessary fields to construct a valid
  /// [WitnessParameter] object.
  ///
  /// Parameters:
  ///   * `json`: A map containing the JSON data to deserialize.
  ///
  /// Returns:
  ///   A new [WitnessParameter] instance populated with data from the JSON map.
  factory WitnessParameter.fromJson(Map<String, dynamic> json) {
    return WitnessParameter(
      threshold: json['threshold'] as int?,
      witnesses: (json['witnesses'] as List<dynamic>?)
          ?.map((e) => Witness.fromJson(e as Map<String, dynamic>))
          .toList(),
    );
  }

  /// Converts this object to a JSON representation.
  ///
  /// Returns a [Map] containing the JSON-serializable representation of this object.
  Map<String, dynamic> toJson() {
    return {
      if (threshold != null) 'threshold': threshold,
      if (witnesses != null)
        'witnesses': witnesses!.map((w) => w.toJson()).toList(),
    };
  }

  /// Returns true if the log contains one or more entries.
  bool get isNotEmpty =>
      (witnesses?.isNotEmpty ?? false) || (threshold != null);
}

/// Parameters for a DID WebVH log entry that control DID processing and verification.
///
/// All log entries contain this JSON object defining the DID processing parameters
/// used by the DID Controller when publishing the current and subsequent log entries.

/// Parameters for a DID WebVH log entry that control DID processing and verification.
///
/// All log entries contain this JSON object defining the DID processing parameters
/// used by the DID Controller when publishing the current and subsequent log entries.
/// DID Resolvers must use the same parameters to process the DID Log to resolve the DID.
class DidWebVhLogEntryParameters {
  /// Specifies the did:webvh semver specification version to be used for processing the DID's log.
  ///
  /// Each version defines permitted cryptographic algorithms for log entries.
  /// - MUST appear in the first log entry
  /// - If not present in later entries, the previous value continues to apply
  /// - MAY appear in later entries to upgrade to a new specification version
  /// - MUST be set to a version equal to or higher than the currently active method
  /// - Acceptable values: "did:webvh:1.0" (permits SHA-256 hash, eddsa-jcs-2022 cryptosuite)
  final String? method;

  /// The Self-Certifying Identifier (SCID) value for the DID.
  ///
  /// The SCID is a hash of the DID's inception event.
  /// - MUST appear in the first log entry
  /// - MUST NOT appear in later log entries
  final String? scid;

  /// array of multikey-formatted public keys authorized to sign log entries that update the DID.
  ///
  /// These keys are authorized to control (create, update, deactivate) the DID.
  /// - MUST appear in the first log entry
  /// - MAY appear in subsequent entries to rotate keys
  /// - If not present in later entries, the previous value continues to apply
  /// - A key from the active updateKeys array MUST be used to authorize each log entry
  /// - SHOULD be set to empty array [] when deactivating the DID
  final List<String>? updateKeys;

  /// array of hashes of multikey-formatted public keys for pre-rotation.
  ///
  /// These are hashes of keys that MAY be added to the updateKeys list in the next log entry.
  /// At least one entry from nextKeyHashes MUST be added to the next updateKeys list.
  /// - Defaults to empty array [] if not set in the first log entry
  /// - If not set in other entries, value is retained from most recent prior value
  /// - Once set to non-empty array, pre-rotation is active
  /// - While active, nextKeyHashes and updateKeys MUST be present in all log entries
  /// - While active, all multikey public keys in new updateKeys MUST have their hashes
  ///   listed in the previous entry's nextKeyHashes
  /// - MAY be set to empty array [] to deactivate pre-rotation
  final List<String>? nextKeyHashes;

  /// object declaring the set of witnesses and threshold for DID updates.
  ///
  /// Contains "threshold" (integer) and "witnesses" (array) for witness approval process.
  /// - Defaults to {} (empty object) if not set in the first log entry
  /// - If not set in other entries, value is retained from most recent prior value
  /// - If updated from {}, the change is immediately active and the entry MUST be witnessed
  /// - MAY be set to {} to indicate witnesses are not (or no longer) being used
  /// - If witnesses are active when set to {}, that log entry MUST be witnessed
  final WitnessParameter? witness;

  /// array of watcher URLs that monitor and cache the DID's state.
  ///
  /// Contains URLs of watchers that have agreed to monitor the DID.
  /// - Defaults to [] if not set in the first log entry
  /// - If not set in other entries, value is retained from most recent prior value
  /// - MAY be set to empty array [] to indicate watchers are not (or no longer) being used
  final List<String>? watchers;

  /// Boolean indicating if the DID is portable, allowing it to be moved while retaining SCID and history.
  ///
  /// Controls if a DID Controller can move the DID to a different location.
  /// - Can ONLY be set to true in the first entry
  /// - Defaults to false if omitted in the first entry
  /// - Retains value if omitted in later entries
  /// - Once set to false, MUST NOT be changed to true
  final bool? portable;

  /// Boolean indicating whether the DID has been deactivated.
  ///
  /// A deactivated DID is no longer subject to updates but remains resolvable.
  /// - Defaults to false if not set in the first log entry
  /// - If set to true, the DID is considered deactivated and no further updates are permitted
  final bool? deactivated;

  /// Unsigned integer indicating cache duration in seconds (time-to-live).
  ///
  /// Provides guidance from the DID Controller on how long resolvers should cache the resolved DID.
  /// Analogous to the TTL parameter used in DNS. Range: 0 to 2^31.
  /// - Defaults to 3600 (1 hour) if not set in the first log entry
  /// - If set to 0, indicates that the DID should not be cached
  final int? ttl;

  /// Creates a [DidWebVhLogEntryParameters] instance with the given DID processing parameters.
  ///
  /// All parameters are optional and correspond to fields in a DID WebVH log entry's parameters object.
  /// See class-level documentation for the meaning and requirements of each parameter.
  ///
  /// - [method]: The did:webvh specification version (e.g., "did:webvh:1.0").
  /// - [scid]: The Self-Certifying Identifier for the DID.
  /// - [updateKeys]: List of multikey-formatted public keys authorized to update the DID.
  /// - [nextKeyHashes]: List of hashes for pre-rotated keys.
  /// - [witness]: Witness configuration object.
  /// - [watchers]: List of watcher URLs.
  /// - [portable]: Whether the DID is portable.
  /// - [deactivated]: Whether the DID is deactivated.
  /// - [ttl]: Cache time-to-live in seconds.
  DidWebVhLogEntryParameters({
    this.method,
    this.scid,
    this.updateKeys,
    this.nextKeyHashes,
    this.witness,
    this.watchers,
    this.portable,
    this.deactivated,
    this.ttl,
  });

  /// Creates a [DidWebVhLogEntryParameters] instance from a JSON map.
  ///
  /// Parses the parameters object from a DID WebVH log entry, converting each field
  /// to the appropriate Dart type. All fields are optional and will be null if not present.
  ///
  /// - [json]: The JSON map containing the parameters.
  ///
  /// Returns a [DidWebVhLogEntryParameters] instance populated with values from the JSON.
  factory DidWebVhLogEntryParameters.fromJson(Map<String, dynamic> json) {
    return DidWebVhLogEntryParameters(
      method: json['method'] as String?,
      scid: json['scid'] as String?,
      updateKeys: (json['updateKeys'] as List<dynamic>?)
          ?.map((e) => e as String)
          .toList(),
      nextKeyHashes: (json['nextKeyHashes'] as List<dynamic>?)
          ?.map((e) => e as String)
          .toList(),
      witness: json['witness'] != null
          ? WitnessParameter.fromJson(json['witness'] as Map<String, dynamic>)
          : null,
      watchers: (json['watchers'] as List<dynamic>?)
          ?.map((e) => e as String)
          .toList(),
      portable: json['portable'] as bool?,
      deactivated: json['deactivated'] as bool?,
      ttl: json['ttl'] as int?,
    );
  }
}

/// A single entry in a DID WebVH log file.
///
/// Each entry represents a version of the DID and consists of:
/// - versionId: version number, dash, and entryHash
/// - versionTime: UTC timestamp in ISO8601 format
/// - parameters: DID processing configuration settings
/// - state: the DIDDoc for this version
/// - proof: Data Integrity proof(s) for the entry
class DidWebVhLogEntry {
  /// Version identifier in format: "{versionNumber}-{entryHash}"
  ///
  /// The version number starts at 1 and increments by one per version.
  /// The entryHash is calculated across the log entry content.
  final String versionId;

  /// UTC timestamp in ISO8601 format (e.g., "2024-04-05T07:32:58Z")
  ///
  /// The time MUST be before or equal to when the DID will be retrieved.
  /// MUST be greater than the previous entry's time.
  final DateTime versionTime;

  /// DID processing parameters that control generation and verification.
  ///
  /// Contains configuration options set by the DID Controller for processing
  /// current and future log entries.
  final DidWebVhLogEntryParameters parameters;

  /// The DID Document for this version of the DID.
  ///
  /// Contains the complete DID Document state including verificationMethod,
  /// authentication, service endpoints, etc.
  final DidDocument state;

  /// Data Integrity proof(s) created for the entry.
  ///
  /// Signed by a key authorized to update the DIDDoc.
  /// Must use proofPurpose set to "assertionMethod".
  final List<DidWebVhLogEntryProof> proof;

  /// The entry exactly as published in the JSON Lines log.
  ///
  /// SCID and entry-hash verification MUST run over the published entry
  /// (did:webvh 1.0, SCID Generation and Verification: "treat the resulting
  /// log entry as a string"). Rebuilding the entry from typed fields via
  /// [toJson] can change the canonical form for any value the typed model does
  /// not preserve verbatim, such as a single-element `service.type` array that
  /// collapses to a string, which makes the recomputed hash differ from the
  /// published SCID.
  final Map<String, dynamic> _sourceJson;

  DidWebVhLogEntry._({
    required this.versionId,
    required this.versionTime,
    required this.parameters,
    required this.state,
    required this.proof,
    required Map<String, dynamic> sourceJson,
  }) : _sourceJson = sourceJson;

  /// Creates a [DidWebVhLogEntry] from a JSON object.
  ///
  /// Parses the JSON representation of a log entry and converts it into
  /// a structured [DidWebVhLogEntry] object. This factory handles:
  /// - Parsing nested parameters object
  /// - Converting state to a [DidDocument]
  /// - Converting proof array to typed list
  ///
  /// Throws [TypeError] if required fields are missing or have incorrect types.
  factory DidWebVhLogEntry.fromJson(Map<String, dynamic> json) {
    final entryVersionId = json['versionId'] as String;
    late DateTime entryVersionTime;
    final (_, _) = parseVersionId(entryVersionId);
    try {
      // FIXME: This versionTime format is subject to change based on the final spec. second-fractional digits may be added as an optional component
      // If the versionTime format changes, this parsing logic will need to be updated accordingly.
      entryVersionTime = _webVhDateFormat.parse(json['versionTime'] as String);
    } on FormatException catch (e) {
      throw SsiDidResolutionException(
        message:
            'Invalid DID WebVh Log Entry versionTime format. versionTime must be in ISO8601 format (e.g., "2024-04-05T07:32:58Z") in entry with versionId $entryVersionId',
        code: SsiExceptionType.invalidDidWebVh.code,
        originalMessage: e.message,
        resolutionMetadata: DidWebVhResolutionMetadata(problemDetails: ''),
      );
    }

    return DidWebVhLogEntry._(
      versionId: entryVersionId,
      versionTime: entryVersionTime,
      parameters: DidWebVhLogEntryParameters.fromJson(
        Map<String, dynamic>.from(json['parameters'] as Map),
      ),
      state: DidDocument.fromJson(json['state'] as Map<String, dynamic>),
      proof: (json['proof'] as List)
          .map((e) => DidWebVhLogEntryProof.fromJson(e as Map<String, dynamic>))
          .toList(),
      sourceJson: json,
    );
  }

  /// Builds a map representation of this log entry with a custom versionId and without the proof field.
  ///
  /// This is used for canonicalization and hashing, such as when verifying the SCID or entry hash.
  /// The returned map includes all fields except for the proof, and allows the versionId to be replaced
  /// with a custom value (e.g., "{SCID}").
  ///
  /// The published JSON ([_sourceJson]) is used rather than the typed [toJson]
  /// representation so the hash matches the bytes the controller signed.
  ///
  /// - [newVersionId]: The versionId value to use in the returned map (e.g., "{SCID}" or a previous versionId).
  ///
  /// Returns a map suitable for canonicalization and hashing.
  Map<String, dynamic> buildMapFromEntryWithVersionIdAndStrippedProof(
    String newVersionId,
  ) {
    final result = Map<String, dynamic>.from(_sourceJson);
    result.remove('proof');
    result['versionId'] = newVersionId;
    return result;
  }

  /// Serializes this log entry to a JSON map.
  ///
  /// Converts the [DidWebVhLogEntry] object into a JSON-serializable map, including all fields and nested objects.
  /// The [versionTime] is formatted as an ISO8601 string without fractional seconds.
  Map<String, dynamic> toJson() {
    return {
      'versionId': versionId,
      'versionTime': _webVhDateFormat.format(versionTime),
      'parameters': {
        if (parameters.method != null) 'method': parameters.method!,
        if (parameters.scid != null) 'scid': parameters.scid!,
        if (parameters.updateKeys != null) 'updateKeys': parameters.updateKeys!,
        if (parameters.nextKeyHashes != null)
          'nextKeyHashes': parameters.nextKeyHashes!,
        if (parameters.witness != null) 'witness': parameters.witness!.toJson(),
        if (parameters.watchers != null) 'watchers': parameters.watchers!,
        if (parameters.portable != null) 'portable': parameters.portable!,
        if (parameters.deactivated != null)
          'deactivated': parameters.deactivated!,
        if (parameters.ttl != null) 'ttl': parameters.ttl!,
      },
      'state': state.toJson(),
      'proof': proof.map((e) => e.toJson()).toList(),
    };
  }

  /// Extracts the version number from the versionId.
  ///
  /// The version number is a sequential integer that starts at 1 for the first
  /// log entry and increments by 1 for each subsequent entry. It allows tracking
  /// the chronological evolution of the DID Document.
  ///
  /// The versionId format is `"{versionNumber}-{entryHash}"`, and this getter
  /// extracts and parses the portion before the dash as an integer.
  ///
  /// Version numbering rules:
  /// - First entry must have version number 1
  /// - Each subsequent entry increments by exactly 1
  /// - No gaps or skips are allowed in the sequence
  ///
  /// Returns the version number as an integer.
  ///
  /// Example:
  /// ```dart
  /// final entry = DidWebVhLogEntry.fromJson({
  ///   'versionId': '5-z123abc456def',
  ///   ...
  /// });
  /// print(entry.versionNumber); // 5
  /// print(entry.versionId);     // "5-z123abc456def"
  /// ```
  ///
  /// See also:
  /// - [entryHash] - Extracts the cryptographic hash from versionId
  /// - [DidWebVhLog._verifyVersionNumberSequencing] - Validates sequential ordering
  int get versionNumber => int.parse(versionId.split('-').first);

  /// Extracts the entry hash from the versionId.
  ///
  /// The entry hash is the cryptographic hash (multihash-encoded, base58-btc) of
  /// the canonicalized log entry content. It provides integrity verification for
  /// the entry by allowing validators to recompute the hash and compare it.
  ///
  /// The versionId format is `"{versionNumber}-{entryHash}"`, and this getter
  /// returns the portion after the dash.
  ///
  /// Returns the entry hash as a multibase base58-btc encoded string (z-prefix).
  ///
  /// Example:
  /// ```dart
  /// final entry = DidWebVhLogEntry.fromJson({...});
  /// print(entry.versionId); // "1-z123abc456def"
  /// print(entry.entryHash);  // "z123abc456def"
  /// ```
  ///
  /// See also:
  /// - [versionNumber] - Extracts the numeric version from versionId
  /// - [DidWebVhLog._entryHashMustMatchWithHashOfEntryContent] - Validates this hash
  String get entryHash => versionId.split('-').last;

  /// Parses a versionId string into its version number and entry hash components.
  ///
  /// The versionId format is `"{versionNumber}-{entryHash}"`, where:
  /// - versionNumber: a sequential integer (e.g., 1, 2, 3, ...)
  /// - entryHash: a cryptographic hash string (e.g., multibase base58-btc)
  ///
  /// Throws [SsiException] if the format is invalid, the version number is not an integer,
  /// or the hash part is empty.
  ///
  /// Returns a tuple of (versionNumber, versionHash).
  static (int, String) parseVersionId(String versionId) {
    final parts = versionId.split('-');
    if (parts.length < 2) {
      throw SsiException(
        message: 'Invalid versionId format (missing dash): $versionId',
        code: SsiExceptionType.invalidDidWebVh.code,
      );
    }

    final versionNumber = int.tryParse(parts.first);
    if (versionNumber == null) {
      throw SsiException(
        message:
            'Invalid version number in versionId (not an integer): $versionId',
        code: SsiExceptionType.invalidDidWebVh.code,
      );
    }
    final versionHash = parts[1];
    if (versionHash.isEmpty) {
      throw SsiException(
        message: 'Invalid versionId format (empty hash part): $versionId',
        code: SsiExceptionType.invalidDidWebVh.code,
      );
    }

    return (versionNumber, versionHash);
  }
}

/// The DID Log file containing all versions of a DID.
///
/// The log is stored in JSON Lines format with one entry per line.
/// Each entry represents a version of the DID and must be processed
/// in order to resolve the current state.
class DidWebVhLog {
  /// Ordered list of log entries representing the complete version history.
  ///
  /// Entries must be processed sequentially from first to last to properly
  /// resolve the current DID state. Each entry builds upon the previous one
  /// with inherited parameter values unless explicitly overridden.
  final List<DidWebVhLogEntry> entries;

  /// Creates a [DidWebVhLog] with the provided list of entries.
  ///
  /// - [entries]: The ordered list of log entries for the DID.
  DidWebVhLog({required this.entries});

  /// Creates a [DidWebVhLog] from a JSON Lines formatted string.
  ///
  /// Parses a string containing newline-separated JSON objects (JSON Lines format)
  /// where each line represents a [DidWebVhLogEntry]. Empty lines and whitespace-only
  /// lines are automatically filtered out.
  ///
  /// The JSON Lines format is defined at https://jsonlines.org/
  ///
  /// Example:
  /// ```dart
  /// final jsonLines = '''
  /// {"versionId":"1-QmHash","versionTime":"2024-04-05T07:32:58Z",...}
  /// {"versionId":"2-QmHash","versionTime":"2024-04-05T08:00:00Z",...}
  /// ''';
  /// final log = DidWebVhLog.fromJsonLines(jsonLines);
  /// ```
  ///
  /// Throws [FormatException] if any line contains invalid JSON.
  /// Throws [TypeError] if required fields are missing in any entry.
  factory DidWebVhLog.fromJsonLines(String jsonLines) {
    final lines = jsonLines.split('\n');
    final entries = lines
        .where((line) => line.trim().isNotEmpty)
        .map(
          (line) => DidWebVhLogEntry.fromJson(
            Map<String, dynamic>.from(jsonDecode(line)),
          ),
        )
        .toList();
    return DidWebVhLog(entries: entries);
  }

  /// Verifies that the version number in an entry matches the expected sequence.
  ///
  /// Version numbers must start at 1 and increment by exactly 1 for each entry.
  ///
  /// Throws [SsiException] if the version number doesn't match the expected value.
  void _verifyVersionNumberSequencing(
    int actualVersionNum,
    int expectedVersionNum,
  ) {
    if (actualVersionNum != expectedVersionNum) {
      throw SsiException(
        message:
            'Invalid version number sequence. Expected $expectedVersionNum, got $actualVersionNum',
        code: SsiExceptionType.invalidDidWebVh.code,
      );
    }
  }

  /// Verifies that timestamps are in strictly ascending order.
  ///
  /// For entries after the first, validates that the current entry's timestamp
  /// is strictly after the previous entry's timestamp.
  ///
  /// Throws [SsiException] if:
  /// - Timestamps are not in ascending order
  /// - Timestamp format is invalid (not ISO8601)
  void _verifyTimestampOrdering(
    DidWebVhLogEntry currentEntry,
    DidWebVhLogEntry? previousEntry,
    int versionNum,
    DateTime resolutionTime,
  ) {
    if (currentEntry.versionTime.isAfter(resolutionTime)) {
      throw SsiDidResolutionException(
        message:
            'Version timestamp ${currentEntry.versionTime.toIso8601String()} is after the resolution time ${resolutionTime.toIso8601String()}',
        code: SsiExceptionType.invalidDidWebVh.code,
        resolutionMetadata: DidWebVhResolutionMetadata(problemDetails: ''),
      );
    }
    if (previousEntry != null) {
      final prevTime = previousEntry.versionTime;
      final currTime = currentEntry.versionTime;
      if (!currTime.isAfter(prevTime)) {
        throw SsiDidResolutionException(
          message:
              'Version timestamps must be strictly ascending. Entry $versionNum has invalid timestamp',
          code: SsiExceptionType.invalidDidWebVh.code,
          resolutionMetadata: DidWebVhResolutionMetadata(problemDetails: ''),
        );
      }
    }
  }

  /// Determines the index of the last entry to verify based on resolution metadata.
  ///
  /// Returns the index in the entries list up to which verification should be performed.
  /// If no metadata is provided, returns the last index (entries.length - 1).
  ///
  /// Throws [SsiException] if:
  /// - Multiple version parameters are provided
  /// - The specified version is not found in the log
  /// - No entries exist at or before the specified versionTime
  int _determineVerificationBoundary(
    DidWebVhResolutionOptions? resolutionOptions,
  ) {
    int verifyUpToIndex = entries.length - 1;

    var providedParametersCount = 0;
    if (resolutionOptions != null) {
      if (resolutionOptions.versionId != null) providedParametersCount++;
      if (resolutionOptions.versionNumber != null) providedParametersCount++;
      if (resolutionOptions.versionTime != null) providedParametersCount++;
    }

    if (providedParametersCount > 1) {
      throw SsiException(
        message:
            'Only one of versionId, versionNumber, or versionTime can be specified',
        code: SsiExceptionType.invalidDidWebVh.code,
      );
    }
    if (resolutionOptions?.versionId != null) {
      final targetVersionId = resolutionOptions!.versionId;
      final index = entries.indexWhere((e) => e.versionId == targetVersionId);
      if (index == -1) {
        throw SsiException(
          message: 'versionId $targetVersionId not found in log',
          code: SsiExceptionType.invalidDidWebVh.code,
        );
      }
      verifyUpToIndex = index;
    } else if (resolutionOptions?.versionNumber != null) {
      final targetVersionNum = resolutionOptions!.versionNumber;
      final index = entries.indexWhere(
        (e) => e.versionNumber == targetVersionNum,
      );
      if (index == -1) {
        throw SsiException(
          message: 'versionNumber $targetVersionNum not found in log',
          code: SsiExceptionType.invalidDidWebVh.code,
        );
      }
      verifyUpToIndex = index;
    } else if (resolutionOptions?.versionTime != null) {
      final targetTime = resolutionOptions!.versionTime!;
      // Find last entry at or before targetTime
      verifyUpToIndex = -1;
      for (int i = 0; i < entries.length; i++) {
        final entryTime = entries[i].versionTime;
        if (entryTime.isAfter(targetTime)) {
          break;
        }
        verifyUpToIndex = i;
      }
      if (verifyUpToIndex == -1) {
        throw SsiException(
          message:
              'No entries found at or before versionTime ${resolutionOptions.versionTime}',
          code: SsiExceptionType.invalidDidWebVh.code,
        );
      }
    }

    return verifyUpToIndex;
  }

  /// Verifies that the method version is supported by this implementation.
  ///
  /// Currently, only "did:webvh:1.0" is supported. This is an implementation limitation
  /// to keep the code simple, not a specification requirement.
  ///
  /// Parameters:
  /// - [params]: The active parameters to validate
  ///
  /// Throws [SsiException] if the method version is not supported.
  void _parameterMethodMustBeVersion1(DidWebVhLogEntryParameters params) {
    if (params.method != 'did:webvh:1.0') {
      throw SsiException(
        message: 'Only did:webvh:1.0 method is supported',
        code: SsiExceptionType.invalidDidWebVh.code,
      );
    }
  }

  /// Verifies that no updates occur after DID deactivation.
  ///
  /// Once a DID is deactivated (deactivated parameter set to true), no further
  /// log entries are permitted. This ensures the integrity of the deactivation state.
  ///
  /// Parameters:
  /// - [isDeactivated]: Whether the DID has been deactivated
  /// - [versionNum]: The current version number being validated
  ///
  /// Throws [SsiException] if the DID is already deactivated.
  void _mustBeNoUpdateAfterDeactivation(bool isDeactivated, int versionNum) {
    if (isDeactivated) {
      throw SsiException(
        message:
            'No updates allowed after deactivation. Found entry $versionNum after deactivation',
        code: SsiExceptionType.invalidDidWebVh.code,
      );
    }
  }

  ///
  /// Validates that the method parameter exists in the first log entry.
  ///
  /// The method parameter defines the did:webvh specification version (e.g., "did:webvh:1.0")
  /// and MUST be present in the first log entry. It determines which cryptographic algorithms
  /// and processing rules apply to the DID log.
  ///
  /// Parameters:
  /// - [params]: The active parameters after inheritance resolution
  ///
  /// Throws [SsiException] if the method parameter is null in the first entry.
  void _parameterMethodMustExistInFirstVersion(
    DidWebVhLogEntryParameters params,
  ) {
    if (params.method == null) {
      throw SsiException(
        message: 'First log entry must contain "method" parameter',
        code: SsiExceptionType.invalidDidWebVh.code,
      );
    }
  }

  /// Validates that the SCID parameter exists in the first log entry.
  ///
  /// The SCID (Self-Certifying Identifier) is a hash of the DID's inception event
  /// and MUST be present in the first log entry. It MUST NOT appear in later entries.
  ///
  /// Parameters:
  /// - [params]: The active parameters after inheritance resolution
  ///
  /// Throws [SsiException] if the SCID parameter is null in the first entry.
  void _parameterScidMustExistInfirstVersion(
    DidWebVhLogEntryParameters params,
  ) {
    if (params.scid == null) {
      throw SsiException(
        message: 'First log entry must contain "scid" parameter',
        code: SsiExceptionType.invalidDidWebVh.code,
      );
    }
  }

  /// Validates that the updateKeys parameter exists in the first log entry.
  ///
  /// The updateKeys array contains multikey-formatted public keys authorized to
  /// control the DID. It MUST be present in the first log entry.
  ///
  /// Parameters:
  /// - [params]: The active parameters after inheritance resolution
  ///
  /// Throws [SsiException] if the updateKeys parameter is null in the first entry.
  void _parameterUpdateKeysMustExistInFirstVersion(
    DidWebVhLogEntryParameters params,
  ) {
    if (params.updateKeys == null) {
      throw SsiException(
        message: 'First log entry must contain "updateKeys" parameter',
        code: SsiExceptionType.invalidDidWebVh.code,
      );
    }
  }

  /// Validates that the SCID parameter does not appear in later log entries.
  ///
  /// The SCID (Self-Certifying Identifier) MUST only appear in the first log entry
  /// and MUST NOT appear in any subsequent entries.
  ///
  /// Parameters:
  /// - [params]: The entry parameters to validate
  ///
  /// Throws [SsiException] if the SCID parameter is present in a later entry.
  void _parameterScidCannotExistInLaterVersions(
    DidWebVhLogEntryParameters params,
  ) {
    if (params.scid != null) {
      throw SsiException(
        message: 'SCID parameter must only appear in first log entry',
        code: SsiExceptionType.invalidDidWebVh.code,
      );
    }
  }

  /// Validates that the portable parameter cannot be changed from false to true.
  ///
  /// The portable parameter can ONLY be set to true in the first entry.
  /// Once set to false, it MUST NOT be changed to true in later entries.
  ///
  /// Parameters:
  /// - [prevActiveParameters]: The previous active parameters to validate against
  /// - [activeParameters]: The current active parameters
  ///
  /// Throws [SsiException] if portable is being changed from false to true.
  void _parameterPortableCannotBeTrueInLaterVersions(
    DidWebVhLogEntryParameters? prevActiveParameters,
    DidWebVhLogEntryParameters activeParameters,
  ) {
    if (prevActiveParameters?.portable == false &&
        activeParameters.portable == true) {
      throw SsiException(
        message:
            'Portable parameter can only be set to true in the first entry',
        code: SsiExceptionType.invalidDidWebVh.code,
      );
    }
  }

  /// Validates Pre-rotation constraints for nextKeyHashes and updateKeys as per spec.
  ///
  /// - When pre-rotation is active (nextKeyHashes is non-empty):
  ///   - All multikeys in updateKeys in the current entry must have their hash present in the previous entry's nextKeyHashes.
  ///   - nextKeyHashes must be present and non-null in the current entry.
  ///   - If nextKeyHashes is set to empty array, pre-rotation is deactivated for subsequent entries.
  ///
  /// Throws [SsiException] if any constraint is violated.
  void _keyPreRotationConstraintsMustBeValid(
    DidWebVhLogEntry prevEntry,
    DidWebVhLogEntry currentEntry,
  ) {
    // 1. nextKeyHashes must be present in the current entry (while pre-rotation is active)
    if (currentEntry.parameters.nextKeyHashes == null) {
      throw SsiException(
        message:
            'Pre-rotation active: nextKeyHashes must be present in entry ${currentEntry.versionNumber}',
        code: SsiExceptionType.invalidDidWebVh.code,
      );
    }
    if (currentEntry.parameters.updateKeys == null) {
      throw SsiException(
        message:
            'Pre-rotation active: updateKeys must be present in entry ${currentEntry.versionNumber}',
        code: SsiExceptionType.invalidDidWebVh.code,
      );
    }
    final prevEntrysNextKeyHashes = prevEntry.parameters.nextKeyHashes!;
    // 2. All updateKeys in the current entry must have their hash in prevNextKeyHashes
    for (final multikey in currentEntry.parameters.updateKeys!) {
      // According to webvh spec v 1.0, the hash algorithm for nextKeyHashes is always SHA-256 multihash, so we can directly compute the hash here.
      final hash = base58BitcoinEncode(_multiHashSha256(multikey));
      if (!prevEntrysNextKeyHashes.contains(hash)) {
        throw SsiException(
          message:
              'Pre-rotation: updateKey $multikey in entry ${currentEntry.versionNumber} is not present as a hash in previous entry\'s nextKeyHashes',
          code: SsiExceptionType.invalidDidWebVh.code,
        );
      }
    }
  }

  /// Verifies that the SCID matches the hash of the first log entry.
  ///
  /// The SCID (Self-Certifying Identifier) is calculated as the SHA-256 hash
  /// of the canonicalized (using JCS) first log entry with the proof field removed.
  /// This ensures the SCID is a cryptographic commitment to the inception event.
  ///
  /// According to the webvh spec:
  /// 1. Remove the 'proof' field from the first entry
  /// 2. Canonicalize the remaining entry using JCS (RFC 8785)
  /// 3. Hash the canonicalized string using SHA-256
  /// 4. Encode the hash as multibase base58-btc (z-prefix)
  /// 5. Compare with the SCID parameter value
  ///
  /// 1. Extract the first DID log entry and use it for the rest of the steps in this process.
  ///    1a. This method already takes the first entry as input, so this step is effectively done by the caller.
  /// 2. Extract the scid property value from the parameters in the DID log entry.
  /// 3. Determine the hash algorithm used by the DID Controller from the multihash scid value.
  /// 4. The hash algorithm MUST be one listed in the parameters defined by the version of the
  ///    did:webvh specification being used by the DID Controller based on the method parameters property.
  ///    3a. This implementation only supports did:webvh:1.0 which requires SHA-256.
  /// 5. Remove the data integrity proof property from the DID log entry.
  /// 6. Replace the versionId property value with the literal "{SCID}".
  /// 7. Treat the resulting log entry as a string and do a text replacement of the scid value from
  ///    Step 2 with the literal string {SCID}.
  /// 8. Use the result and the hash algorithm (from Step 3) as input to the function defined in
  ///    the Generate SCID section (above).
  ///    8a. Canonicalize the input string using JCS (RFC 8785).
  ///    8b. Hash the canonicalized string using the hash algorithm from Step 3.
  ///    8c. Encode the hash output as multibase base58-btc (z-prefix).
  /// 9. The output string MUST match the scid extracted in Step 2. If not, terminate the resolution
  ///    process with an error.
  ///
  /// Parameters:
  /// - [firstEntry]: The first log entry to verify
  ///
  /// Throws [SsiException] if the calculated SCID doesn't match the expected value.
  void _scidMustMatchWithHashOfFirstEntry(DidWebVhLogEntry firstEntry) {
    final String expectedScid = firstEntry.parameters.scid!;
    // Create a map representation of the first entry without the proof field
    final entryWithoutProof = firstEntry
        .buildMapFromEntryWithVersionIdAndStrippedProof('{SCID}');

    // Canonicalize using JCS and replace scid value with {SCID}
    final canonicalized = JcsUtil.canonicalize(
      entryWithoutProof,
    ).replaceAll(expectedScid, '{SCID}');

    final retBytes = _multiHashSha256(canonicalized);

    // Encode as multibase base58-btc
    final calculatedScid = base58BitcoinEncode(retBytes);

    // Verify match
    if (calculatedScid != expectedScid) {
      throw SsiException(
        message:
            'SCID verification failed. Expected: $expectedScid, Calculated: $calculatedScid',
        code: SsiExceptionType.invalidDidWebVh.code,
      );
    }
  }

  /// Checks that the log belongs to the DID being resolved.
  ///
  /// The SCID check above only proves that the log is self-consistent: any
  /// party can create a valid log with its own SCID. Without this check, the
  /// host of a DID (or anyone controlling its HTTPS content) could serve a
  /// different, self-consistent log and take the DID over.
  ///
  /// Throws [SsiException] if [resolvingDidUrl] is given and its SCID is not
  /// the SCID of the log.
  void _scidMustMatchResolvingDid(
    String logScid,
    DidWebVhUrl? resolvingDidUrl,
  ) {
    if (resolvingDidUrl == null) return;
    if (resolvingDidUrl.scid != logScid) {
      throw SsiException(
        message:
            'SCID mismatch: the log has SCID $logScid but the DID being resolved has SCID ${resolvingDidUrl.scid}',
        code: SsiExceptionType.invalidDidWebVh.code,
      );
    }
  }

  /// Encodes a SHA-256 hash in multihash format.
  ///
  /// Takes a message string, hashes it using SHA-256, and encodes the result
  /// in multihash format with the SHA-256 codec (0x12) and length prefix.
  ///
  /// Multihash format: [hash-function-code][digest-length][digest-bytes]
  ///
  /// Parameters:
  /// - [message]: The message string to hash
  ///
  /// Returns the multihash-encoded bytes.
  /// FIXME: Build a generic multihash encoding function that can support different hash algorithms in a different module/file.
  Uint8List _multiHashSha256(String message) {
    // Hash using SHA-256
    final hash = DigestUtils.getDigest(
      utf8.encode(message),
      hashingAlgorithm: HashingAlgorithm.sha256,
    );

    Uint8List encodeVarint(int value) {
      const maxIntegerJS = 9007199254740991;
      // Ensure that the value is within JavaScript's safe integer range.
      if (value < 0 || value >= maxIntegerJS) {
        throw ArgumentError.value(
          value,
          'value',
          'must be a non-negative integer less than $maxIntegerJS',
        );
      }

      BytesBuilder writer = BytesBuilder();

      do {
        int temp = value & 0x7F; // 0x7F = 01111111

        value = value >> 7; // unsigned bit-right shift

        if (value != 0) {
          temp |= 0x80;
        }

        writer.addByte(temp.toInt());
      } while (value != 0);

      return writer.toBytes();
    }

    var b = BytesBuilder();
    b.add(encodeVarint(0x12)); // sha2-256 code
    b.add(encodeVarint(hash.length));
    b.add(hash);

    final retBytes = b.toBytes();
    return retBytes;
  }

  /// Verifies that the entryHash in versionId matches the hash of the log entry content.
  ///
  /// The entryHash is calculated as the SHA-256 hash of the canonicalized (using JCS)
  /// log entry with the proof field removed. The versionId format is "{versionNumber}-{entryHash}".
  ///
  /// According to the webvh spec:
  /// 1. Remove the 'proof' field from the entry
  /// 2. Canonicalize the remaining entry using JCS (RFC 8785)
  /// 3. Hash the canonicalized string using SHA-256
  /// 4. Encode the hash as multihash format
  /// 5. Encode as multibase base58-btc (z-prefix)
  /// 6. Compare with the entryHash portion of versionId
  ///
  /// Parameters:
  /// - [entry]: The log entry to verify
  ///
  /// Throws [SsiException] if the calculated entryHash doesn't match the versionId.
  void _entryHashMustMatchWithHashOfEntryContent(
    DidWebVhLogEntry entry,
    DidWebVhLogEntry? prevEntry,
  ) {
    final expectedEntryHash = entry.entryHash;

    // Create a map representation of the entry without the proof field
    final entryWithoutProof = entry
        .buildMapFromEntryWithVersionIdAndStrippedProof(
          prevEntry?.versionId ?? entry.parameters.scid!,
        );

    // Canonicalize using JCS
    final canonicalized = JcsUtil.canonicalize(entryWithoutProof);

    final retBytes = _multiHashSha256(canonicalized);

    // Encode as multibase base58-btc
    final calculatedEntryHash = base58BitcoinEncode(retBytes);

    // Verify match
    if (calculatedEntryHash != expectedEntryHash) {
      throw SsiException(
        message:
            'EntryHash verification failed for version ${entry.versionNumber}. Expected: $expectedEntryHash, Calculated: $calculatedEntryHash',
        code: SsiExceptionType.invalidDidWebVh.code,
      );
    }
  }

  /// Validates the cryptographic Data Integrity proof on a log entry.
  ///
  /// This method performs comprehensive verification of the Data Integrity proof
  /// according to the W3C Data Integrity specification and did:webvh:1.0 requirements.
  /// The verification ensures that the log entry was signed by an authorized key
  /// and that the signature is cryptographically valid.
  ///
  /// ## Verification Process
  ///
  /// 1. **Proof Structure Validation**
  ///    - Verifies that at least one proof exists in the entry
  ///    - Validates required proof fields: cryptosuite, verificationMethod, proofValue
  ///
  /// 2. **Cryptosuite Validation**
  ///    - Ensures the cryptosuite is `eddsa-jcs-2022`
  ///    - This is the only cryptosuite permitted by did:webvh:1.0
  ///
  /// 3. **Signature Verification**
  ///    - Uses [DataIntegrityEddsaJcsVerifier] to verify the EdDSA signature
  ///    - Validates against the canonicalized entry content
  ///    - Extracts the DID key from the verificationMethod
  ///
  /// 4. **Key Authorization**
  ///    - Extracts the public key from the verificationMethod (did:key format)
  ///    - Validates that the signing key is in the active updateKeys list
  ///    - Can be skipped by setting `skipActiveUpdateKeysCheck: true` in options
  ///
  /// ## Parameters
  ///
  /// - [entry]: The log entry containing the proof to verify
  /// - [activeUpdateKeys]: List of authorized multibase-encoded public keys
  /// - [options]: Resolution options that may contain:
  ///   - `skipActiveUpdateKeysCheck`: If true, skips validation that signing key is in updateKeys
  ///
  /// ## Exceptions
  ///
  /// Throws [SsiException] if:
  /// - The proof is missing or empty
  /// - Required proof fields are missing (cryptosuite, verificationMethod, proofValue)
  /// - The cryptosuite is not `eddsa-jcs-2022`
  /// - The signing key is not in the authorized updateKeys list (unless skipped)
  ///
  /// Throws [SsiDidResolutionException] if:
  /// - The cryptographic signature verification fails
  /// - The verifier returns validation errors
  ///
  /// ## Future Improvements
  ///
  /// - Support for multiple proofs per entry (currently only first proof is verified)
  /// - Support for additional cryptosuites when older spec versions are implemented
  ///
  /// ## Example
  ///
  /// ```dart
  /// final entry = entries[0];
  /// final updateKeys = ['z6MkrA8fQayUTmk7E6dfY9N865vJcX5ZkQAKkDPGm1TXiXME'];
  /// await _proofMustBeValid(entry, updateKeys, DidWebVhResolutionOptions());
  /// ```
  ///
  /// See also:
  /// - [verify] - Main verification method that calls this
  /// - [DataIntegrityEddsaJcsVerifier] - The underlying signature verifier
  Future<void> _proofMustBeValid(
    DidWebVhLogEntry entry,
    List<String> activeUpdateKeys,
    DidWebVhResolutionOptions options,
  ) async {
    bool skipProofVerification = options.skipProofVerification == true;

    final skipActiveUpdateKeysCheck = options.skipActiveUpdateKeysCheck == true;

    // 1. Validate proof structure
    if (entry.proof.isEmpty) {
      throw SsiException(
        message: 'Missing proof in log entry version ${entry.versionNumber}',
        code: SsiExceptionType.invalidDidWebVh.code,
      );
    }
    // TODO: With the implementation of multiple proofs, we may want to loop through all proofs
    // and verify them instead of just taking the first proof. For now, we will just take the
    // first proof and verify it.
    final proof = entry.proof.first;
    final documentToVerify = entry
        .buildMapFromEntryWithVersionIdAndStrippedProof(entry.versionId);

    documentToVerify['proof'] = proof.toJson();

    // final verificationMethod = proof['verificationMethod'] as String;
    final verificationMethod = proof.verificationMethod;
    final verifierDidKey = verificationMethod.contains('#')
        ? verificationMethod.split('#').first
        : verificationMethod;
    // final verifierDidUrl = DidUrl.fromUrlString(proof.verificationMethod);
    // final verifierDidKey='${verifierDidUrl.scheme}:${verifierDidUrl.method}:${verifierDidUrl.methodSpecificId}';

    // // 11. Validate that signing key is in updateKeys
    final publicKeyMultibase = verifierDidKey.replaceAll('did:key:', '');
    // final publicKeyMultibase = verifierDidUrl.methodSpecificId;

    if (!skipActiveUpdateKeysCheck) {
      if (!activeUpdateKeys.contains(publicKeyMultibase)) {
        throw SsiException(
          message:
              'Signing key $publicKeyMultibase is not in authorized updateKeys list',
          code: SsiExceptionType.invalidDidWebVh.code,
        );
      }
    }

    if (!skipProofVerification) {
      // Use the Data Integrity verifier
      // A log entry is not a presentation: its proof must be an
      // assertionMethod proof by the update key.
      final verifier = DataIntegrityEddsaJcsVerifier(
        verifierDid: verifierDidKey,
        verifiesPresentation: false,
      );

      final result = await verifier.verify(documentToVerify);
      final isValid = result.isValid;
      if (!isValid) {
        throw SsiDidResolutionException(
          message:
              'Signature verification failed for entry version ${entry.versionNumber}',
          code: SsiExceptionType.invalidDidWebVh.code,
          resolutionMetadata: DidWebVhResolutionMetadata(
            problemDetails: result.errors.toString(),
          ),
        );
      }
    }
  }

  /// Adds missing default services to a DID Document as per the DID WebVH specification.
  ///
  /// This method ensures that implicit services defined by the did:webvh specification
  /// are added to the resolved DID Document if they are not already present. These
  /// services provide important metadata and discovery endpoints for the DID.
  ///
  /// ## Default Services Added
  ///
  /// 1. **DIDWebVH Service** (id: `{did}#whois`)
  ///    - Type: "DIDWebVH"
  ///    - ServiceEndpoint: HTTPS URL where the DID document log is hosted
  ///    - Purpose: Allows discovery of the authoritative source for the DID document
  ///
  /// 2. **Watcher Services** (id: `{did}#watcher-{index}`)
  ///    - Type: "DIDWebVHWatcher"
  ///    - ServiceEndpoint: Watcher URL from the parameters
  ///    - Purpose: Provides references to watcher services monitoring this DID
  ///    - Only added if watchers are defined in active parameters
  ///
  /// ## Service Deduplication
  ///
  /// The method checks if services with the same ID already exist in the DID Document
  /// and only adds services that are missing. This ensures that explicit services
  /// in the DID Document take precedence over implicit defaults.
  ///
  /// ## Parameters
  ///
  /// - [didDoc]: The DID Document to which services should be added
  /// - [activeParameters]: The active parameters containing watcher URLs and SCID
  ///
  /// ## Returns
  ///
  /// A new [DidDocument] instance with default services added (if missing).
  /// The original document is not modified.
  ///
  /// ## Example
  ///
  /// ```dart
  /// final didDoc = entry.state;
  /// final params = DidWebVhLogEntryParameters(
  ///   scid: 'QmScid123',
  ///   watchers: ['https://watcher1.example.com', 'https://watcher2.example.com'],
  /// );
  /// final enrichedDoc = _addDefaultServicesToDidDocument(didDoc, params);
  /// // enrichedDoc now includes #whois and #watcher-0, #watcher-1 services
  /// ```
  ///
  /// See also:
  /// - [verify] - Main verification method that calls this
  /// - [ServiceEndpoint] - The service endpoint structure
  DidDocument _addDefaultServicesToDidDocument(
    DidDocument didDoc,
    DidWebVhLogEntryParameters activeParameters,
  ) {
    final did = didDoc.id;
    final existingServices = didDoc.service;
    final newServices = <ServiceEndpoint>[];

    // Add existing services
    newServices.addAll(existingServices);

    // Helper to check if a service ID already exists
    bool serviceExists(String id) {
      return existingServices.any((s) => s.id == id);
    }

    final didWebVh = DidWebVhUrl.fromUrlString(did);

    // 1. Add DIDWebVH service (whois) if not present
    final whoisIds = ['$did#whois', '#whois'];
    if (!serviceExists(whoisIds[0]) && !serviceExists(whoisIds[1])) {
      // Construct the HTTPS URL from the DID
      // final httpsUrl = didWebVh.jsonLogFileHttpsUrlString;

      newServices.add(
        ServiceEndpoint(
          /// FIXME: @context is missing here, but it is required by the spec.
          /// We will need to add it in the future when we have a better understanding
          /// of how to handle @context in this implementation.
          ///
          id: '#whois',
          type: const StringServiceType('LinkedVerifiablePresentation'),
          serviceEndpoint: StringEndpoint(didWebVh.whoIsServiceHttpsUrlString),
        ),
      );
    }

    // 2. Add files services if watchers are defined
    final filesId = '$did#files';
    if (!serviceExists(filesId)) {
      newServices.add(
        ServiceEndpoint(
          id: '#files',
          type: const StringServiceType('relativeRef'),
          serviceEndpoint: StringEndpoint(didWebVh.toHttpsUrlString()),
        ),
      );
    }

    // Return a new DID Document with updated services
    // We need to create a new instance to avoid mutating the original
    return DidDocument.fromJson({
      ...didDoc.toJson(),
      'service': newServices.map((s) => s.toJson()).toList(),
    });
  }

  /// Validates that the SCID in the resolved DID Document matches the resolving DID's SCID.
  ///
  /// This ensures that the resolved document is for the correct DID by comparing the SCID
  /// (Self-Certifying Identifier) in the DID Document's ID with the resolving DID's SCID.
  ///
  /// The method attempts to parse the DID Document ID as a did:webvh URL and extract the
  /// SCID query parameter. If the SCID is present and doesn't match the expected value,
  /// an exception is thrown.
  ///
  /// Parameters:
  /// - [didDoc]: The resolved DID Document to validate
  /// - [expectedScid]: The SCID from the active parameters that should match
  ///
  /// Throws [SsiException] if the SCID in the DID Document ID doesn't match the expected SCID.
  void _validateResolvedDidDocScid(DidDocument didDoc, String expectedScid) {
    try {
      final didUrl = DidWebVhUrl.fromUrlString(didDoc.id);
      final docScid = didUrl.scid;

      // Compare the SCID values
      if (docScid != expectedScid) {
        throw SsiException(
          message:
              'SCID mismatch: DID Document ID contains SCID $docScid but expected $expectedScid',
          code: SsiExceptionType.invalidDidWebVh.code,
        );
      }
    } on SsiException {
      rethrow;
    } catch (e) {
      // Catch any other unexpected exceptions and wrap them in an SsiException
      throw SsiException(
        message:
            'SCID mismatch: DID Document ID does not contain expected SCID $expectedScid',
        code: SsiExceptionType.invalidDidWebVh.code,
        originalMessage: e.toString(),
      );
    }
  }

  /// Validates that a DID document can only be ported when the portable flag is set to true.
  ///
  /// This method ensures that any attempt to port a DID document adheres to the
  /// portability constraint, preventing unauthorized or invalid port operations.
  ///
  /// Throws an exception if the DID document is attempted to be ported without
  /// the portable flag being explicitly enabled.
  void _didDocCanBePortedOnlyWhenPortableIsTrue(
    DidDocument prevResolvedDoc,
    DidDocument currentResolvedDoc,
    DidWebVhLogEntryParameters activeParameters,
  ) {
    if (prevResolvedDoc.id != currentResolvedDoc.id &&
        activeParameters.portable != true) {
      throw SsiException(
        message:
            'DID Document ID changed from ${prevResolvedDoc.id} to ${currentResolvedDoc.id} but active portable parameter is not set to true',
        code: SsiExceptionType.invalidDidWebVh.code,
      );
    }
  }

  /// Verifies the integrity and validity of the DID log up to a specified version.
  ///
  /// This method validates the log entries according to the webvh specification,
  /// with optional verification boundaries specified through [options].
  ///
  /// ## Validations Performed
  ///
  /// This method performs comprehensive validation including:
  ///
  /// **Structural Validation:**
  /// - Version number sequencing (must start at 1 and increment by 1)
  /// - Timestamp ordering (must be strictly ascending)
  /// - First entry requirements (must contain method, scid, and updateKeys)
  /// - Parameter inheritance rules (missing parameters inherit from previous entries)
  /// - Portable flag constraints (can only be set to true in first entry)
  /// - Deactivation rules (no further updates after deactivation)
  ///
  /// **Cryptographic Verification:**
  /// - SCID calculation and validation
  /// - EntryHash values in versionId
  /// - **Data Integrity proofs (cryptographic signatures)**
  /// - Verification that signing keys are in the active updateKeys list
  ///
  ///
  /// ## Returns
  ///
  /// Returns a tuple containing:
  /// - [DidDocument]: The resolved DID Document at the specified version
  /// - [DidWebVhDocumentMetadata]: Metadata about the DID Document (e.g., version number, timestamp)
  /// - [DidWebVhResolutionMetadata]: Metadata about the resolution process
  ///
  /// ## Exceptions
  ///
  /// Throws [SsiException] or [SsiDidResolutionException] with detailed error message if any validation fails.
  ///
  /// ## Example
  ///
  /// ```dart
  /// final log = DidWebVhLog.fromJsonLines(jsonLines);
  ///
  /// // Verify entire log
  /// final (didDoc, docMeta, resolutionMeta) = await log.verify();
  ///
  /// // Verify up to version 5
  /// final (doc, meta, _) = await log.verify(
  ///   options: DidWebVhResolutionOptions(versionNumber: 5),
  /// );
  ///
  /// // Verify up to specific versionId
  /// await log.verify(
  ///   options: DidWebVhResolutionOptions(versionId: '3-z6Mk...'),
  /// );
  ///
  /// // Verify up to specific timestamp
  /// await log.verify(
  ///   options: DidWebVhResolutionOptions(
  ///     versionTime: DateTime.parse('2024-04-05T10:00:00Z'),
  ///   ),
  /// );
  ///
  /// // Skip certain validations for testing
  /// await log.verify(
  ///   options: DidWebVhResolutionOptions(
  ///     skipProofVerification: true,
  ///     skipWitnessVerification: true,
  ///   ),
  /// );
  /// ```
  ///
  Future<(DidDocument, DidWebVhDocumentMetadata, DidWebVhResolutionMetadata)>
  verify({DidWebVhResolutionOptions? options}) async {
    if (entries.isEmpty) {
      throw SsiException(
        message: 'DID log is empty',
        code: SsiExceptionType.invalidDidWebVh.code,
      );
    }

    bool skipHashEntryVerification = options?.skipHashEntryVerification == true;
    bool skipAllProofRelatedVerification =
        options?.skipAllProofRelatedVerification == true;
    bool skipKeyPreRotationVerification =
        options?.skipKeyPreRotationVerification == true;
    bool skipWitnessVerification = options?.skipWitnessVerification == true;
    bool skipScidVerification = options?.skipScidVerification == true;
    bool skipDefaultServiceAddition =
        options?.skipDefaultServiceAddition == true;
    bool skipResolvedDidDocScidVerification =
        options?.skipResolvedDidDocScidVerification == true;
    bool skipDidDocPortabilityVerification =
        options?.skipDidDocPortabilityVerification == true;

    // Determine verification boundary
    int verifyUpToIndex = _determineVerificationBoundary(options);

    // Track active parameters for inheritance
    DidWebVhLogEntryParameters activeParameters = DidWebVhLogEntryParameters();

    bool preRotationActive = false;
    bool isDeactivated = false;
    bool witnessingActive = false;
    bool prevWitnessingActive = false;
    DidDocument? resolvedDidDoc;
    List<({String versionId, WitnessParameter activeWitness})>
    witnessRequiringVersions = [];
    DateTime resolutionTime = DateTime.now().toUtc();

    for (int i = 0; i <= verifyUpToIndex; i++) {
      final entry = entries[i];
      final isFirstEntry = i == 0;
      final prevEntry = isFirstEntry ? null : entries[i - 1];

      final versionNum = entry.versionNumber;

      _verifyVersionNumberSequencing(versionNum, i + 1);
      _verifyTimestampOrdering(entry, prevEntry, versionNum, resolutionTime);

      final params = entry.parameters;
      final prevActiveParams = isFirstEntry ? null : activeParameters;

      // set active parameters
      activeParameters = DidWebVhLogEntryParameters(
        method: params.method ?? prevActiveParams?.method,
        scid: params.scid ?? prevActiveParams?.scid,
        updateKeys: params.updateKeys ?? prevActiveParams?.updateKeys,
        nextKeyHashes:
            params.nextKeyHashes ?? prevActiveParams?.nextKeyHashes ?? [],
        witness:
            params.witness ?? prevActiveParams?.witness ?? WitnessParameter(),
        watchers: params.watchers ?? prevActiveParams?.watchers ?? [],
        portable: params.portable ?? prevActiveParams?.portable ?? false,
        deactivated:
            params.deactivated ?? prevActiveParams?.deactivated ?? false,
        ttl: params.ttl ?? prevActiveParams?.ttl ?? 3600,
      );
      // Apply validations applicable to all entries

      // Currently, only "did:webvh:1.0" is supported. This is an implementation limitation
      // to keep the code simple, not a specification requirement.
      // As per spec
      // Acceptable values:
      //     did:webvh:1.0
      //     Permitted hash algorithms: SHA-256 [RFC6234]
      //     Permitted Data Integrity cryptosuites: eddsa-jcs-2022 [DI-EDDSA-V1.0]
      _parameterMethodMustBeVersion1(activeParameters);
      _mustBeNoUpdateAfterDeactivation(isDeactivated, versionNum);

      // Apply first entry validations
      if (isFirstEntry) {
        _parameterMethodMustExistInFirstVersion(activeParameters);
        _parameterScidMustExistInfirstVersion(activeParameters);
        _parameterUpdateKeysMustExistInFirstVersion(activeParameters);
        if (!skipScidVerification) {
          _scidMustMatchWithHashOfFirstEntry(entry);
          _scidMustMatchResolvingDid(
            activeParameters.scid!,
            options?.resolvingDidUrl,
          );
        }
      }

      // Apply later entry validations
      if (!isFirstEntry) {
        _parameterScidCannotExistInLaterVersions(params);
        _parameterPortableCannotBeTrueInLaterVersions(
          prevActiveParams,
          activeParameters,
        );

        // Pre-rotation constraints
        if (preRotationActive) {
          if (!skipKeyPreRotationVerification) {
            _keyPreRotationConstraintsMustBeValid(prevEntry!, entry);
          }
        }
      }

      // Apply validations applicable to all entries
      // Verify hash and proof of the entry after all structural and parameter validations
      // have passed to ensure the entry is well-formed before attempting cryptographic verification

      if (!skipHashEntryVerification) {
        _entryHashMustMatchWithHashOfEntryContent(entry, prevEntry);
      }

      final activeUpdateKeys = isFirstEntry
          ? activeParameters.updateKeys!
          : (preRotationActive
                ? activeParameters.updateKeys!
                : prevActiveParams!.updateKeys!);
      if (!skipAllProofRelatedVerification) {
        await _proofMustBeValid(entry, activeUpdateKeys, options!);
      }

      // Update deactivation status
      if (activeParameters.deactivated == true) {
        isDeactivated = true;
      }
      // Update witness active status
      prevWitnessingActive = witnessingActive;
      witnessingActive = activeParameters.witness?.isNotEmpty ?? false;

      if (witnessingActive && !prevWitnessingActive) {
        // activating now, so we need to verify the new active witness
        witnessRequiringVersions.add((
          versionId: entry.versionId,
          activeWitness: activeParameters.witness!,
        ));
      } else if (witnessingActive && prevWitnessingActive) {
        // already active, so we need to verify the last active witness
        witnessRequiringVersions.add((
          versionId: entry.versionId,
          activeWitness: prevActiveParams!.witness!,
        ));
      } else if (!witnessingActive && prevWitnessingActive) {
        // deactivating now, so we need to verify the last active state
        witnessRequiringVersions.add((
          versionId: entry.versionId,
          activeWitness: prevActiveParams!.witness!,
        ));
      }

      // Update prerotation active status
      preRotationActive =
          activeParameters.nextKeyHashes != null &&
          activeParameters.nextKeyHashes!.isNotEmpty;

      // Update resolved DID Document after processing this entry
      resolvedDidDoc = entry.state;

      // checks related to resolvedDoc
      // Validate that SCID in resolved DID Document matches active parameters
      if (!skipResolvedDidDocScidVerification) {
        _validateResolvedDidDocScid(
          resolvedDidDoc,
          options!.resolvingDidUrl!.scid,
        );
      }
      // Validate that DID Document can only be ported when portable flag is true
      if (!isFirstEntry) {
        if (!skipDidDocPortabilityVerification) {
          _didDocCanBePortedOnlyWhenPortableIsTrue(
            prevEntry!.state,
            resolvedDidDoc,
            activeParameters,
          );
        }
      }
    }

    if (resolvedDidDoc == null) {
      throw SsiDidResolutionException(
        message:
            'Failed to resolve DID Document from log entries - no valid entries found according to query parameters',
        code: SsiExceptionType.invalidDidWebVh.code,
        resolutionMetadata: DidWebVhResolutionMetadata(problemDetails: ''),
      );
    }

    if (!skipWitnessVerification && witnessRequiringVersions.isNotEmpty) {
      // The witness file comes from the same host as the log, so it goes
      // through the caller's client too.
      final witnessProofs = await DidWebVhWitnessVerifier.fetchWitnesses(
        options!.resolvingDidUrl!.witnessUrlString,
        options.httpClient,
      );
      final verifier = DidWebVhWitnessVerifier();

      for (final witnessReq in witnessRequiringVersions) {
        final versionId = witnessReq.versionId;
        final witnessConfig = witnessReq.activeWitness;

        // Find the entry with this versionId
        final entry = entries.firstWhere((e) => e.versionId == versionId);

        final result = await verifier.verify(
          entry: entry,
          witnessProofs: witnessProofs,
          witnessConfig: witnessConfig,
        );

        if (!result.isValid) {
          throw SsiException(
            message: 'Witness verification failed for entry $versionId',
            code: SsiExceptionType.invalidDidWebVh.code,
            originalMessage: result.error,
          );
        }
      }
    }

    if (!skipDefaultServiceAddition) {
      // Add implicit services into the resolved DID Document based on the method parameters and spec requirements
      resolvedDidDoc = _addDefaultServicesToDidDocument(
        resolvedDidDoc,
        activeParameters,
      );
    }

    return (
      resolvedDidDoc,
      DidWebVhDocumentMetadata(
        scid: activeParameters.scid!,
        versionId: entries[verifyUpToIndex].versionId,
        versionNumber: entries[verifyUpToIndex].versionNumber,
        versionTime: entries[verifyUpToIndex].versionTime,
      ),
      DidWebVhResolutionMetadata(),
    );
  }
}
