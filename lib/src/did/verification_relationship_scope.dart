import 'dart:async';

import 'did_manager/verification_relationship.dart';

const _requiredRelationshipKey = #ssiRequiredVerificationRelationship;

/// Runs [body] so that every `DidVerifier.create` call made inside it
/// requires the key to be listed under [relationship], unless the call names
/// a relationship itself.
///
/// Proof verifiers use this around their signature check: the proof purpose
/// is known in the verifier, while the key lookup happens in subclasses and
/// helpers that do not receive it. A zone carries it across those calls,
/// including across `await`, without changing their signatures.
Future<T> runWithRequiredRelationship<T>(
  VerificationRelationship relationship,
  Future<T> Function() body,
) => runZoned(body, zoneValues: {_requiredRelationshipKey: relationship});

/// The relationship required by an enclosing [runWithRequiredRelationship],
/// or `null` outside one.
VerificationRelationship? get requiredRelationshipInScope =>
    Zone.current[_requiredRelationshipKey] as VerificationRelationship?;
