import 'package:ssi/ssi.dart';
import 'package:test/test.dart';

/// A store whose writes fail while [failWrites] is set.
class _FlakyDidStore extends InMemoryDidStore {
  bool failWrites = false;

  void _maybeFail() {
    if (failWrites) throw StateError('store unavailable');
  }

  @override
  Future<void> addAssertionMethod(String verificationMethodId) async {
    _maybeFail();
    await super.addAssertionMethod(verificationMethodId);
  }

  @override
  Future<void> removeAuthentication(String verificationMethodId) async {
    _maybeFail();
    await super.removeAuthentication(verificationMethodId);
  }

  @override
  Future<void> addServiceEndpoint(ServiceEndpoint endpoint) async {
    _maybeFail();
    await super.addServiceEndpoint(endpoint);
  }
}

void main() {
  group('DidManager when the store write fails', () {
    late _FlakyDidStore store;
    late DidPeerManager manager;
    late String vmId;

    setUp(() async {
      store = _FlakyDidStore();
      final wallet = PersistentWallet(InMemoryKeyStore());
      manager = DidPeerManager(store: store, wallet: wallet);
      await manager.init();
      final key = await wallet.generateKey(keyType: KeyType.ed25519);
      final result = await manager.addVerificationMethod(
        key.id,
        relationships: {VerificationRelationship.authentication},
      );
      vmId = result.verificationMethodId;
      store.failWrites = true;
    });

    test('a failed add leaves the cached relationship unchanged', () async {
      await expectLater(manager.addAssertionMethod(vmId), throwsStateError);

      expect(manager.assertionMethod, isNot(contains(vmId)));
      expect(await store.assertionMethod, isNot(contains(vmId)));
    });

    test('a failed remove leaves the cached relationship unchanged', () async {
      await expectLater(manager.removeAuthentication(vmId), throwsStateError);

      expect(manager.authentication, contains(vmId));
      expect(await store.authentication, contains(vmId));
    });

    test('a failed service endpoint add leaves the cache unchanged', () async {
      final endpoint = ServiceEndpoint(
        id: '#service-1',
        type: const StringServiceType('DIDCommMessaging'),
        serviceEndpoint: const StringEndpoint('https://example.com/endpoint'),
      );

      await expectLater(manager.addServiceEndpoint(endpoint), throwsStateError);

      expect(manager.service, isEmpty);
    });
  });
}
