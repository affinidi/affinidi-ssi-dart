import 'package:ssi/ssi.dart';
import 'package:test/test.dart';

void main() {
  group('DidManager concurrent changes to the same entry', () {
    late InMemoryDidStore store;
    late DidPeerManager manager;
    late String vmId;

    setUp(() async {
      store = InMemoryDidStore();
      final wallet = PersistentWallet(InMemoryKeyStore());
      manager = DidPeerManager(store: store, wallet: wallet);
      await manager.init();
      final key = await wallet.generateKey(keyType: KeyType.ed25519);
      final result = await manager.addVerificationMethod(
        key.id,
        relationships: {},
      );
      vmId = result.verificationMethodId;
    });

    final relationships =
        <
          String,
          (
            Future<void> Function(DidManager, String),
            Future<void> Function(DidManager, String),
            Iterable<String> Function(DidManager),
            Future<List<String>> Function(DidStore),
          )
        >{
          'authentication': (
            (manager, id) => manager.addAuthentication(id),
            (manager, id) => manager.removeAuthentication(id),
            (manager) => manager.authentication,
            (store) => store.authentication,
          ),
          'keyAgreement': (
            (manager, id) => manager.addKeyAgreement(id),
            (manager, id) => manager.removeKeyAgreement(id),
            (manager) => manager.keyAgreement,
            (store) => store.keyAgreement,
          ),
          'capabilityInvocation': (
            (manager, id) => manager.addCapabilityInvocation(id),
            (manager, id) => manager.removeCapabilityInvocation(id),
            (manager) => manager.capabilityInvocation,
            (store) => store.capabilityInvocation,
          ),
          'capabilityDelegation': (
            (manager, id) => manager.addCapabilityDelegation(id),
            (manager, id) => manager.removeCapabilityDelegation(id),
            (manager) => manager.capabilityDelegation,
            (store) => store.capabilityDelegation,
          ),
          'assertionMethod': (
            (manager, id) => manager.addAssertionMethod(id),
            (manager, id) => manager.removeAssertionMethod(id),
            (manager) => manager.assertionMethod,
            (store) => store.assertionMethod,
          ),
        };

    for (final MapEntry(key: name, value: (add, remove, read, readStore))
        in relationships.entries) {
      test('$name is cached once', () async {
        await Future.wait([add(manager, vmId), add(manager, vmId)]);

        expect(read(manager).where((id) => id == vmId), hasLength(1));
      });

      test('$name add and remove started together end removed', () async {
        await Future.wait([add(manager, vmId), remove(manager, vmId)]);

        expect(read(manager), isNot(contains(vmId)));
        expect(await readStore(store), isNot(contains(vmId)));
      });
    }

    test('a service endpoint is cached once', () async {
      final endpoint = ServiceEndpoint(
        id: '#service-1',
        type: const StringServiceType('DIDCommMessaging'),
        serviceEndpoint: const StringEndpoint('https://example.com/endpoint'),
      );

      // The duplicate check runs inside the queue, so the second call sees
      // the first one's endpoint and is refused.
      final first = manager.addServiceEndpoint(endpoint);
      final second = manager.addServiceEndpoint(endpoint);

      await expectLater(first, completes);
      await expectLater(
        second,
        throwsA(
          isA<SsiException>().having(
            (e) => e.message,
            'message',
            contains('already exists'),
          ),
        ),
      );
      expect(manager.service.where((se) => se.id == endpoint.id), hasLength(1));
    });
  });

  group('DidManager concurrent verification method additions', () {
    test('did:peer gives each method its own id', () async {
      final store = InMemoryDidStore();
      final wallet = PersistentWallet(InMemoryKeyStore());
      final manager = DidPeerManager(store: store, wallet: wallet);
      await manager.init();
      final first = await wallet.generateKey(keyType: KeyType.ed25519);
      final second = await wallet.generateKey(keyType: KeyType.ed25519);

      final results = await Future.wait([
        manager.addVerificationMethod(first.id, relationships: {}),
        manager.addVerificationMethod(second.id, relationships: {}),
      ]);

      final ids = results.map((result) => result.verificationMethodId);
      expect(ids.toSet(), hasLength(2));
      expect(await store.verificationMethodIds, hasLength(2));
      expect(
        await manager.getWalletKeyId(results[0].verificationMethodId),
        first.id,
      );
      expect(
        await manager.getWalletKeyId(results[1].verificationMethodId),
        second.id,
      );
    });

    test('did:peer:0 accepts only the first of two wallet keys', () async {
      final store = InMemoryDidStore();
      final wallet = PersistentWallet(InMemoryKeyStore());
      final manager = DidPeerManager(
        store: store,
        wallet: wallet,
        preferredNumalgo: DidPeerType.peer0,
      );
      await manager.init();
      final first = await wallet.generateKey(keyType: KeyType.ed25519);
      final second = await wallet.generateKey(keyType: KeyType.ed25519);

      final firstAdd = manager.addVerificationMethod(first.id);
      final secondAdd = manager.addVerificationMethod(second.id);

      await expectLater(firstAdd, completes);
      await expectLater(
        secondAdd,
        throwsA(
          isA<SsiException>().having(
            (e) => e.code,
            'code',
            SsiExceptionType.tooManyVerificationMethods.code,
          ),
        ),
      );
    });

    test('did:key accepts only the first of two keys', () async {
      final store = InMemoryDidStore();
      final wallet = PersistentWallet(InMemoryKeyStore());
      final manager = DidKeyManager(store: store, wallet: wallet);
      await manager.init();
      final first = await wallet.generateKey(keyType: KeyType.ed25519);
      final second = await wallet.generateKey(keyType: KeyType.ed25519);

      final firstAdd = manager.addVerificationMethod(first.id);
      final secondAdd = manager.addVerificationMethod(second.id);

      await expectLater(firstAdd, completes);
      await expectLater(
        secondAdd,
        throwsA(
          isA<SsiException>().having(
            (e) => e.code,
            'code',
            SsiExceptionType.tooManyVerificationMethods.code,
          ),
        ),
      );
    });

    test('clearAll started after an addition leaves nothing cached', () async {
      final store = InMemoryDidStore();
      final wallet = PersistentWallet(InMemoryKeyStore());
      final manager = DidPeerManager(store: store, wallet: wallet);
      await manager.init();
      final key = await wallet.generateKey(keyType: KeyType.ed25519);

      final added = manager.addVerificationMethod(key.id);
      await manager.clearAll();
      final result = await added;

      expect(await store.verificationMethodIds, isEmpty);
      expect(manager.authentication, isEmpty);
      expect(await manager.getWalletKeyId(result.verificationMethodId), isNull);
    });
  });
}
