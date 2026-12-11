# Changelog

All notable changes to Majik Contact are documented here. Version 1.0.0 is the first stable major release of the package and establishes the algorithm-indexed V2 contact model as the stable API and serialization contract.

## [1.0.0] - 2026-12-12

### Added

- Algorithm-indexed public-key storage using namespaced key identifiers and canonical `{ id, publicKey }` entries.
- Extensible identifier handling so unknown, well-formed future key identifiers survive V2 parsing and serialization.
- Versioned V2 contact and contact-card schemas with `schemaVersion: 2`.
- V1 normalization and migration helpers for legacy serialized contacts and contact cards.
- Byte-native indexed key-management APIs: `getPublicKey()` / `getPublicKeys()` return defensive `Uint8Array` values; explicit Base64 helpers handle serialized-string interop.
- Structural `Majik Signature V2` expected-signer projection through `toExpectedSignerV2()`, with caller-selected algorithms and no runtime dependency on Majik Key or Majik Signature.
- Defensive-copy behavior and deterministic key ordering for normalized data and exposed key collections.

### Compatibility

- Legacy unversioned V1 contact JSON and V1 contact cards remain readable.
- The legacy constructor, positional factory, and fixed-field accessors remain available as compatibility adapters.
- V2 serialization dual-writes the approved legacy fixed-field aliases during the compatibility window.
- Existing contact-group behavior and the Majik Message identity projection remain compatible.
- Contacts remain passive identity data: this package does not generate keys, perform cryptographic operations, or establish signer trust.

### Migration

- New integrations should construct contacts with raw-byte algorithm-indexed V2 data and use `getPublicKey()` / `getPublicKeys()` for in-memory cryptographic use; use `getPublicKeyBase64()` / `getPublicKeysBase64()` only when a string representation is required.
- Applications consuming serialized contacts should recognize `schemaVersion: 2` and read the canonical `keys` array; the fixed-field aliases are transitional compatibility fields.
- See [MIGRATION_GUIDE.md](./MIGRATION_GUIDE.md) for V1-to-V2 examples and rollout guidance.

> Release note: this is Majik Contact's first stable major release. The published artifact is produced when the `v1.0.0` tag triggers the repository's CI-gated npm publish workflow.
