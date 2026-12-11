# Crypto-Agile Contact Migration Roadmap

> **Status:** Byte-native API and Contact-side Signature V2 adapter are merged; security-hardening PR #10 passes the Node.js 20/22 CI matrix and production dependency audit; awaiting merge before the first stable npm publish  
> **Last updated:** 2026-12-12  
> **Source of truth:** This document tracks the complete migration of Majik Contact to an algorithm-indexed, versioned contact model. Update it in every follow-up PR; do not let the checklist drift from the implementation.

## 1. Goal

Evolve `@majikah/majik-contact` from its current fixed-field public-key model into a versioned, algorithm-indexed contact model that can represent current and future cryptographic identities without requiring a breaking change every time a key algorithm is added.

The migration must preserve existing contacts and integrations, including legacy serialized data, contact cards, Majik Message identity adapters, and existing public APIs wherever practical.

## 2. Current baseline

The current implementation (package version `0.2.0`) represents public keys with fixed properties:

| Current field | Current meaning | Planned identifier |
| --- | --- | --- |
| `publicKey` / `publicKeyBase64` | X25519 public key | `classic:x25519` |
| `mlKey` | ML-KEM-768 public key | `pq:ml-kem-768` |
| `edPublicKeyBase64` | Ed25519 public key | `classic:ed25519` |
| `mlDsaPublicKeyBase64` | ML-DSA-87 public key | `pq:ml-dsa-87` |

The same fixed-field design is present in the contact data types, serialized JSON, and shareable contact-card representation. The current JSON format has no explicit schema version.

The existing contact-group implementation is a separate concern and should remain behaviorally unchanged unless the migration reveals a concrete compatibility requirement.

## 3. Architectural decisions and invariants

These constraints govern every implementation phase.

### 3.1 No circular package dependency

- [x] `majik-contact` owns its own local key identifier constants and type.
- [x] The identifiers mirror the names and exact string values from the `KeyId` definition in `majik-key` at the time of implementation.
- [x] `majik-contact` does not import `majik-key` at runtime to identify or store a key.
- [x] Do not copy Majik Key's cryptographic implementations, key-generation code, or full algorithm registry into Majik Contact.
- [x] Keep `@majikah/majik-key` as a development-only dependency: the Contact test suite imports it to generate real identities and exercise `MajikKey.toContact()`.
- [x] Confirm that Majik Key already has a runtime dependency on Majik Contact and imports `MajikContact` as both a value and a type. Do not add the reverse runtime dependency.

The dependency direction is intentional:

```text
majik-key  ──runtime dependency──▶  majik-contact
majik-contact  ──development/test only──▶  majik-key
```

A development dependency is not part of Majik Contact's published runtime dependency graph. Keeping it for integration tests does not create the production package cycle we are avoiding.

The local identifier list is a compatibility contract, not a second cryptographic implementation. When Majik Key adds or changes identifiers, review the local list deliberately and update it with a focused test/review.

### 3.2 Known identifiers and forward compatibility

The initial local identifier set should mirror the current namespaced identifier values:

| Identifier name | Serialized value |
| --- | --- |
| `X25519` | `classic:x25519` |
| `ED25519` | `classic:ed25519` |
| `ML_KEM_512` | `pq:ml-kem-512` |
| `ML_KEM_768` | `pq:ml-kem-768` |
| `ML_KEM_1024` | `pq:ml-kem-1024` |
| `HQC_128` | `pq:hqc-128` |
| `HQC_192` | `pq:hqc-192` |
| `HQC_256` | `pq:hqc-256` |
| `ML_DSA_44` | `pq:ml-dsa-44` |
| `ML_DSA_65` | `pq:ml-dsa-65` |
| `ML_DSA_87` | `pq:ml-dsa-87` |
| `SLH_DSA_SHA2_128S` | `pq:slh-dsa-sha2-128s` |
| `SLH_DSA_SHA2_128F` | `pq:slh-dsa-sha2-128f` |
| `SLH_DSA_SHA2_192S` | `pq:slh-dsa-sha2-192s` |
| `SLH_DSA_SHA2_192F` | `pq:slh-dsa-sha2-192f` |
| `SLH_DSA_SHA2_256S` | `pq:slh-dsa-sha2-256s` |
| `SLH_DSA_SHA2_256F` | `pq:slh-dsa-sha2-256f` |
| `SLH_DSA_SHAKE_128S` | `pq:slh-dsa-shake-128s` |
| `SLH_DSA_SHAKE_128F` | `pq:slh-dsa-shake-128f` |
| `SLH_DSA_SHAKE_192S` | `pq:slh-dsa-shake-192s` |
| `SLH_DSA_SHAKE_192F` | `pq:slh-dsa-shake-192f` |
| `SLH_DSA_SHAKE_256S` | `pq:slh-dsa-shake-256s` |
| `SLH_DSA_SHAKE_256F` | `pq:slh-dsa-shake-256f` |
| `FALCON_512` | `pq:falcon-512` |
| `FALCON_1024` | `pq:falcon-1024` |
| `FN_DSA_512` | `pq:fn-dsa-512` |
| `FN_DSA_1024` | `pq:fn-dsa-1024` |
| `LMS` | `pq:lms` |
| `BTC` | `web3:btc` |
| `ETH` | `web3:eth` |
| `SOL` | `web3:sol` |

These values identify the kind of key or identity material; their presence does **not** imply that Majik Contact implements or supports the corresponding cryptographic operation.

- [x] Export the known identifiers as a frozen `ContactKeyId` object with a matching `ContactKeyId` value-union type, following Majik Key's naming convention.
- [x] Accept well-formed namespaced identifier strings beyond the known union so newer identifiers can be represented without a Majik Contact release.
- [x] Preserve unrecognized identifier strings during parsing and re-serialization of supported contact schemas.
- [x] Keep cryptographic support/availability decisions in the library that performs the cryptographic operation (for example, Majik Key or Majik Signature), not in the passive contact model.

The identifier list is a local mirror of names and serialized values only. Contact does not mirror Majik Key's `KEY_ALGORITHMS` metadata or its purpose/status/implementation registry.

### 3.3 Versioning and compatibility

Finalized compatibility policy:

1. The current unversioned fixed-field JSON and contact-card formats are V1 legacy wire formats.
2. V2 uses an explicit `schemaVersion: 2` field and a canonical `keys` array. Each key entry is `{ id, publicKey }`, where `id` is a namespaced identifier string and `publicKey` is the Base64 representation of the public-key bytes.
3. In memory, the canonical `keys` collection stores raw `Uint8Array` values. The V2 wire `keys` array stores Base64 strings. Legacy fields are derived compatibility aliases; they must never be stored as a second mutable copy.
4. `MajikContact.fromJSON()` automatically detects unversioned V1 or explicit V2 input and returns the same version-neutral `MajikContact` runtime model.
5. `MajikContact.toJSON()` and `toContactCard()` emit V2, including the V2 `keys` collection and the existing fixed-field aliases during the compatibility window.
6. V2 key entries are sorted using deterministic, locale-independent identifier ordering before serialization. Duplicate identifiers are rejected. The parser may accept unsorted input and normalizes it on output.
7. Adding a key with an existing identifier replaces that entry; duplicate identifiers in serialized input are invalid. Removing a key removes only that identifier and never changes the contact ID or fingerprint.
8. Known and unknown identifiers are retained as strings. Contact validates the shape of the entry but does not attempt cryptographic support checks, algorithm purpose checks, or algorithm-specific key-size validation.
9. Legacy properties remain available as deprecated adapters backed by the indexed collection. The old constructor/factory overloads remain available as compatibility adapters.
10. Unsupported future schema versions are rejected with a clear typed error. Unknown key identifiers inside a supported V2 schema are preserved.
11. Legacy JSON and card aliases remain dual-written until a separately announced breaking release, after downstream consumers have been audited and migrated.

### Public entry-point decision

`MajikContact` remains the single version-neutral root class. We will not create separate `MajikContactV1` and `MajikContactV2` runtime classes or `/v1` and `/v2` package subpaths. This is a contact data model, not a protocol-handler hierarchy; duplicating runtime classes would fragment instance identity and increase adapter complexity.

The root package will add explicit versioned data types (`SerializedMajikContactV1`, `SerializedMajikContactV2`, `MajikContactCardV1`, and `MajikContactCardV2`) plus an explicit V1-to-V2 migration helper. The existing legacy type names and APIs remain available for source compatibility.

### 3.4 Data safety

- Contact migration must never generate, derive, replace, or reinterpret cryptographic key material.
- Fingerprints and contact IDs must remain unchanged unless a separate, explicitly documented migration proves a change is necessary.
- Public keys remain public data; private keys and secret key material must never be added to the contact model.
- Live Contact instances and `MajikContactDataV2` use raw `Uint8Array` key bytes. Only serialized V1/V2 records, contact cards, explicit `*Base64` accessors, and Signature expected-signer projections use strings.
- Copy caller-provided key-entry arrays and every byte array on input. Return defensive entry, array, and byte copies from getters. A caller must not be able to mutate internal key material through a returned or supplied buffer.
- Validate structural invariants, identifier shape, key value type, duplicate key identifiers, and malformed records. Do not guess algorithm-specific key lengths or reject unknown algorithms.
- Contact does not claim that a key is trusted, usable, or cryptographically valid merely because it is stored in a contact. Those decisions belong to the consuming cryptographic and identity-verification layers.
- Keep contact groups and unrelated metadata behavior stable.

## 4. Finalized V2 contract

This section records the design contract for Phase 2 onward. The first stable `1.0.0` API refinement establishes raw bytes as the runtime representation while preserving the previously finalized Base64 wire format. Implementation details may refine names only when required by TypeScript or repository conventions; changing wire semantics requires updating this document and the compatibility tests in the same PR.

### 4.1 Key identifiers

The root package exports a frozen `ContactKeyId` object and a matching `ContactKeyId` union type. The known entries and string values mirror the complete current Majik Key `KeyId` namespace recorded in Section 3.2.

Public APIs that accept an identifier also accept an open string type so unknown future namespaced values remain representable. A known identifier is not proof that the algorithm is implemented or suitable for a particular operation.

### 4.2 Key entry shape and encoding

Canonical in-memory entry:

```ts
export interface ContactPublicKeyEntry {
  /** Known or future namespaced identifier. */
  id: ContactKeyIdentifier;
  /** Raw public-key bytes stored by a live Contact instance. */
  publicKey: Uint8Array;
}
```

The serialized V2 entry uses the same two fields:

```ts
export interface SerializedContactPublicKeyEntry {
  id: string;
  publicKey: string;
}
```

The live `ContactPublicKeyEntry` uses raw bytes for cryptographic operations and efficient in-memory handling. `SerializedContactPublicKeyEntry` uses Base64 strings for JSON and transport, matching Majik Signature V2's `SignerKeyEntry`. Conversion occurs explicitly at construction/parsing and serialization boundaries.

### 4.3 V2 contact JSON

Canonical V2 wire shape:

```ts
export interface SerializedMajikContactV2<TMeta extends MajikContactMeta = MajikContactMeta> {
  schemaVersion: 2;
  id: string;
  fingerprint: string;
  keys: SerializedContactPublicKeyEntry[];
  meta?: TMeta;
  majikah_registered?: boolean;

  // Deprecated V1 compatibility aliases, dual-written during the migration.
  publicKeyBase64: string;
  mlKey: string;
  edPublicKeyBase64: string;
  mlDsaPublicKeyBase64: string;
}
```

The aliases map as follows:

| Legacy alias | Canonical key identifier |
| --- | --- |
| `publicKeyBase64` | `classic:x25519` |
| `mlKey` | `pq:ml-kem-768` |
| `edPublicKeyBase64` | `classic:ed25519` |
| `mlDsaPublicKeyBase64` | `pq:ml-dsa-87` |

When an algorithm is absent, its legacy alias is serialized as an empty string to preserve the existing class's empty-string defaults. The `keys` array remains authoritative. V2 contact cards follow the same strategy using their existing `publicKey` field name instead of `publicKeyBase64`.

### 4.4 Construction and public API

- Add `MajikContactDataV2` with `id`, `fingerprint`, `keys`, optional metadata, and optional registration state.
- The constructor accepts both the new V2 data object and the existing legacy `MajikContactData` object.
- Add an object-based `MajikContact.create(data)` overload. Keep the existing positional `create(id, publicKey, mlKey, fingerprint, meta, edPublicKeyBase64, mlDsaPublicKeyBase64)` as deprecated.
- Add byte-native `getPublicKey(id)` and `getPublicKeys()` returning defensive `Uint8Array` copies, plus `hasPublicKey(id)`, `setPublicKey(id, bytes)`, and `removePublicKey(id)`.
- Add explicit `getPublicKeyBase64(id)`, `getPublicKeysBase64()`, and `setPublicKeyBase64(id, base64)` methods for string-encoding boundaries.
- `setPublicKey` is an upsert and copies its input bytes; `removePublicKey` reports whether an entry was removed.
- Keep `getPublicKeyBytes()` as a deprecated compatibility alias for `getPublicKey()`.
- Keep `publicKey`, `mlKey`, `edPublicKeyBase64`, and `mlDsaPublicKeyBase64` as deprecated accessors backed by the canonical indexed entries.
- Preserve `getAddress()` as the X25519 Base64 convenience accessor. It must fail clearly when a contact has no X25519 entry; it must not silently substitute another algorithm or alter the fingerprint.
- Preserve current identity IDs, fingerprints, metadata, registration-state semantics, and fluent metadata/status methods.

### 4.5 Detection, migration, and serialization behavior

- No `schemaVersion` plus the legacy fixed fields means V1.
- `schemaVersion: 2` means V2.
- Any other explicit schema version is rejected; it is never guessed or downgraded.
- V1 parsing validates the fixed-field Base64 strings, decodes the keys into byte arrays, and preserves their underlying key bytes, identity fields, metadata, and registration state.
- `fromJSON()` normalizes V1 and V2 into the same in-memory collection.
- `toJSON()` always emits V2. Reading a V1 record and saving it again therefore upgrades it automatically.
- Export an explicit V1-to-V2 conversion helper for migrations that need to transform stored data without constructing application state.
- Unknown identifiers in V2 are preserved exactly as supplied. Contact does not attempt to decode or size-check unknown algorithm material.

### 4.6 Majik Key and Majik Signature integration boundary

Majik Key currently depends on Majik Contact at runtime. Its `toContact()` passes the existing `MajikContactData` object, including X25519 raw bytes and the Base64 ML-KEM/Ed25519/ML-DSA fields. The new constructor must retain this input path so Majik Key can adopt V2 incrementally without a reverse dependency.

Majik Contact keeps Majik Key only as a development dependency for real integration fixtures. Contact must not import Majik Key types or runtime code.

Majik Signature V2 already uses algorithm-indexed `SignerKeyEntry` records (`id` plus Base64 `publicKey`) and `ExpectedSignerV2` (`signerId` plus the key set). Its signing operations use Majik Key; Contact does not need to be imported by Majik Signature. The Phase 5 integration should use a structural adapter or caller-side mapping, keeping Contact independent and avoiding a second package cycle. A stored contact is not automatically a trusted signer; applications must establish the trust source for its fingerprint and keys.

### 4.7 Legacy V1 capture and known audit observations

- The legacy JSON serializer emits `id`, `fingerprint`, `meta`, `publicKeyBase64`, `majikah_registered`, `mlKey`, `edPublicKeyBase64`, and `mlDsaPublicKeyBase64`.
- The legacy contact-card serializer emits `id`, `label`, `publicKey`, `fingerprint`, `mlKey`, `edPublicKeyBase64`, and `mlDsaPublicKeyBase64`.
- `MajikMessageIdentityJSON` is a separate adapter format with `public_key` and `ml_key`; its current import maps its `id` to both Contact `id` and `fingerprint`, and marks the identity as registered. Preserve this behavior unless a separate Message contract migration is approved.
- Existing `assertPublicKey` accepts an object with `type: "public"`, although `getAddress()` and serializers subsequently require `raw` bytes. The migration must resolve this inconsistent acceptance rather than reproduce a representation that cannot be serialized.
- Existing Base64 conversion reads `raw.buffer` directly; the new implementation must respect the actual view's `byteOffset` and `byteLength` when accepting typed-array views.
- Existing tests assert current empty-string defaults for optional signing-key aliases and verify the real Majik Key `toContact()` interoperability path. Preserve those behaviors through explicit compatibility tests.

## 5. Phased migration plan

Status legend: `[ ]` pending · `[x]` completed · `[~]` in progress · `[-]` intentionally excluded

### Phase 0 — Architecture baseline

- [x] Establish the goal: versioned, algorithm-indexed contacts.
- [x] Decide against a Majik Key runtime dependency and circular package coupling.
- [x] Decide that key identifiers are mirrored locally as namespaced string values.
- [x] Establish that unknown identifiers must survive parsing/serialization where the schema version is supported.
- [x] Establish legacy parsing, compatibility adapters, and staged deprecation as migration requirements.
- [x] Create this roadmap as the persistent migration checklist.

### Phase 1 — Audit and finalize the contract

- [x] Audit the existing constructor, positional factory, public properties, metadata/status methods, address/display-name helpers, JSON serializer/parser, contact-card serializer, and Majik Message identity adapter.
- [x] Document the exact legacy JSON and contact-card field names and their key mappings. Immutable V1 fixture files are scheduled for the test phase.
- [x] Confirm the complete local `ContactKeyId` namespace against Majik Key's current `key-id.ts`.
- [x] Finalize the serialized key-entry shape as `{ id: string; publicKey: string }` with Base64 values and an open identifier namespace; refine the live in-memory entry to raw `Uint8Array` before the first stable package publish.
- [x] Finalize `schemaVersion: 2`, deterministic identifier ordering, duplicate rejection, replacement semantics, structural validation, and unknown-identifier preservation.
- [x] Decide the V1/V2 public API layout: one version-neutral `MajikContact` root class with explicit V1/V2 wire types and migration helpers; no duplicate versioned runtime classes or package subpaths.
- [x] Confirm that V2 output dual-writes the existing aliases during the compatibility window and legacy class properties remain deprecated adapters.
- [x] Confirm that `@majikah/majik-key` remains development-only in Contact because its tests use real `MajikKey.toContact()` fixtures; Majik Key remains the sole runtime-dependent direction.
- [x] Record the finalized contract in this roadmap before implementing the new model.

### Phase 2 — Local identifiers and key collection

- [x] Add the local frozen `ContactKeyId` object and associated value-union type, mirroring the full current Majik Key namespace.
- [x] Add an open, namespaced identifier validation path so future unknown IDs can be represented.
- [x] Add the canonical algorithm-indexed raw-byte public-key collection as the contact's single in-memory source of truth; Base64 is reserved for serialization and explicit encoded helpers.
- [x] Add byte-native APIs to retrieve one key, list keys, test for a key, set/replace a key, and remove a key, plus explicitly named Base64 boundary helpers.
- [x] Implement deterministic identifier ordering, duplicate-ID rejection during indexed construction, and upsert behavior for `setPublicKey`.
- [x] Ensure callers cannot mutate internal key material through supplied or returned byte arrays.
- [x] Map the four existing fixed keys into their canonical identifiers while retaining the legacy constructor and positional factory.

Implementation details:
- The new object-based `MajikContact.create(data)` factory and constructor accept `MajikContactDataV2`.
- `MajikContactDataV2` and the byte-native key-management APIs require non-empty `Uint8Array` values. Legacy fixed-field constructor inputs remain Base64 strings for ML-KEM/Ed25519/ML-DSA and raw X25519 bytes; all are normalized into the same byte-native map.
- `getPublicKey()` and `getPublicKeys()` return defensive raw-byte copies. The legacy X25519 getter returns a defensive `{ raw: Uint8Array }` copy. Legacy ML-KEM, Ed25519, and ML-DSA properties remain Base64 string projections.
- X25519 raw input is copied using the provided view's byte offset and length; a type-only CryptoKey marker and empty raw buffer are rejected because they cannot be serialized as portable public-key bytes.
- Removing X25519 leaves the contact's identity ID and fingerprint unchanged; address/card operations report the missing X25519 key rather than substituting another algorithm.

### Phase 3 — V2 schema, parser, and migration

- [x] Introduce explicit V2 contact and contact-card types while retaining the legacy type names as V1 source-compatible aliases.
- [x] Implement V1 and V2 normalization adapters with one normalized in-memory `MajikContact` representation.
- [x] Automatically detect legacy unversioned V1 versus explicit `schemaVersion: 2` input.
- [x] Implement explicit V1-to-V2 contact and card migration helpers without changing IDs, fingerprints, metadata, registration state, labels, or encoded key strings.
- [x] Serialize new contacts and cards using canonical V2 schemas and dual-write all four legacy fixed-field aliases.
- [x] Preserve unknown key identifier strings during V2 contact and card round trips.
- [x] Reject unsupported schema versions, duplicate identifiers, malformed Base64 entries, invalid records, and conflicting compatibility aliases with actionable `MajikContactError` messages.
- [x] Ensure normalization is deterministic and idempotent for valid V2 contact and card records.

Implementation details:
- Added `SerializedMajikContactV1`, `SerializedMajikContactV2`, `MajikContactCardV1`, `MajikContactCardV2`, and `SerializedContactPublicKeyEntry`. The existing `SerializedMajikContact` and `MajikContactCard` names remain aliases for their V1 shapes.
- `MajikContact.fromJSON()` detects unversioned V1 versus explicit V2 and always constructs the same version-neutral model. `toJSON()` now emits V2.
- Added `migrateMajikContactV1ToV2()`, `normalizeSerializedMajikContact()`, `migrateMajikContactCardV1ToV2()`, and `normalizeMajikContactCard()`; each returns detached data and sorts keys using locale-independent identifier ordering.
- Canonical V2 keys are authoritative. Every legacy alias must exactly match the corresponding key value, or be an empty string when that algorithm is absent. Conflicts are rejected rather than silently reconciled.
- Standalone V1-to-V2 migration helpers preserve valid encoded strings exactly. `fromJSON()` decodes canonical Base64 into the byte-native runtime map; non-canonical key strings are rejected.
- Contacts without X25519 can be serialized as V2; their legacy X25519 aliases are empty. `getAddress()` remains the explicit X25519 convenience method and still fails when that key is absent.
- Added focused migration, parser, dual-write, future-version, alias-conflict, unknown-key, deterministic-ordering, and no-X25519 serialization tests. Existing serializer tests now assert the V2 wire format.

### Phase 4 — Backward-compatible API and adapters

- [x] Preserve the legacy constructor and positional factory alongside the object-based V2 constructor/factory; document the preferred V2 path and legacy requirements.
- [x] Keep `publicKey`, `mlKey`, `edPublicKeyBase64`, and `mlDsaPublicKeyBase64` as deprecated accessors backed by the canonical collection.
- [x] Preserve `getAddress()`, `toJSON()`, `fromJSON()`, and `toContactCard()` as compatible APIs while making their V2 behavior explicit.
- [x] Keep old fixed-field V1 records readable and verify the old factory/accessor path in regression tests.
- [x] Dual-write the approved legacy aliases during the compatibility window and reject inconsistent aliases on V2 input.
- [x] Preserve `MajikMessageIdentityJSON` conversion and document its field mapping and intentionally omitted data.
- [x] Confirm `MajikContactGroup` APIs and serialization remain unchanged.

Implementation details:
- Reworked the README around V2-first construction, algorithm-indexed key management, V1/V2 serialization, legacy API support, and contact groups. Removed the duplicate outdated constructor example and corrected the old implication that a live WebCrypto `CryptoKey` is accepted by the legacy X25519 adapter.
- Added `MIGRATION_GUIDE.md` with V1-to-V2 field mapping, construction updates, deprecated accessor replacements, JSON/card migration helper examples, alias semantics, Majik Message projection limits, and rollout guidance.
- Updated class JSDoc with current V2 signatures and explicit compatibility behavior, including the requirement for raw X25519 bytes on the legacy path and the behavior when X25519 is absent.
- Added regression coverage confirming the old positional factory still maps to canonical keys and that V2 serialization continues dual-writing the old aliases.
- Expanded the Majik Message adapter test to assert the exact imported key identifiers and confirm `user_id`, `phash`, and signing keys are not silently inferred.
- Updated `migrateMajikContactV1ToV2()` and V2 normalization to return a separate top-level metadata object; added a test that modifying the normalized metadata container does not mutate the input record.
- The contact-group implementation is unchanged; the existing full group regression suite remains part of CI.

### Phase 5 — Ecosystem integration

- [x] Provide a structural/caller-side adapter from Contact's Base64 key entries to Majik Signature V2 `ExpectedSignerV2` without importing Majik Contact into Majik Signature.
- [x] Verify hybrid Ed25519 + ML-DSA-87 identities map correctly and exclude X25519/ML-KEM unless explicitly selected.
- [x] Verify future signature algorithms can be represented by the adapter without changing the Contact schema.
- [x] Audit Majik Key, Majik Signature, Majik Message, Majik Envelope, and Majik File consumers of contact JSON, contact cards, and legacy properties.
- [ ] Update downstream adapters/usages to prefer algorithm-indexed APIs after the new Contact API is published and available to dependent package builds.
- [x] Confirm the intended dependency direction remains acyclic: Majik Key -> Contact; Majik Signature -> Majik Key; Contact does not depend on either package at runtime.

Initial integration implementation:
- Added `ContactExpectedSignerV2<TKeyId>` as a structural type and `MajikContact.toExpectedSignerV2(algorithms)`. It accepts caller-selected algorithm IDs and returns `{ signerId, keys: [{ id, publicKey }] }`, structurally matching Majik Signature's V2 expected-signer contract.
- The adapter is deliberately policy-driven: it never assumes that all Contact keys are signature keys. The caller explicitly selects the signature algorithms, and the adapter rejects empty or duplicate selections, absent keys, malformed identifiers, and non-canonical Base64.
- Regression coverage verifies the hybrid Ed25519 + ML-DSA-87 mapping, excludes X25519 and ML-KEM when not requested, accepts a future signature ID, and rejects malformed selections.
- The README now documents the adapter and emphasizes that a Contact is not itself a trust authority; callers must resolve the contact through an authenticated source and choose the verification policy.
- PR #6 CI passed on Node.js 20 and 22: typecheck, lint, build, and all 344 tests per runtime. Both Socket Security checks passed.
- No Majik Signature import, Majik Key import, or runtime dependency has been added to Contact.

Downstream audit and sequencing:
- Majik Key's default `toContact()` currently exports only the legacy fixed fields. Its V2 adapter work is staged separately, but cannot build against the currently published Contact `0.2.0` package until the new Contact API has been released.
- Majik Message's directory hydration and manager hydration currently reconstruct contacts through the positional V1 factory; those paths would discard unknown V2 identifiers. Its contact-card export/import paths also only construct the legacy card shape.
- Majik Message currently creates V1 `ExpectedSigner` objects for external contacts. Its file-verification dependency in Majik File currently accepts V1 signer keys only, so the downstream change requires V2 verification input support there before Message can pass `ExpectedSignerV2` through.
- Majik File currently declares `@majikah/majik-signature ^1.4.0` and its source uses legacy deserialize/verify helpers. The current Signature 2.x facade uses explicit version dispatch and the `fromJSON()` parser; the File migration must deliberately upgrade its Signature dependency and preserve V1 verification while adding V2 signer support.
- Majik Envelope still reads the deprecated `contact.mlKey` accessor and should move to `getPublicKey(ContactKeyId.ML_KEM_768)` when its Contact dependency is upgraded.
- Dependent packages currently resolve the published Contact `0.2.0` package. They cannot compile against the new `MajikContactDataV2`, `ContactExpectedSignerV2`, or indexed Contact runtime methods until a Contact version containing those exports is published.
- These downstream changes are deliberately sequenced after the Contact V2 API is published; do not point production package dependencies at an unpublished branch or introduce a runtime package cycle.

### Phase 6 — Tests, documentation, and release readiness

- [ ] Add unit tests for every known identifier and local identifier parity.
- [ ] Add tests for unknown identifier preservation and round trips.
- [ ] Add tests for add/get/list/has/replace/remove key operations and defensive collection copies.
- [ ] Add tests for malformed entries, duplicate IDs, unknown-ID preservation, and byte-helper defensive copies.
- [ ] Add frozen legacy V1 JSON and contact-card fixtures and prove they deserialize without data loss.
- [ ] Add tests confirming canonical ordering, V1-to-V2 migration, and compatibility alias dual-writing.
- [ ] Add V2 serialization/deserialization and deterministic-output tests.
- [ ] Add migration idempotence and key-byte/fingerprint/metadata preservation tests.
- [ ] Add legacy accessor and compatibility alias tests.
- [ ] Add contact-card and Majik Message identity adapter tests.
- [ ] Add regression tests confirming contact-group behavior is unchanged.
- [ ] Update README usage examples, migration guide, API reference/JSDoc, and package exports.
- [ ] Run the full test suite, typecheck, and build on the supported Node matrix.
- [ ] Review package contents and generated declaration files before publishing.

### Phase 7 — Deprecation, rollout, and release

- [x] Publish the migration/release notes and V1-to-V2 usage guide (`README.md`, `MIGRATION_GUIDE.md`, and `CHANGELOG.md`).
- [ ] Confirm downstream consumers have an upgrade path before removing any aliases.
- [x] Choose `1.0.0` as the first stable major release, establishing the algorithm-indexed/V2 API and serialization contract as the stable package baseline. V1 parsing, legacy accessors, and dual-written aliases remain available for the documented compatibility window.
- [x] Align `package.json` and both root version declarations in `package-lock.json` to `1.0.0`.
- [ ] Publish and verify the package artifact and its exported entry points.
- [ ] Create/push the `v1.0.0` tag after the release-preparation PR is merged; `.github/workflows/publish.yml` runs CI and publishes to npm from that tag.
- [ ] Verify the npm artifact, installed declarations, and V2 entry points after publication.
- [ ] Track adoption and remaining deprecated API usage.
- [ ] Schedule removal of legacy aliases only for a clearly announced breaking release.
- [ ] Mark this roadmap complete only when the published release and downstream migration criteria are satisfied.

### Phase 8 — Pre-release security hardening

- [x] Publish a single source of truth for bounded input limits in `SECURITY_LIMITS`.
- [x] Bound contact IDs, fingerprints, public-key count, per-key bytes, and aggregate key bytes; reject oversized Base64 before decoding.
- [x] Validate untrusted records and key arrays as plain data objects/dense arrays; reject accessors, sparse arrays, duplicate IDs, and invalid schema aliases.
- [x] Deep-copy and bound metadata; reject cycles, accessors, unsupported values, excessive depth/size, and prototype-pollution property names.
- [x] Bound contact-group IDs, names, descriptions, membership arrays, set-operation inputs, and aggregate group membership.
- [x] Bound photo payloads, restrict accepted photo MIME types to raster formats, respect typed-array view bounds, and remove implicit HTTP(S) fetching.
- [x] Prevent stale asynchronous photo normalization from overwriting newer state or a subsequent `clearPhoto()`.
- [x] Revalidate mutable contact/group metadata and photo payloads before serialization.
- [x] Add adversarial regression coverage for oversized values, hostile accessors, sparse arrays, prototype pollution, cycles, invalid photos, state races, and atomic group operations.
- [x] Document the trust boundary, enforced limits, and remaining application responsibilities in `SECURITY.md`.
- [x] Verify the complete Node.js 20/22 CI matrix and security checks on the validated PR head: type-check, lint, production npm audit, all tests, build, and Socket checks.

Implementation notes:
- Security limits are structural/resource guards, not cryptographic key-size validation. Contact remains algorithm-agnostic.
- Automatic photo URL fetching is removed. Consumers that need remote photos must retrieve them through an application-controlled egress policy and pass bounded bytes or a Blob.
- JavaScript does not provide deterministic zeroization or global memory-leak prevention. Contact stores public keys only; the controls bound inputs and reduce accidental aliasing and memory/CPU amplification.
- Contact cannot establish identity trust or protect unsafe output rendering. Applications must authenticate contact sources and contextually escape metadata when displaying or using it in commands/queries.

## 6. Acceptance criteria

The migration is complete when all of the following are true:

- A contact can hold multiple public keys identified by stable namespaced identifiers, without hardcoded per-algorithm class fields being the source of truth.
- Majik Contact does not require Majik Key as a runtime dependency and cannot form a circular dependency with it.
- Existing unversioned contacts still deserialize and retain their identity, keys, and metadata.
- New data uses an explicit schema version and an algorithm-indexed key collection.
- Unknown algorithm identifiers survive supported-version parse/serialize cycles.
- Legacy public APIs remain available as deprecated adapters throughout the compatibility window.
- Majik Signature and relevant downstream consumers can select the correct public key by identifier.
- Automated tests, type checking, build, documentation, and package export checks pass.

## 7. Out of scope

- Implementing key generation, signing, verification, KEM, key agreement, or wallet derivation in Majik Contact.
- Replacing or deriving contact fingerprints as part of schema migration.
- Storing private keys or encrypted secret keys in contact records.
- Copying Majik Key's algorithm registry metadata or cryptographic implementation.
- Unrelated refactors of contact groups or metadata behavior.

## 8. Progress update protocol

For every implementation PR:

1. Update the relevant checkboxes in this document in the same PR as the completed work.
2. Mark a task `[x]` only when its implementation and required tests are present; use `[~]` for partially completed work.
3. Add newly discovered tasks to the appropriate phase instead of keeping them only in PR comments.
4. Record important design changes under the relevant section and update the date at the top.
5. Keep the PR description checklist synchronized with this document.
6. Do not mark an entire phase complete while required tests, docs, or downstream checks remain outstanding.

---

**Current progress:** Contact V2, byte-native runtime key storage, and the Contact-side Phase 5 Signature V2 adapter are merged. Security PR #10 passes on Node.js 20 and 22: type-check, lint, production dependency audit (0 vulnerabilities), 368 tests per runtime, build, and Socket Project Report. The install step still reports one high-severity advisory in the development/test dependency tree; the production-only audit is clean. The source tree targets the first stable `1.0.0` release, while the published npm package remains `0.2.0`. Downstream package integrations remain gated on publishing `v1.0.0`.
