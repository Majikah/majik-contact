# Crypto-Agile Contact Migration Roadmap

> **Status:** Planning baseline  
> **Last updated:** 2026-12-11  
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
- [ ] Audit the existing `@majikah/majik-key` development dependency and remove it if no remaining test/build tooling requires it. Do not promote it to a runtime dependency for this migration.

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

- [ ] During implementation, decide whether the public API exports this as a frozen `ContactKeyId` object plus a `ContactKeyId` union type, following the existing Majik Key naming convention.
- [ ] Preserve unrecognized identifier strings when parsing and re-serializing a supported contact schema. Do not silently discard an unknown key or reject an otherwise valid contact solely because a newer algorithm identifier is not known to this package.
- [ ] Keep cryptographic support/availability decisions in the library that performs the cryptographic operation (for example, Majik Key or Majik Signature), not in the passive contact model.

### 3.3 Versioning and compatibility

Proposed compatibility policy:

1. Treat the current unversioned fixed-field format as legacy V1.
2. Introduce a versioned V2 format with a canonical algorithm-indexed `keys` collection.
3. Make deserialization automatically detect and parse both legacy V1 and explicit V2.
4. Normalize successfully parsed legacy records into the new in-memory model without changing key bytes, contact IDs, fingerprints, timestamps, or metadata.
5. Make new serialization explicitly versioned.
6. During the compatibility window, dual-write the canonical V2 `keys` representation and the legacy fixed-field aliases where needed by existing consumers. The aliases are compatibility output only; the indexed key collection is the single source of truth.
7. Keep legacy public properties and methods as deprecated adapters that resolve to the canonical key entries. Do not maintain duplicate mutable key state.
8. Reject unsupported future schema versions with a clear, typed error; preserve unknown algorithm identifiers inside supported schema versions.
9. Remove legacy serialization aliases and deprecated APIs only in a separately announced breaking release after downstream migration has been assessed.

The exact public entry-point strategy (root export versus explicit `/v1` and `/v2` subpaths) must be finalized before implementation. The intended direction is a clear latest-version root API plus explicit version-specific types/adapters where they provide real interoperability value, without unnecessary duplicate class implementations.

### 3.4 Data safety

- Contact migration must never generate, derive, replace, or reinterpret cryptographic key material.
- Fingerprints and contact IDs must remain unchanged unless a separate, explicitly documented migration proves a change is necessary.
- Public keys remain public data; private keys and secret key material must never be added to the contact model.
- In-memory byte arrays returned to callers should not allow accidental mutation of the contact's internal key state.
- Validate structural invariants, encoding, duplicate key identifiers, and empty/malformed key entries. Avoid guessing key lengths for unknown algorithms.
- Keep contact groups and unrelated metadata behavior stable.

## 4. Target model (design direction)

The target model is an ordered or deterministically serialized collection of algorithm-indexed public keys.

Illustrative in-memory shape:

```ts
export interface ContactPublicKey {
  /** Namespaced algorithm/identity identifier. Unknown future identifiers remain representable. */
  id: string;
  /** Raw public-key material. */
  publicKey: Uint8Array;
}
```

Illustrative V2 JSON shape:

```ts
{
  schemaVersion: 2,
  id: "contact-id",
  fingerprint: "existing-fingerprint",
  keys: [
    { id: "classic:x25519", publicKey: "base64..." },
    { id: "pq:ml-kem-768", publicKey: "base64..." },
    { id: "classic:ed25519", publicKey: "base64..." },
    { id: "pq:ml-dsa-87", publicKey: "base64..." }
  ],
  meta: {},
  majikah_registered: true
}
```

This is a design sketch, not a final public type contract. Phase 1 must finalize field names, encoding rules, ordering guarantees, optional-key semantics, and compatibility alias behavior before the V2 implementation begins.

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

- [ ] Audit every current public constructor, factory, getter/property, serializer, parser, contact-card adapter, and identity adapter.
- [ ] Capture real legacy V1 JSON and contact-card fixtures from the current implementation.
- [ ] Confirm the complete local `ContactKeyId` identifier list against the Majik Key source of truth.
- [ ] Finalize the public key-entry in-memory type and JSON type, including byte ownership and cloning rules.
- [ ] Finalize V2 schema versioning, key ordering, encoding, optional-key behavior, and duplicate-ID policy.
- [ ] Decide the exact V1/V2 module and package export layout.
- [ ] Confirm the compatibility period and which old fields are dual-written in V2 output.
- [ ] Review the current Majik Key development dependency and test setup; retain only what tooling genuinely needs.
- [ ] Record the finalized decisions in this file before implementing the new model.

### Phase 2 — Local identifiers and key collection

- [ ] Add the local frozen `ContactKeyId` object and associated type.
- [ ] Add an open identifier type/validation path so future unknown namespaced identifiers can be retained.
- [ ] Add the canonical algorithm-indexed public-key collection to the contact model.
- [ ] Add safe APIs to retrieve one key, list keys, test for a key, add/replace a key, and remove a key.
- [ ] Define deterministic behavior for duplicate identifiers and replacement.
- [ ] Ensure callers cannot mutate internal key bytes through returned references.
- [ ] Map the four existing fixed keys into their canonical identifiers.

### Phase 3 — V2 schema, parser, and migration

- [ ] Introduce explicit V2 contact and contact-card types.
- [ ] Implement V1 and V2 protocol/parser adapters with a single normalized in-memory representation.
- [ ] Automatically detect legacy unversioned V1 versus explicit V2 input.
- [ ] Implement V1-to-V2 normalization/migration without changing IDs, fingerprints, metadata, or key bytes.
- [ ] Serialize new contacts using the canonical V2 schema.
- [ ] Preserve unknown key identifier strings during V2 round trips.
- [ ] Reject unsupported schema versions and malformed records with actionable typed errors.
- [ ] Ensure migration is deterministic and idempotent.

### Phase 4 — Backward-compatible API and adapters

- [ ] Preserve the existing constructor/factory path or provide a documented compatibility adapter.
- [ ] Keep `publicKey`, `mlKey`, `edPublicKeyBase64`, and `mlDsaPublicKeyBase64` as deprecated accessors backed by the canonical collection.
- [ ] Preserve `getAddress()`, `toJSON()`, `fromJSON()`, and `toContactCard()` behavior through compatible adapters.
- [ ] Keep old fixed-field V1 records readable.
- [ ] Dual-write the approved legacy aliases during the compatibility window.
- [ ] Preserve `MajikMessageIdentityJSON` conversion and document any lossy/limited mapping.
- [ ] Confirm `MajikContactGroup` APIs and serialization are unchanged.

### Phase 5 — Ecosystem integration

- [ ] Integrate Majik Signature so it can resolve the required signing public key by algorithm identifier.
- [ ] Verify hybrid Ed25519 + ML-DSA-87 identities map correctly.
- [ ] Verify future signature algorithms can be represented without changing the contact schema.
- [ ] Audit Majik Message and other consumers of contact JSON, contact cards, and legacy properties.
- [ ] Update downstream adapters/usages to prefer algorithm-indexed APIs.
- [ ] Confirm no downstream package introduces a reverse/circular dependency.

### Phase 6 — Tests, documentation, and release readiness

- [ ] Add unit tests for every known identifier and local identifier parity.
- [ ] Add tests for unknown identifier preservation and round trips.
- [ ] Add tests for add/get/list/has/replace/remove key operations.
- [ ] Add tests for malformed entries, duplicate IDs, invalid encodings, empty keys, and defensive copies.
- [ ] Add frozen legacy V1 fixtures and prove they deserialize without data loss.
- [ ] Add V2 serialization/deserialization and deterministic-output tests.
- [ ] Add migration idempotence and key-byte/fingerprint/metadata preservation tests.
- [ ] Add legacy accessor and compatibility alias tests.
- [ ] Add contact-card and Majik Message identity adapter tests.
- [ ] Add regression tests confirming contact-group behavior is unchanged.
- [ ] Update README usage examples, migration guide, API reference/JSDoc, and package exports.
- [ ] Run the full test suite, typecheck, and build on the supported Node matrix.
- [ ] Review package contents and generated declaration files before publishing.

### Phase 7 — Deprecation, rollout, and release

- [ ] Publish the migration/release notes and V1-to-V2 usage guide.
- [ ] Confirm downstream consumers have an upgrade path before removing any aliases.
- [ ] Choose the appropriate semver release based on actual API and serialization compatibility.
- [ ] Publish and verify the package artifact and its exported entry points.
- [ ] Track adoption and remaining deprecated API usage.
- [ ] Schedule removal of legacy aliases only for a clearly announced breaking release.
- [ ] Mark this roadmap complete only when the published release and downstream migration criteria are satisfied.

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

**Current progress:** Phase 0 architecture baseline is recorded. Phase 1 is the next implementation-planning milestone; no runtime migration has been started by this roadmap-only change.
