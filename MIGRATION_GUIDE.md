# Majik Contact V1 to V2 Migration Guide

This guide covers applications upgrading from the legacy fixed-field contact model to the algorithm-indexed V2 model. The transition is designed to be incremental: existing unversioned records remain readable, the runtime class stays `MajikContact`, and V2 output temporarily retains the old flat fields as derived compatibility aliases.

## 1. What changes in V2

V1 stored each supported key in a dedicated field:

| V1 field | V2 key identifier |
| --- | --- |
| `publicKey` / `publicKeyBase64` | `classic:x25519` |
| `mlKey` | `pq:ml-kem-768` |
| `edPublicKeyBase64` | `classic:ed25519` |
| `mlDsaPublicKeyBase64` | `pq:ml-dsa-87` |

V2 stores keys in one canonical array:

```ts
{
  schemaVersion: 2,
  id: "alice",
  fingerprint: "existing-identity-fingerprint",
  keys: [
    { id: "classic:x25519", publicKey: "..." },
    { id: "pq:ml-kem-768", publicKey: "..." },
    { id: "classic:ed25519", publicKey: "..." },
    { id: "pq:ml-dsa-87", publicKey: "..." }
  ],
  // V1 aliases remain dual-written for compatibility.
  publicKeyBase64: "...",
  mlKey: "...",
  edPublicKeyBase64: "...",
  mlDsaPublicKeyBase64: "..."
}
```

Every `publicKey` value in the V2 serialized `keys` array is a non-empty, canonical Base64 encoding of public-key bytes. When a record is parsed, Contact decodes these strings into raw `Uint8Array` values for its in-memory model. New object-based construction also accepts raw bytes, not Base64 strings. Contact validates the representation and identifier structure, but does not enforce algorithm-specific byte lengths or decide whether a key is trusted or supported for an operation.

Unknown, correctly namespaced identifiers are retained. This allows applications to preserve keys introduced by a newer Majik Key or other upstream library.

## 2. Update construction code

### Recommended V2 construction

Use the object-based constructor or factory with a `keys` array:

```ts
import {
  ContactKeyId,
  MajikContact,
} from "@majikah/majik-contact";

const contact = new MajikContact({
  id: "alice",
  fingerprint: existingFingerprint,
  keys: [
    { id: ContactKeyId.X25519, publicKey: x25519PublicKeyBytes },
    { id: ContactKeyId.ML_KEM_768, publicKey: mlKem768PublicKeyBytes },
    { id: ContactKeyId.ED25519, publicKey: ed25519PublicKeyBytes },
    { id: ContactKeyId.ML_DSA_87, publicKey: mlDsa87PublicKeyBytes },
  ],
  meta: {
    label: "Alice",
  },
});

const sameContact = MajikContact.create({
  id: "alice",
  fingerprint: existingFingerprint,
  keys: [
    { id: ContactKeyId.X25519, publicKey: x25519PublicKeyBytes },
    { id: ContactKeyId.ML_KEM_768, publicKey: mlKem768PublicKeyBytes },
  ],
});
```

### Existing constructor and positional factory

The legacy `MajikContactData` constructor shape and positional `MajikContact.create()` overload remain available and are deprecated:

```ts
const legacyContact = MajikContact.create(
  "alice",
  { raw: x25519PublicKeyBytes },
  mlKem768PublicKeyBase64,
  existingFingerprint,
  { label: "Alice" },
  ed25519PublicKeyBase64,
  mlDsa87PublicKeyBase64,
);
```

The legacy X25519 value must be an `X25519RawKey` wrapper containing non-empty raw `Uint8Array` bytes. The legacy ML-KEM, Ed25519, and ML-DSA values remain Base64 strings. Contact validates and decodes those strings immediately into its byte-native in-memory key map. A live WebCrypto `CryptoKey` object is not accepted as a portable serialized key.

The compatibility path maps the old fields to their corresponding identifiers. It does not recalculate the contact ID or fingerprint.

## 3. Replace legacy property access

The old properties remain as deprecated accessors backed by the indexed key collection:

| Deprecated property | V2 replacement |
| --- | --- |
| `contact.publicKey.raw` | `contact.getPublicKey(ContactKeyId.X25519)` |
| `contact.mlKey` | `contact.getPublicKeyBase64(ContactKeyId.ML_KEM_768)` |
| `contact.edPublicKeyBase64` | `contact.getPublicKeyBase64(ContactKeyId.ED25519)` |
| `contact.mlDsaPublicKeyBase64` | `contact.getPublicKeyBase64(ContactKeyId.ML_DSA_87)` |

Example:

```ts
const mlDsaBytes = contact.getPublicKey(ContactKeyId.ML_DSA_87);
const mlDsaBase64 = contact.getPublicKeyBase64(ContactKeyId.ML_DSA_87);
const allKeys = contact.getPublicKeys();
const serializedKeys = contact.getPublicKeysBase64();

if (contact.hasPublicKey(ContactKeyId.X25519)) {
  const address = await contact.getAddress(); // Base64 address for compatibility
}

// New runtime writes accept raw bytes.
contact.setPublicKey(ContactKeyId.ML_DSA_65, mlDsa65PublicKeyBytes);

// Use the explicit adapter for external Base64 input.
contact.setPublicKeyBase64(ContactKeyId.ML_DSA_87, mlDsa87PublicKeyBase64);
contact.removePublicKey(ContactKeyId.ML_DSA_65);
```

`getPublicKey()` and `getPublicKeys()` return defensive `Uint8Array` copies. This keeps lookup and listing consistent: both expose raw bytes. `getPublicKeyBase64()` and `getPublicKeysBase64()` are the explicit encoded views. The old `getPublicKeyBytes()` method remains as a deprecated alias for `getPublicKey()`. The legacy `publicKey` accessor also returns a defensive `{ raw }` copy and throws if X25519 is not present. The legacy string accessors return Base64 values (or an empty string when their corresponding identifier is absent).

## 4. Read old records and write V2

No batch rewrite is required before upgrading the library. `MajikContact.fromJSON()` accepts the old unversioned V1 JSON format and explicit V2 input:

```ts
// storedRecord can be an unversioned V1 object or a schemaVersion: 2 object.
const contact = MajikContact.fromJSON(storedRecord);

// Runtime keys are Uint8Array values after parsing.
const x25519Bytes = contact.getPublicKey(ContactKeyId.X25519);

// Saving emits V2 with Base64 key strings and the old alias fields.
const upgradedRecord = await contact.toJSON();
await storage.save(upgradedRecord);
```

The V1-to-V2 conversion can also be performed without constructing a `MajikContact` instance:

```ts
import {
  migrateMajikContactV1ToV2,
  normalizeSerializedMajikContact,
} from "@majikah/majik-contact";

const migrated = migrateMajikContactV1ToV2(v1Record);

// Normalization accepts either V1 or V2 and returns a canonical V2 object.
const normalized = normalizeSerializedMajikContact(storedRecord);
```

V1 key strings are validated as canonical Base64 during migration. The runtime parser then decodes them into bytes; serialization re-encodes the same key material as canonical Base64. A malformed legacy key string is rejected; it is not guessed, rewritten, or silently dropped. Correct the source data explicitly before migrating it.

### Contact-card migration

`toContactCard()` now emits a V2 card. Existing V1 cards can be upgraded with the standalone helper:

```ts
import {
  migrateMajikContactCardV1ToV2,
  normalizeMajikContactCard,
} from "@majikah/majik-contact";

const migratedCard = migrateMajikContactCardV1ToV2(v1Card);
const normalizedCard = normalizeMajikContactCard(storedCard);
```

V2 cards contain `schemaVersion: 2`, the canonical `keys` array, and the legacy card aliases (`publicKey`, `mlKey`, `edPublicKeyBase64`, and `mlDsaPublicKeyBase64`).

## 5. Understand the compatibility aliases

During the compatibility window, V2 serialization includes all four legacy aliases. Their values are derived from `keys` and are never a second mutable source of truth.

When a corresponding algorithm is not present, its alias is an empty string. The V2 parser requires every alias to match the canonical key value exactly. Conflicting aliases cause a `MajikContactError`; the parser does not prefer one representation or overwrite data silently.

Use the explicit versioned types when an API boundary needs to distinguish the wire format:

- `SerializedMajikContactV1`
- `SerializedMajikContactV2`
- `MajikContactCardV1`
- `MajikContactCardV2`
- `SerializedContactPublicKeyEntry`

The historical `SerializedMajikContact` and `MajikContactCard` names remain aliases for their V1 shapes to preserve source compatibility. V2 output retains all of the legacy fields and is structurally compatible with those older shapes.

Unsupported explicit schema versions are rejected. Unknown key identifiers inside V2 are preserved.

## 6. Preserve the Majik Message adapter behavior

`MajikContact.fromIdentityJSON()` remains available and keeps its existing mapping:

| Majik Message field | Contact mapping |
| --- | --- |
| `id` | Contact `id` and `fingerprint` |
| `public_key` | `classic:x25519` |
| `ml_key` | `pq:ml-kem-768` |
| `label` | `meta.label` |
| `timestamp` | `meta.createdAt` and `meta.updatedAt` |
| `restricted` | `meta.blocked` |

The result is marked as Majikah-registered. This is not a lossless import of all identity fields: `user_id`, `phash`, and signing-key material are not imported. No additional key material is derived.

## 7. Contact groups

The migration changes only the contact's public-key representation and contact JSON/card formats. `MajikContactGroup` membership, system groups, metadata, serialization, and set operations remain unchanged.

## 8. Rollout guidance

1. Upgrade the library and keep reading both V1 and V2 records through `MajikContact.fromJSON()`.
2. Move new construction code to `MajikContactDataV2` and the object-based factory.
3. Replace legacy property reads with the algorithm-indexed methods.
4. Allow normal saves to rewrite records as V2 with aliases during the compatibility window.
5. Audit downstream consumers of contact cards and fixed-field aliases before considering any future removal of aliases.

Do not change existing identity IDs, fingerprints, or key material as part of this migration. The Contact package does not store private keys and does not establish trust merely by storing a public key.
