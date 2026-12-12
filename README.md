# Majik Contact

A lightweight, versioned contact and public-identity model for the Majikah ecosystem and other applications that need to represent cryptographic identities.

`@majikah/majik-contact` stores an identity ID, fingerprint, metadata, and an extensible collection of public keys indexed by namespaced algorithm identifiers. It can represent classical, post-quantum, hybrid, and future key identifiers without implementing the cryptographic operations itself.

[![npm](https://img.shields.io/npm/v/@majikah/majik-contact)](https://www.npmjs.com/package/@majikah/majik-contact) ![npm downloads](https://img.shields.io/npm/dm/@majikah/majik-contact) [![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](https://opensource.org/licenses/Apache-2.0) ![TypeScript](https://img.shields.io/badge/TypeScript-Ready-blue)

## Contents

- [Majik Contact](#majik-contact)
  - [Contents](#contents)
  - [Features](#features)
  - [Installation](#installation)
  - [Create a V2 contact](#create-a-v2-contact)
  - [Manage public keys](#manage-public-keys)
  - [Build a Majik Signature V2 expected signer](#build-a-majik-signature-v2-expected-signer)
  - [Serialize and restore contacts](#serialize-and-restore-contacts)
  - [Legacy compatibility](#legacy-compatibility)
  - [Majik Message identity adapter](#majik-message-identity-adapter)
  - [Contact groups](#contact-groups)
  - [Security and input limits](#security-and-input-limits)
  - [Migration and API reference](#migration-and-api-reference)
  - [Related projects](#related-projects)
  - [Contributing](#contributing)
  - [License](#license)
  - [Author](#author)
  - [Contact](#contact)

## Features

- **Algorithm-indexed keys:** one canonical in-memory `keys` collection using `{ id, publicKey: Uint8Array }` entries; serialized V2 keys use Base64 strings.
- **Versioned serialization:** V2 records are emitted with `schemaVersion: 2`; legacy unversioned V1 records remain readable.
- **Forward compatibility:** unknown, well-formed namespaced identifiers are preserved.
- **Hybrid and post-quantum representation:** store multiple classical and post-quantum public keys on the same contact.
- **Compatibility adapters:** the legacy constructor, positional factory, accessors, JSON aliases, contact-card aliases, and address helper remain available.
- **Contact organization:** manage contact groups, system groups, metadata, and membership set operations.
- **Defensive input handling:** bounded keys, metadata, group membership, and photos, with adversarial validation at parse and serialization boundaries.

Contact stores public information only. It does not generate keys, sign, verify, perform key encapsulation, or determine whether a public key is trusted or suitable for an operation. Those decisions belong to the cryptographic and trust layers.

## Installation

```bash
npm install @majikah/majik-contact
```

## Create a V2 contact

New integrations should use the algorithm-indexed constructor or object-based factory. In-memory public keys are raw `Uint8Array` values. Contact converts them to canonical Base64 only when serializing or when an explicitly Base64-named accessor is used.

```ts
import {
  ContactKeyId,
  MajikContact,
} from "@majikah/majik-contact";

const contact = MajikContact.create({
  id: "alice",
  fingerprint: "existing-identity-fingerprint",
  keys: [
    { id: ContactKeyId.X25519, publicKey: x25519PublicKeyBytes },
    { id: ContactKeyId.ML_KEM_768, publicKey: mlKem768PublicKeyBytes },
    { id: ContactKeyId.ED25519, publicKey: ed25519PublicKeyBytes },
    { id: ContactKeyId.ML_DSA_87, publicKey: mlDsa87PublicKeyBytes },
  ],
  meta: {
    label: "Alice",
    notes: "Met at the conference",
  },
});

contact.updateLabel("Alice (Lead Engineer)");
contact.block();
```

The example variables above should contain non-empty raw `Uint8Array` public-key bytes for each algorithm. Do not pass Base64 strings to the in-memory V2 constructor.

## Manage public keys

The key collection is the single source of truth. Both primary getters return raw bytes: `getPublicKey()` returns one key and `getPublicKeys()` returns the sorted collection. All returned arrays are defensive copies.

```ts
import { ContactKeyId } from "@majikah/majik-contact";

const bytes = contact.getPublicKey(ContactKeyId.ML_DSA_87);
const entries = contact.getPublicKeys();

// Use explicit Base64 accessors only at string / wire boundaries.
const encoded = contact.getPublicKeyBase64(ContactKeyId.ML_DSA_87);
const encodedEntries = contact.getPublicKeysBase64();

const hasX25519 = contact.hasPublicKey(ContactKeyId.X25519);

// Add raw bytes or explicitly add a Base64 value.
contact.setPublicKey(ContactKeyId.ML_DSA_65, mlDsa65PublicKeyBytes);
contact.setPublicKeyBase64(ContactKeyId.ML_DSA_65, mlDsa65PublicKeyBase64);

// Removing one key does not change the contact ID or fingerprint.
contact.removePublicKey(ContactKeyId.ML_DSA_65);
```

`getPublicKey()` and each `getPublicKeys()` entry expose `Uint8Array` values. `getPublicKeyBase64()` and `getPublicKeysBase64()` provide canonical Base64 strings for serialization and interop. The older `getPublicKeyBytes()` method remains as a deprecated alias for `getPublicKey()`. Unknown identifiers remain accepted when they follow the namespaced identifier syntax.

## Build a Majik Signature V2 expected signer

Contact can project an algorithm-indexed key set into the structural shape expected by Majik Signature V2. This keeps Contact independent of both Majik Signature and Majik Key at runtime.

Choose the exact signature algorithms your verification policy expects. Do not include X25519, ML-KEM, wallet keys, or other non-signature algorithms merely because they are present in the contact.

```ts
import { KeyId } from "@majikah/majik-key";
import { MajikSignature } from "@majikah/majik-signature";
import type { ExpectedSignerV2 } from "@majikah/majik-signature";

// Resolve this contact from a trusted directory or authenticated source.
const trustedSigner: ExpectedSignerV2 = contact.toExpectedSignerV2([
  KeyId.ED25519,
  KeyId.ML_DSA_87,
]);

const result = await MajikSignature.verify(
  content,
  signature,
  trustedSigner,
);

if (!result.valid) {
  throw new Error(result.reason ?? "Signature verification failed");
}
```

The projection is deterministic and contains only the selected keys. Missing keys, duplicate algorithm IDs, and malformed Base64 values are rejected. The contact fingerprint is used as `signerId`; this does not establish trust by itself. The application must authenticate the contact and decide which algorithm IDs belong in its verification policy.

For callers that only have a string list of selected IDs, the same method accepts namespaced strings, including future algorithms known to a newer Signature release.

## Serialize and restore contacts

`toJSON()` emits V2. `fromJSON()` automatically detects unversioned V1 or explicit V2 input and creates the same `MajikContact` runtime class.

```ts
const serialized = await contact.toJSON();

// Persist the object as JSON in your chosen storage.
const stored = JSON.stringify(serialized);

// Restore it later. V1 legacy records are accepted as well.
const restored = MajikContact.fromJSON(JSON.parse(stored));

console.log(serialized.schemaVersion); // 2
console.log(serialized.keys);          // canonical algorithm-indexed keys
```

V2 retains the historical flat aliases (`publicKeyBase64`, `mlKey`, `edPublicKeyBase64`, and `mlDsaPublicKeyBase64`) during the compatibility window. These values are derived from `keys`; a V2 record whose aliases disagree with its canonical key entries is rejected.

For a shareable card:

```ts
const card = await contact.toContactCard();

console.log(card.schemaVersion); // 2
console.log(card.keys);          // public keys only
```

A V2 contact/card can represent a key set without X25519. In that case the legacy X25519 alias is an empty string. `getAddress()` and the legacy `publicKey` accessor still require an X25519 entry and throw a clear error when it is absent.

## Legacy compatibility

The following APIs remain available for existing integrations:

- The legacy `MajikContactData` constructor shape.
- The positional `MajikContact.create(id, publicKey, mlKey, fingerprint, meta, edPublicKeyBase64, mlDsaPublicKeyBase64)` factory.
- The `publicKey`, `mlKey`, `edPublicKeyBase64`, and `mlDsaPublicKeyBase64` accessors.
- `getAddress()`, `fromJSON()`, `toJSON()`, and `toContactCard()`.
- The historical `SerializedMajikContact` and `MajikContactCard` type names.

The old constructor and positional factory use an `X25519RawKey` object containing raw `Uint8Array` bytes. A live WebCrypto `CryptoKey` object is not a portable Contact key and is not accepted by this adapter. The old fixed-field properties are deprecated; new code should use `ContactKeyId` and the byte-native indexed getters. Use the `getPublicKeyBase64()` family when an existing integration specifically requires Base64.

```ts
// Compatibility example: retained for existing applications.
// Prefer the V2 object-based factory shown above.
const legacyContact = MajikContact.create(
  "alice",
  { raw: x25519PublicKeyBytes },
  mlKem768PublicKeyBase64,
  "existing-identity-fingerprint",
  { label: "Alice" },
  ed25519PublicKeyBase64,
  mlDsa87PublicKeyBase64,
);

// Deprecated accessors still project values from the indexed collection.
const oldAddress = await legacyContact.getAddress();
const oldMlKey = legacyContact.mlKey;
```

The legacy names `SerializedMajikContact` and `MajikContactCard` continue to describe the V1 shape so existing source code remains compatible. Use `SerializedMajikContactV1`, `SerializedMajikContactV2`, `MajikContactCardV1`, and `MajikContactCardV2` when a version-specific type is required. V2 serialization results remain structurally assignable to the legacy V1 types because the old fields are still present.

See [MIGRATION_GUIDE.md](./MIGRATION_GUIDE.md) for field mappings, stored-record migration, and rollout guidance.

## Majik Message identity adapter

`MajikContact.fromIdentityJSON()` imports a `MajikMessageIdentityJSON` payload using its established mapping:

| Majik Message field | Contact representation |
| --- | --- |
| `id` | Contact `id` and `fingerprint` |
| `public_key` | `classic:x25519` |
| `ml_key` | `pq:ml-kem-768` |
| `label` | `meta.label` |
| `timestamp` | `meta.createdAt` and `meta.updatedAt` |
| `restricted` | `meta.blocked` |

The imported contact is marked Majikah-registered. This adapter is intentionally a projection: `user_id`, `phash`, and signing-key material are not imported. The adapter does not infer or derive any additional keys.

## Contact groups

`MajikContactGroup` remains a separate model for organizing contact IDs. Its membership, system groups, metadata, JSON serialization, and set operations are unchanged by the V2 contact-key migration.

```ts
import { MajikContactGroup } from "@majikah/majik-contact";

const team = MajikContactGroup.create("engineering", "Engineering");
team.addMember(contact.id);

const blocked = MajikContactGroup.createBlocked();
blocked.addMember(contact.id);

const allContacts = MajikContactGroup.merge([team, designGroup], {
  name: "All Staff",
});

const shared = MajikContactGroup.intersect([team, securityGroup], {
  name: "Shared Team",
});
```

## Security and input limits

Majik Contact enforces configurable-by-release resource caps for identity fields, key count and size, metadata traversal, group memberships, and group photos. It rejects malformed and accessor-backed payloads, prototype-pollution metadata keys, and oversized serialized values. Group photos are raster-only and capped at 5 MiB.

Remote photo URLs are **not fetched automatically**. This avoids unexpected server-side network access and SSRF/redirect exposure. Fetch remote content in your application under an explicit network policy, then pass the validated `Blob` or bytes to `group.setPhoto()`. Typed-array views are processed using only their specified byte range.

See [SECURITY.md](./SECURITY.md) for the complete limits, trust-boundary notes, and integration responsibilities. Contact is a data model, not an identity authority: applications still need to authenticate contact sources and safely render user-controlled metadata.

## Migration and API reference

- [V1 to V2 migration guide](./MIGRATION_GUIDE.md)
- [Crypto-agile migration roadmap](./MIGRATION_PLAN.md)
- [TypeScript API declarations](./src/index.ts)

## Related projects

- [Majik Signature](https://www.npmjs.com/package/@majikah/majik-signature) — hybrid content signing.
- [Majik Key](https://www.npmjs.com/package/@majikah/majik-key) — cryptographic identity and key management.
- [Majik Envelope](https://www.npmjs.com/package/@majikah/majik-envelope) — post-quantum group encryption.
- [Majik Message](https://message.majikah.solutions) — secure messaging platform.

## Contributing

Issues and contributions are welcome. See the repository's issue tracker and pull-request history for the active migration work.

## License

[Apache-2.0](LICENSE) — free for personal and commercial use.

---

## Author

Developed by **Josef Elijah Fabian (Zelijah)** | [Majikah Solutions OPC](https://majikah.solutions/about)

**Developer**: [Josef Elijah Fabian](https://github.com/jedlsf)
**GitHub**: [https://github.com/Majikah](https://github.com/Majikah)
**Project Repository**: [https://github.com/Majikah/majik-contact](https://github.com/Majikah/majik-contact)

---

## Contact

- **Business Email**: [business@majikah.solutions](mailto:business@majikah.solutions)
- **Official Website**: [https://www.thezelijah.world](https://www.thezelijah.world)
- **Majikah Ecosystem**: [https://majikah.solutions](https://majikah.solutions)
