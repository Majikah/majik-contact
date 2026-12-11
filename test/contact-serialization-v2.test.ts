import { describe, expect, it } from "vitest";

import { MajikContact } from "../src/contacts/majik-contact.js";
import { MajikContactError } from "../src/errors.js";
import {
  migrateMajikContactCardV1ToV2,
  migrateMajikContactV1ToV2,
  normalizeMajikContactCard,
  normalizeSerializedMajikContact,
} from "../src/serialization.js";
import type {
  MajikContactCardV1,
  SerializedMajikContactV1,
  SerializedMajikContactV2,
} from "../src/types.js";

function createV1Contact(
  overrides: Partial<SerializedMajikContactV1> = {},
): SerializedMajikContactV1 {
  return {
    id: "contact-001",
    fingerprint: "fingerprint-001",
    meta: {
      label: "Alice",
      notes: "Legacy record",
      blocked: true,
      createdAt: "2026-01-01T00:00:00.000Z",
      updatedAt: "2026-01-02T00:00:00.000Z",
    },
    publicKeyBase64: "AQID",
    mlKey: "a2Vt",
    majikah_registered: false,
    edPublicKeyBase64: "ZWQ=",
    mlDsaPublicKeyBase64: "bWxkc2E=",
    ...overrides,
  };
}

function createV2Contact(
  overrides: Partial<SerializedMajikContactV2> = {},
): SerializedMajikContactV2 {
  return {
    schemaVersion: 2,
    id: "contact-001",
    fingerprint: "fingerprint-001",
    keys: [
      { id: "classic:x25519", publicKey: "AQID" },
      { id: "pq:ml-kem-768", publicKey: "a2Vt" },
    ],
    meta: { label: "Alice" },
    publicKeyBase64: "AQID",
    mlKey: "a2Vt",
    edPublicKeyBase64: "",
    mlDsaPublicKeyBase64: "",
    ...overrides,
  };
}

describe("versioned contact serialization", () => {
  describe("V1 to V2 migration", () => {
    it("preserves identity, metadata, registration state, and key strings", () => {
      const legacy = createV1Contact();
      const migrated = migrateMajikContactV1ToV2(legacy);

      expect(migrated).toEqual({
        schemaVersion: 2,
        id: legacy.id,
        fingerprint: legacy.fingerprint,
        keys: [
          { id: "classic:ed25519", publicKey: "ZWQ=" },
          { id: "classic:x25519", publicKey: "AQID" },
          { id: "pq:ml-dsa-87", publicKey: "bWxkc2E=" },
          { id: "pq:ml-kem-768", publicKey: "a2Vt" },
        ],
        meta: legacy.meta,
        majikah_registered: false,
        publicKeyBase64: "AQID",
        mlKey: "a2Vt",
        edPublicKeyBase64: "ZWQ=",
        mlDsaPublicKeyBase64: "bWxkc2E=",
      });
      expect(legacy).toEqual(createV1Contact());
    });

    it("treats omitted or empty optional V1 aliases as absent keys", () => {
      const migrated = migrateMajikContactV1ToV2(
        createV1Contact({
          edPublicKeyBase64: "",
          mlDsaPublicKeyBase64: undefined,
        }),
      );

      expect(migrated.keys).toEqual([
        { id: "classic:x25519", publicKey: "AQID" },
        { id: "pq:ml-kem-768", publicKey: "a2Vt" },
      ]);
      expect(migrated.edPublicKeyBase64).toBe("");
      expect(migrated.mlDsaPublicKeyBase64).toBe("");
    });

    it("rejects malformed legacy key material instead of silently changing it", () => {
      expect(() =>
        migrateMajikContactV1ToV2(
          createV1Contact({ mlKey: "not-base64" }),
        ),
      ).toThrow(/canonical Base64/);
    });

    it("normalizes a V1 record through the same V2 contract", () => {
      const normalized = normalizeSerializedMajikContact(createV1Contact());

      expect(normalized.schemaVersion).toBe(2);
      expect(normalized.keys).toHaveLength(4);
      expect(normalizeSerializedMajikContact(normalized)).toEqual(normalized);
    });

    it("returns detached metadata containers during V1 and V2 normalization", () => {
      const legacy = createV1Contact();
      const migrated = migrateMajikContactV1ToV2(legacy);

      migrated.meta!.label = "Changed V1 copy";
      expect(legacy.meta?.label).toBe("Alice");

      const v2 = createV2Contact();
      const normalized = normalizeSerializedMajikContact(v2);

      normalized.meta!.label = "Changed V2 copy";
      expect(v2.meta?.label).toBe("Alice");
    });
  });

  describe("automatic V1/V2 parsing", () => {
    it("loads unversioned V1 and upgrades on the next serialization", async () => {
      const legacy = createV1Contact();
      const contact = MajikContact.fromJSON(legacy);

      expect(contact.id).toBe(legacy.id);
      expect(contact.fingerprint).toBe(legacy.fingerprint);
      expect(contact.getPublicKey("classic:x25519")).toEqual(
        Uint8Array.from([1, 2, 3]),
      );
      expect(contact.getPublicKey("pq:ml-kem-768")).toEqual(
        new TextEncoder().encode("kem"),
      );
      expect(contact.getPublicKey("classic:ed25519")).toEqual(
        new TextEncoder().encode("ed"),
      );
      expect(contact.getPublicKey("pq:ml-dsa-87")).toEqual(
        new TextEncoder().encode("mldsa"),
      );
      expect(contact.meta).toEqual(legacy.meta);
      expect(contact.isMajikahIdentityChecked()).toBe(true);
      expect(contact.isMajikahRegistered()).toBe(false);

      const upgraded = await contact.toJSON();
      expect(upgraded.schemaVersion).toBe(2);
      expect(upgraded.keys).toEqual(
        migrateMajikContactV1ToV2(legacy).keys,
      );
    });

    it("loads V2 and preserves unknown namespaced identifiers", () => {
      const input = createV2Contact({
        keys: [
          { id: "pq:future-signature-9", publicKey: "ZnV0dXJl" },
          { id: "pq:ml-kem-768", publicKey: "a2Vt" },
          { id: "classic:x25519", publicKey: "AQID" },
        ],
      });

      const contact = MajikContact.fromJSON(input);

      expect(contact.getPublicKey("pq:future-signature-9")).toEqual(
        new TextEncoder().encode("future"),
      );
      expect(contact.getPublicKeys().map(({ id }) => id)).toEqual([
        "classic:x25519",
        "pq:future-signature-9",
        "pq:ml-kem-768",
      ]);
    });

    it("rejects an unsupported explicit schema version", () => {
      expect(() =>
        MajikContact.fromJSON({
          ...createV2Contact(),
          schemaVersion: 3,
        } as any),
      ).toThrow("Unsupported MajikContact schemaVersion: 3");
    });

    it("rejects a V2 record whose legacy alias conflicts with canonical keys", () => {
      expect(() =>
        MajikContact.fromJSON(
          createV2Contact({ mlKey: "d3Jvbmc=" }),
        ),
      ).toThrow(/alias mlKey conflicts/);
    });

    it("rejects duplicate IDs and invalid Base64 in V2 key entries", () => {
      expect(() =>
        MajikContact.fromJSON(
          createV2Contact({
            keys: [
              { id: "classic:x25519", publicKey: "AQID" },
              { id: "classic:x25519", publicKey: "BAUG" },
            ],
          }),
        ),
      ).toThrow(/duplicate public-key identifier/);

      expect(() =>
        MajikContact.fromJSON(
          createV2Contact({
            keys: [{ id: "classic:x25519", publicKey: "not-base64" }],
          }),
        ),
      ).toThrow(/canonical Base64/);
    });
  });

  describe("V2 output", () => {
    it("emits deterministic indexed keys and all compatibility aliases", async () => {
      const contact = MajikContact.fromJSON(createV1Contact());
      const serialized = await contact.toJSON();

      expect(serialized.schemaVersion).toBe(2);
      expect(serialized.keys.map(({ id }) => id)).toEqual([
        "classic:ed25519",
        "classic:x25519",
        "pq:ml-dsa-87",
        "pq:ml-kem-768",
      ]);
      expect(serialized.publicKeyBase64).toBe("AQID");
      expect(serialized.mlKey).toBe("a2Vt");
      expect(serialized.edPublicKeyBase64).toBe("ZWQ=");
      expect(serialized.mlDsaPublicKeyBase64).toBe("bWxkc2E=");
    });

    it("supports contacts without X25519 and still serializes all other keys", async () => {
      const contact = new MajikContact({
        id: "pqc-only",
        fingerprint: "pqc-fingerprint",
        keys: [{ id: "pq:ml-kem-768", publicKey: new TextEncoder().encode("kem") }],
      });

      const serialized = await contact.toJSON();
      expect(serialized.keys).toEqual([
        { id: "pq:ml-kem-768", publicKey: "a2Vt" },
      ]);
      expect(serialized.publicKeyBase64).toBe("");
      expect(MajikContact.fromJSON(serialized).getPublicKey("pq:ml-kem-768")).toEqual(
        new TextEncoder().encode("kem"),
      );
    });

    it("returns detached key arrays and metadata in the serialized object", async () => {
      const contact = MajikContact.fromJSON(createV1Contact());
      const serialized = await contact.toJSON();

      serialized.keys[0]!.publicKey = "BAUG";
      serialized.meta!.label = "Changed";

      expect(contact.getPublicKeys()[0]!.publicKey).toEqual(
        new TextEncoder().encode("ed"),
      );
      expect(contact.meta.label).toBe("Alice");
    });
  });
});

describe("versioned contact cards", () => {
  const legacyCard: MajikContactCardV1 = {
    id: "contact-card-001",
    publicKey: "AQID",
    fingerprint: "fingerprint-card-001",
    label: "Alice",
    mlKey: "a2Vt",
    edPublicKeyBase64: "ZWQ=",
    mlDsaPublicKeyBase64: "bWxkc2E=",
  };

  it("migrates V1 card aliases into a deterministic V2 keys array", () => {
    const migrated = migrateMajikContactCardV1ToV2(legacyCard);

    expect(migrated).toEqual({
      schemaVersion: 2,
      id: legacyCard.id,
      fingerprint: legacyCard.fingerprint,
      label: legacyCard.label,
      keys: [
        { id: "classic:ed25519", publicKey: "ZWQ=" },
        { id: "classic:x25519", publicKey: "AQID" },
        { id: "pq:ml-dsa-87", publicKey: "bWxkc2E=" },
        { id: "pq:ml-kem-768", publicKey: "a2Vt" },
      ],
      publicKey: "AQID",
      mlKey: "a2Vt",
      edPublicKeyBase64: "ZWQ=",
      mlDsaPublicKeyBase64: "bWxkc2E=",
    });
  });

  it("normalizes V2 cards idempotently and preserves future identifiers", () => {
    const migrated = migrateMajikContactCardV1ToV2(legacyCard);
    migrated.keys.push({ id: "web3:future-chain", publicKey: "ZnV0dXJl" });

    const normalized = normalizeMajikContactCard(migrated);

    expect(normalized.keys).toContainEqual({
      id: "web3:future-chain",
      publicKey: "ZnV0dXJl",
    });
    expect(normalizeMajikContactCard(normalized)).toEqual(normalized);
  });

  it("rejects unsupported card versions and inconsistent aliases", () => {
    expect(() =>
      normalizeMajikContactCard({
        ...migrateMajikContactCardV1ToV2(legacyCard),
        schemaVersion: 3,
      } as any),
    ).toThrow("Unsupported MajikContactCard schemaVersion: 3");

    expect(() =>
      normalizeMajikContactCard({
        ...migrateMajikContactCardV1ToV2(legacyCard),
        publicKey: "BAUG",
      }),
    ).toThrow(/alias publicKey conflicts/);
  });

  it("serializes cards with V2 schema and preserves contacts without X25519", async () => {
    const contact = new MajikContact({
      id: "pqc-only-card",
      fingerprint: "pqc-only-fingerprint",
      keys: [{ id: "pq:ml-kem-768", publicKey: new TextEncoder().encode("kem") }],
    });

    const card = await contact.toContactCard();

    expect(card.schemaVersion).toBe(2);
    expect(card.publicKey).toBe("");
    expect(card.keys).toEqual([
      { id: "pq:ml-kem-768", publicKey: "a2Vt" },
    ]);
  });

  it("throws MajikContactError for invalid migration input", () => {
    expect(() =>
      migrateMajikContactV1ToV2({} as SerializedMajikContactV1),
    ).toThrow(MajikContactError);
  });
});
