import { describe, expect, it } from "vitest";

import { MajikContact } from "../src/contacts/majik-contact";
import { ContactKeyId } from "../src/key-id";
import { MajikContactError } from "../src/errors";
import type { ContactPublicKeyEntry, MajikContactDataV2 } from "../src/types";

function createContact(
  keys: readonly ContactPublicKeyEntry[] = [],
): MajikContact {
  const data: MajikContactDataV2 = {
    id: "contact-001",
    fingerprint: "fingerprint-001",
    keys,
    meta: { label: "Alice" },
  };
  return new MajikContact(data);
}

describe("algorithm-indexed contact public keys", () => {
  it("exports the namespaced key identifiers mirrored from Majik Key", () => {
    expect(ContactKeyId.X25519).toBe("classic:x25519");
    expect(ContactKeyId.ED25519).toBe("classic:ed25519");
    expect(ContactKeyId.ML_KEM_768).toBe("pq:ml-kem-768");
    expect(ContactKeyId.ML_DSA_87).toBe("pq:ml-dsa-87");
    expect(Object.values(ContactKeyId)).toEqual([
      "classic:x25519",
      "classic:ed25519",
      "pq:ml-kem-512",
      "pq:ml-kem-768",
      "pq:ml-kem-1024",
      "pq:hqc-128",
      "pq:hqc-192",
      "pq:hqc-256",
      "pq:ml-dsa-44",
      "pq:ml-dsa-65",
      "pq:ml-dsa-87",
      "pq:slh-dsa-sha2-128s",
      "pq:slh-dsa-sha2-128f",
      "pq:slh-dsa-sha2-192s",
      "pq:slh-dsa-sha2-192f",
      "pq:slh-dsa-sha2-256s",
      "pq:slh-dsa-sha2-256f",
      "pq:slh-dsa-shake-128s",
      "pq:slh-dsa-shake-128f",
      "pq:slh-dsa-shake-192s",
      "pq:slh-dsa-shake-192f",
      "pq:slh-dsa-shake-256s",
      "pq:slh-dsa-shake-256f",
      "pq:falcon-512",
      "pq:falcon-1024",
      "pq:fn-dsa-512",
      "pq:fn-dsa-1024",
      "pq:lms",
      "web3:btc",
      "web3:eth",
      "web3:sol",
    ]);
    expect(Object.isFrozen(ContactKeyId)).toBe(true);
  });

  it("constructs contacts from the object-based indexed data model", () => {
    const contact = MajikContact.create({
      id: "contact-002",
      fingerprint: "fingerprint-002",
      keys: [
        { id: ContactKeyId.ED25519, publicKey: "ZWQ=" },
        { id: "pq:future-signature-1", publicKey: "ZnV0dXJl" },
      ],
    });

    expect(contact.id).toBe("contact-002");
    expect(contact.getPublicKey(ContactKeyId.ED25519)).toBe("ZWQ=");
    expect(contact.hasPublicKey("pq:future-signature-1")).toBe(true);
  });

  it("maps legacy fixed fields into the canonical indexed collection", () => {
    const backing = Uint8Array.from([0xff, 1, 2, 3, 0xee]);
    const view = backing.subarray(1, 4);
    const contact = new MajikContact({
      id: "legacy-contact",
      fingerprint: "legacy-fingerprint",
      publicKey: { raw: view },
      mlKey: "a2Vt",
      edPublicKeyBase64: "ZWQ=",
      mlDsaPublicKeyBase64: "bWxkc2E=",
    });

    expect(contact.getPublicKey(ContactKeyId.X25519)).toBe("AQID");
    expect(contact.getPublicKey(ContactKeyId.ML_KEM_768)).toBe("a2Vt");
    expect(contact.getPublicKey(ContactKeyId.ED25519)).toBe("ZWQ=");
    expect(contact.getPublicKey(ContactKeyId.ML_DSA_87)).toBe("bWxkc2E=");

    expect(contact.publicKey.raw).toEqual(Uint8Array.from([1, 2, 3]));
    expect(contact.mlKey).toBe("a2Vt");
    expect(contact.edPublicKeyBase64).toBe("ZWQ=");
    expect(contact.mlDsaPublicKeyBase64).toBe("bWxkc2E=");

    // The contact owns a copy and does not include bytes outside the view.
    backing[1] = 99;
    expect(contact.getPublicKeyBytes(ContactKeyId.X25519)).toEqual(
      Uint8Array.from([1, 2, 3]),
    );
  });

  it("returns keys in deterministic identifier order", () => {
    const contact = createContact([
      { id: "web3:btc", publicKey: "YnRj" },
      { id: "pq:ml-dsa-87", publicKey: "bWxkc2E=" },
      { id: "classic:x25519", publicKey: "eDI1NTE5" },
      { id: "classic:ed25519", publicKey: "ZWQ=" },
    ]);

    expect(contact.getPublicKeys().map(({ id }) => id)).toEqual([
      "classic:ed25519",
      "classic:x25519",
      "pq:ml-dsa-87",
      "web3:btc",
    ]);
  });

  it("preserves unknown, well-formed namespaced identifiers", () => {
    const contact = createContact([
      { id: "pq:future-signature-42", publicKey: "ZnV0dXJl" },
    ]);

    expect(contact.getPublicKey("pq:future-signature-42")).toBe("ZnV0dXJl");
    expect(contact.hasPublicKey("pq:future-signature-42")).toBe(true);
  });

  it("supports get, has, upsert, and remove operations", () => {
    const contact = createContact();

    expect(contact.getPublicKey("pq:ml-dsa-44")).toBeUndefined();
    expect(contact.hasPublicKey("pq:ml-dsa-44")).toBe(false);

    expect(contact.setPublicKey("pq:ml-dsa-44", "bWw0NA==")).toBe(contact);
    expect(contact.hasPublicKey("pq:ml-dsa-44")).toBe(true);
    expect(contact.getPublicKey("pq:ml-dsa-44")).toBe("bWw0NA==");

    // Setting an existing identifier replaces the value, not the entry.
    contact.setPublicKey("pq:ml-dsa-44", "bmV3");
    expect(contact.getPublicKey("pq:ml-dsa-44")).toBe("bmV3");
    expect(contact.getPublicKeys()).toHaveLength(1);

    expect(contact.removePublicKey("pq:ml-dsa-44")).toBe(true);
    expect(contact.removePublicKey("pq:ml-dsa-44")).toBe(false);
    expect(contact.hasPublicKey("pq:ml-dsa-44")).toBe(false);
  });

  it("returns defensive copies of key entries and decoded byte arrays", () => {
    const contact = createContact([
      { id: "classic:x25519", publicKey: "AQID" },
    ]);

    const entries = contact.getPublicKeys();
    entries[0]!.publicKey = "BAUG";
    entries.push({ id: "web3:btc", publicKey: "YnRj" });

    expect(contact.getPublicKeys()).toEqual([
      { id: "classic:x25519", publicKey: "AQID" },
    ]);

    const bytes = contact.getPublicKeyBytes("classic:x25519");
    expect(bytes).toEqual(Uint8Array.from([1, 2, 3]));
    bytes![0] = 255;

    expect(contact.getPublicKeyBytes("classic:x25519")).toEqual(
      Uint8Array.from([1, 2, 3]),
    );
  });

  it("rejects duplicate key IDs in constructor data", () => {
    expect(
      () =>
        createContact([
          { id: "classic:ed25519", publicKey: "ZWQ=" },
          { id: "classic:ed25519", publicKey: "bmV3" },
        ]),
    ).toThrow(MajikContactError);
  });

  it("rejects malformed identifiers, empty keys, and non-canonical Base64", () => {
    expect(() =>
      createContact([{ id: "not-namespaced", publicKey: "a2V5" }]),
    ).toThrow("namespaced");

    expect(() =>
      createContact([{ id: "pq:empty-key", publicKey: "" }]),
    ).toThrow("non-empty");

    expect(() =>
      createContact([{ id: "pq:invalid-base64", publicKey: "not base64!" }]),
    ).toThrow("canonical Base64");

    const contact = createContact();
    expect(() => contact.setPublicKey("not-namespaced", "a2V5")).toThrow(
      "namespaced",
    );
    expect(() => contact.setPublicKey("pq:empty-key", "")).toThrow(
      "non-empty",
    );
    expect(() =>
      contact.setPublicKey("pq:invalid-base64", "not base64!"),
    ).toThrow("canonical Base64");
  });

  it("keeps identity identifiers stable when keys are updated or removed", async () => {
    const contact = new MajikContact({
      id: "stable-id",
      fingerprint: "stable-fingerprint",
      keys: [{ id: "classic:x25519", publicKey: "eDI1NTE5" }],
    });

    contact.setPublicKey("classic:x25519", "bmV3");
    contact.removePublicKey("classic:x25519");

    expect(contact.id).toBe("stable-id");
    expect(contact.fingerprint).toBe("stable-fingerprint");
    await expect(contact.getAddress()).rejects.toThrow("X25519");
  });

  describe("structural Signature V2 signer adapter", () => {
    it("projects only caller-selected signing keys and preserves the structural type", () => {
      const contact = createContact([
        { id: ContactKeyId.X25519, publicKey: "eDI1NTE5" },
        { id: ContactKeyId.ML_KEM_768, publicKey: "a2Vt" },
        { id: ContactKeyId.ED25519, publicKey: "ZWQ=" },
        { id: ContactKeyId.ML_DSA_87, publicKey: "bWxkc2E=" },
      ]);

      type SignatureExpectedSignerV2Shape<TKeyId extends string> = {
        signerId: string;
        keys: readonly { id: TKeyId; publicKey: string }[];
      };

      const signer: SignatureExpectedSignerV2Shape<
        typeof ContactKeyId.ED25519 | typeof ContactKeyId.ML_DSA_87
      > = contact.toExpectedSignerV2([
        ContactKeyId.ML_DSA_87,
        ContactKeyId.ED25519,
      ]);

      expect(signer).toEqual({
        signerId: "fingerprint-001",
        keys: [
          { id: ContactKeyId.ED25519, publicKey: "ZWQ=" },
          { id: ContactKeyId.ML_DSA_87, publicKey: "bWxkc2E=" },
        ],
      });
      expect(signer.keys.map(({ id }) => id)).not.toContain(
        ContactKeyId.ML_KEM_768,
      );
      expect(signer.keys.map(({ id }) => id)).not.toContain(
        ContactKeyId.X25519,
      );
    });

    it("can project a future signature identifier without a Contact schema change", () => {
      const contact = createContact([
        { id: "pq:future-signature-1", publicKey: "ZnV0dXJl" },
      ]);

      expect(contact.toExpectedSignerV2(["pq:future-signature-1"])).toEqual({
        signerId: "fingerprint-001",
        keys: [
          { id: "pq:future-signature-1", publicKey: "ZnV0dXJl" },
        ],
      });
    });

    it("rejects empty, duplicate, absent, and malformed selected signer keys", () => {
      // The legacy adapter intentionally preserves historical optional
      // string fields, including malformed Base64. The signer projection must
      // reject such a value before exposing it to Signature verification.
      const contact = new MajikContact({
        id: "legacy-contact",
        fingerprint: "legacy-fingerprint",
        publicKey: { raw: Uint8Array.from([1, 2, 3]) },
        mlKey: "a2Vt",
        edPublicKeyBase64: "ZWQ=",
        mlDsaPublicKeyBase64: "not-base64",
      });

      expect(() => contact.toExpectedSignerV2([])).toThrow(
        "At least one expected-signer algorithm",
      );
      expect(() =>
        contact.toExpectedSignerV2([
          ContactKeyId.ED25519,
          ContactKeyId.ED25519,
        ]),
      ).toThrow("Duplicate expected-signer");
      expect(() =>
        contact.toExpectedSignerV2([ContactKeyId.ML_DSA_87]),
      ).toThrow("canonical Base64");
      expect(() =>
        contact.toExpectedSignerV2(["pq:future-signature-404"]),
      ).toThrow("does not contain");
    });
  });
});
