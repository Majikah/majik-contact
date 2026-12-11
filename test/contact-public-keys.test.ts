import { describe, expect, it } from "vitest";

import { MajikContact } from "../src/contacts/majik-contact";
import { ContactKeyId } from "../src/key-id";
import { MajikContactError } from "../src/errors";
import type { ContactPublicKeyEntry, MajikContactDataV2 } from "../src/types";

const utf8 = (value: string): Uint8Array => new TextEncoder().encode(value);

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

  it("constructs contacts from byte-native indexed data", () => {
    const ed25519 = utf8("ed25519-public");
    const contact = MajikContact.create({
      id: "contact-002",
      fingerprint: "fingerprint-002",
      keys: [
        { id: ContactKeyId.ED25519, publicKey: ed25519 },
        { id: "pq:future-signature-1", publicKey: utf8("future-key") },
      ],
    });

    expect(contact.id).toBe("contact-002");
    expect(contact.getPublicKey(ContactKeyId.ED25519)).toEqual(ed25519);
    expect(contact.getPublicKeyBase64(ContactKeyId.ED25519)).toBe(
      "ZWQyNTUxOS1wdWJsaWM=",
    );
    expect(contact.hasPublicKey("pq:future-signature-1")).toBe(true);
  });

  it("maps legacy fixed fields into the byte-native canonical collection", () => {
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

    expect(contact.getPublicKey(ContactKeyId.X25519)).toEqual(
      Uint8Array.from([1, 2, 3]),
    );
    expect(contact.getPublicKey(ContactKeyId.ML_KEM_768)).toEqual(utf8("kem"));
    expect(contact.getPublicKey(ContactKeyId.ED25519)).toEqual(utf8("ed"));
    expect(contact.getPublicKey(ContactKeyId.ML_DSA_87)).toEqual(utf8("mldsa"));

    expect(contact.getPublicKeyBase64(ContactKeyId.X25519)).toBe("AQID");
    expect(contact.getPublicKeyBase64(ContactKeyId.ML_KEM_768)).toBe("a2Vt");
    expect(contact.mlKey).toBe("a2Vt");
    expect(contact.edPublicKeyBase64).toBe("ZWQ=");
    expect(contact.mlDsaPublicKeyBase64).toBe("bWxkc2E=");

    expect(contact.publicKey.raw).toEqual(Uint8Array.from([1, 2, 3]));
    backing[1] = 99;
    expect(contact.getPublicKey(ContactKeyId.X25519)).toEqual(
      Uint8Array.from([1, 2, 3]),
    );
  });

  it("returns key entries in deterministic order with byte values", () => {
    const contact = createContact([
      { id: "web3:btc", publicKey: utf8("btc") },
      { id: "pq:ml-dsa-87", publicKey: utf8("mldsa") },
      { id: "classic:x25519", publicKey: utf8("x25519") },
      { id: "classic:ed25519", publicKey: utf8("ed25519") },
    ]);

    expect(contact.getPublicKeys().map(({ id }) => id)).toEqual([
      "classic:ed25519",
      "classic:x25519",
      "pq:ml-dsa-87",
      "web3:btc",
    ]);
    expect(contact.getPublicKeys().every(({ publicKey }) =>
      publicKey instanceof Uint8Array,
    )).toBe(true);
  });

  it("returns a Base64 view only through the explicit encoding methods", () => {
    const contact = createContact([
      { id: ContactKeyId.ED25519, publicKey: utf8("ed") },
      { id: "pq:future-key", publicKey: utf8("future") },
    ]);

    expect(contact.getPublicKeyBase64(ContactKeyId.ED25519)).toBe("ZWQ=");
    expect(contact.getPublicKeysBase64()).toEqual([
      { id: ContactKeyId.ED25519, publicKey: "ZWQ=" },
      { id: "pq:future-key", publicKey: "ZnV0dXJl" },
    ]);
  });

  it("preserves unknown, well-formed namespaced identifiers", () => {
    const contact = createContact([
      { id: "pq:future-signature-42", publicKey: utf8("future") },
    ]);

    expect(contact.getPublicKey("pq:future-signature-42")).toEqual(
      utf8("future"),
    );
    expect(contact.getPublicKeyBase64("pq:future-signature-42")).toBe(
      "ZnV0dXJl",
    );
    expect(contact.hasPublicKey("pq:future-signature-42")).toBe(true);
  });

  it("supports byte-native get, has, upsert, and remove operations", () => {
    const contact = createContact();

    expect(contact.getPublicKey("pq:ml-dsa-44")).toBeUndefined();
    expect(contact.getPublicKeyBase64("pq:ml-dsa-44")).toBeUndefined();
    expect(contact.hasPublicKey("pq:ml-dsa-44")).toBe(false);

    expect(contact.setPublicKey("pq:ml-dsa-44", utf8("ml44"))).toBe(contact);
    expect(contact.hasPublicKey("pq:ml-dsa-44")).toBe(true);
    expect(contact.getPublicKey("pq:ml-dsa-44")).toEqual(utf8("ml44"));
    expect(contact.getPublicKeyBase64("pq:ml-dsa-44")).toBe("bWw0NA==");

    contact.setPublicKey("pq:ml-dsa-44", utf8("new"));
    expect(contact.getPublicKey("pq:ml-dsa-44")).toEqual(utf8("new"));
    expect(contact.getPublicKeys()).toHaveLength(1);

    contact.setPublicKeyBase64("pq:ml-dsa-65", "bWw2NQ==");
    expect(contact.getPublicKey("pq:ml-dsa-65")).toEqual(utf8("ml65"));

    expect(contact.removePublicKey("pq:ml-dsa-44")).toBe(true);
    expect(contact.removePublicKey("pq:ml-dsa-44")).toBe(false);
    expect(contact.hasPublicKey("pq:ml-dsa-44")).toBe(false);
  });

  it("returns defensive copies for constructor input and all getter results", () => {
    const supplied = utf8("original");
    const contact = createContact([
      { id: "classic:x25519", publicKey: supplied },
    ]);

    supplied[0] = 0;
    expect(contact.getPublicKey("classic:x25519")).toEqual(utf8("original"));

    const single = contact.getPublicKey("classic:x25519");
    single![0] = 255;
    expect(contact.getPublicKey("classic:x25519")).toEqual(utf8("original"));

    const entries = contact.getPublicKeys();
    entries[0]!.publicKey[0] = 255;
    entries.push({ id: "web3:btc", publicKey: utf8("btc") });

    expect(contact.getPublicKeys()).toEqual([
      { id: "classic:x25519", publicKey: utf8("original") },
    ]);

    const bytesAlias = contact.getPublicKeyBytes("classic:x25519");
    bytesAlias![0] = 255;
    expect(contact.getPublicKey("classic:x25519")).toEqual(utf8("original"));
  });

  it("copies public keys supplied to setPublicKey", () => {
    const contact = createContact();
    const supplied = utf8("replacement");

    contact.setPublicKey("pq:ml-dsa-44", supplied);
    supplied[0] = 0;

    expect(contact.getPublicKey("pq:ml-dsa-44")).toEqual(utf8("replacement"));
  });

  it("rejects duplicate key IDs in constructor data", () => {
    expect(() =>
      createContact([
        { id: "classic:ed25519", publicKey: utf8("ed") },
        { id: "classic:ed25519", publicKey: utf8("new") },
      ]),
    ).toThrow(MajikContactError);
  });

  it("rejects malformed identifiers and empty or non-byte keys", () => {
    expect(() =>
      createContact([{ id: "not-namespaced", publicKey: utf8("key") }]),
    ).toThrow("namespaced");

    expect(() =>
      createContact([{ id: "pq:empty-key", publicKey: new Uint8Array() }]),
    ).toThrow("non-empty Uint8Array");

    expect(() =>
      createContact([{ id: "pq:string-key", publicKey: "a2V5" as any }]),
    ).toThrow("non-empty Uint8Array");

    const contact = createContact();
    expect(() => contact.setPublicKey("not-namespaced", utf8("key"))).toThrow(
      "namespaced",
    );
    expect(() =>
      contact.setPublicKey("pq:empty-key", new Uint8Array()),
    ).toThrow("non-empty Uint8Array");
    expect(() =>
      contact.setPublicKeyBase64("pq:invalid-base64", "not base64!"),
    ).toThrow("canonical Base64");
  });

  it("rejects malformed Base64 in legacy string fields", () => {
    expect(() =>
      new MajikContact({
        id: "legacy-contact",
        fingerprint: "legacy-fingerprint",
        publicKey: { raw: Uint8Array.from([1, 2, 3]) },
        mlKey: "not-base64",
      }),
    ).toThrow("canonical Base64");

    expect(() =>
      new MajikContact({
        id: "legacy-contact",
        fingerprint: "legacy-fingerprint",
        publicKey: { raw: Uint8Array.from([1, 2, 3]) },
        mlKey: "a2Vt",
        edPublicKeyBase64: "not-base64",
      }),
    ).toThrow("canonical Base64");
  });

  it("keeps identity identifiers stable when keys are updated or removed", async () => {
    const contact = new MajikContact({
      id: "stable-id",
      fingerprint: "stable-fingerprint",
      keys: [{ id: "classic:x25519", publicKey: utf8("x25519") }],
    });

    contact.setPublicKey("classic:x25519", utf8("replacement"));
    contact.removePublicKey("classic:x25519");

    expect(contact.id).toBe("stable-id");
    expect(contact.fingerprint).toBe("stable-fingerprint");
    await expect(contact.getAddress()).rejects.toThrow("X25519");
  });

  describe("structural Signature V2 signer adapter", () => {
    it("projects only caller-selected signing keys and preserves the structural type", () => {
      const contact = createContact([
        { id: ContactKeyId.X25519, publicKey: utf8("x25519") },
        { id: ContactKeyId.ML_KEM_768, publicKey: utf8("kem") },
        { id: ContactKeyId.ED25519, publicKey: utf8("ed") },
        { id: ContactKeyId.ML_DSA_87, publicKey: utf8("mldsa") },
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
        { id: "pq:future-signature-1", publicKey: utf8("future") },
      ]);

      expect(contact.toExpectedSignerV2(["pq:future-signature-1"])).toEqual({
        signerId: "fingerprint-001",
        keys: [
          { id: "pq:future-signature-1", publicKey: "ZnV0dXJl" },
        ],
      });
    });

    it("rejects empty, duplicate, absent, and malformed selected signer keys", () => {
      const contact = createContact([
        { id: ContactKeyId.ED25519, publicKey: utf8("ed") },
      ]);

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
      ).toThrow("does not contain");
      expect(() =>
        contact.toExpectedSignerV2(["not-namespaced"]),
      ).toThrow("valid namespaced");
    });
  });
});
