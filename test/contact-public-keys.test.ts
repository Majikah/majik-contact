import { describe, expect, it } from "vitest";

import { MajikContact } from "../src/contacts/majik-contact";
import { ContactKeyId } from "../src/key-id";
import { MajikContactError } from "../src/errors";
import type { MajikContactDataV2 } from "../src/types";
import { base64ToUint8Array } from "../src/utils";

function createContact(
  encodedKeys: readonly { id: string; publicKey: string }[] = [],
): MajikContact {
  const data: MajikContactDataV2 = {
    id: "contact-001",
    fingerprint: "fingerprint-001",
    keys: encodedKeys.map(({ id, publicKey }) => ({
      id,
      publicKey: base64ToUint8Array(publicKey),
    })),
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

  it("constructs contacts from raw-byte indexed data", () => {
    const contact = MajikContact.create({
      id: "contact-002",
      fingerprint: "fingerprint-002",
      keys: [
        { id: ContactKeyId.ED25519, publicKey: Uint8Array.from([101, 100]) },
        { id: "pq:future-signature-1", publicKey: Uint8Array.from([102, 117, 116, 117, 114, 101]) },
      ],
    });

    expect(contact.id).toBe("contact-002");
    expect(contact.getPublicKey(ContactKeyId.ED25519)).toEqual(
      Uint8Array.from([101, 100]),
    );
    expect(contact.getPublicKeyBase64(ContactKeyId.ED25519)).toBe("ZWQ=");
    expect(contact.hasPublicKey("pq:future-signature-1")).toBe(true);
  });

  it("maps legacy fixed fields into the byte-native indexed collection", () => {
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
    expect(contact.getPublicKey(ContactKeyId.ML_KEM_768)).toEqual(
      Uint8Array.from([107, 101, 109]),
    );
    expect(contact.getPublicKey(ContactKeyId.ED25519)).toEqual(
      Uint8Array.from([101, 100]),
    );
    expect(contact.getPublicKey(ContactKeyId.ML_DSA_87)).toEqual(
      Uint8Array.from([109, 108, 100, 115, 97]),
    );

    expect(contact.getPublicKeyBase64(ContactKeyId.X25519)).toBe("AQID");
    expect(contact.getPublicKeyBase64(ContactKeyId.ML_KEM_768)).toBe("a2Vt");
    expect(contact.getPublicKeyBase64(ContactKeyId.ED25519)).toBe("ZWQ=");
    expect(contact.getPublicKeyBase64(ContactKeyId.ML_DSA_87)).toBe("bWxkc2E=");

    expect(contact.publicKey.raw).toEqual(Uint8Array.from([1, 2, 3]));
    expect(contact.mlKey).toBe("a2Vt");
    expect(contact.edPublicKeyBase64).toBe("ZWQ=");
    expect(contact.mlDsaPublicKeyBase64).toBe("bWxkc2E=");

    // The contact owns a copy and does not include bytes outside the view.
    backing[1] = 99;
    expect(contact.getPublicKey(ContactKeyId.X25519)).toEqual(
      Uint8Array.from([1, 2, 3]),
    );
  });

  it("returns raw-byte keys in deterministic identifier order", () => {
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
    expect(contact.getPublicKeys()[0]!.publicKey).toBeInstanceOf(Uint8Array);
  });

  it("preserves unknown, well-formed namespaced identifiers", () => {
    const contact = createContact([
      { id: "pq:future-signature-42", publicKey: "ZnV0dXJl" },
    ]);

    expect(contact.getPublicKey("pq:future-signature-42")).toEqual(
      Uint8Array.from([102, 117, 116, 117, 114, 101]),
    );
    expect(contact.getPublicKeyBase64("pq:future-signature-42")).toBe("ZnV0dXJl");
    expect(contact.hasPublicKey("pq:future-signature-42")).toBe(true);
  });

  it("supports raw-byte get, has, upsert, and remove operations", () => {
    const contact = createContact();
    const firstValue = base64ToUint8Array("bWw0NA==");

    expect(contact.getPublicKey("pq:ml-dsa-44")).toBeUndefined();
    expect(contact.hasPublicKey("pq:ml-dsa-44")).toBe(false);

    expect(contact.setPublicKey("pq:ml-dsa-44", firstValue)).toBe(contact);
    firstValue[0] = 0;
    expect(contact.hasPublicKey("pq:ml-dsa-44")).toBe(true);
    expect(contact.getPublicKeyBase64("pq:ml-dsa-44")).toBe("bWw0NA==");

    // Explicit Base64 input is decoded and stored as raw bytes.
    contact.setPublicKeyBase64("pq:ml-dsa-44", "c2V2ZW50eQ==");
    expect(contact.getPublicKey("pq:ml-dsa-44")).toEqual(
      Uint8Array.from([115, 101, 118, 101, 110, 116, 121]),
    );
    expect(contact.getPublicKeyBase64("pq:ml-dsa-44")).toBe("c2V2ZW50eQ==");

    // Setting an existing identifier replaces the value, not the entry.
    contact.setPublicKey("pq:ml-dsa-44", base64ToUint8Array("bmV3"));
    expect(contact.getPublicKeyBase64("pq:ml-dsa-44")).toBe("bmV3");
    expect(contact.getPublicKeys()).toHaveLength(1);

    expect(contact.removePublicKey("pq:ml-dsa-44")).toBe(true);
    expect(contact.removePublicKey("pq:ml-dsa-44")).toBe(false);
    expect(contact.hasPublicKey("pq:ml-dsa-44")).toBe(false);
  });

  it("returns defensive copies from both byte getters and Base64 export helpers", () => {
    const contact = createContact([
      { id: "classic:x25519", publicKey: "AQID" },
    ]);

    const entries = contact.getPublicKeys();
    entries[0]!.publicKey[0] = 4;
    entries.push({
      id: "web3:btc",
      publicKey: Uint8Array.from([98, 116, 99]),
    });

    expect(contact.getPublicKeysBase64()).toEqual([
      { id: "classic:x25519", publicKey: "AQID" },
    ]);

    const bytes = contact.getPublicKey("classic:x25519");
    expect(bytes).toEqual(Uint8Array.from([1, 2, 3]));
    bytes![0] = 255;

    expect(contact.getPublicKey("classic:x25519")).toEqual(
      Uint8Array.from([1, 2, 3]),
    );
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

  it("rejects invalid identifiers, empty byte arrays, and invalid Base64 boundaries", () => {
    expect(() =>
      createContact([{ id: "not-namespaced", publicKey: "a2V5" }]),
    ).toThrow("namespaced");

    expect(() =>
      new MajikContact({
        id: "empty-key",
        fingerprint: "empty-key-fingerprint",
        keys: [{ id: "pq:empty-key", publicKey: new Uint8Array() }],
      }),
    ).toThrow("non-empty Uint8Array");

    const contact = createContact();
    expect(() =>
      contact.setPublicKey("not-namespaced", Uint8Array.from([1])),
    ).toThrow("namespaced");
    expect(() =>
      contact.setPublicKey("pq:empty-key", new Uint8Array()),
    ).toThrow("non-empty Uint8Array");
    expect(() =>
      contact.setPublicKey("pq:wrong-type", "a2V5" as unknown as Uint8Array),
    ).toThrow("Uint8Array");
    expect(() =>
      contact.setPublicKeyBase64("pq:invalid-base64", "not base64!"),
    ).toThrow("canonical Base64");

    expect(() =>
      new MajikContact({
        id: "legacy-invalid-key",
        fingerprint: "legacy-invalid-fingerprint",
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
      keys: [{ id: "classic:x25519", publicKey: base64ToUint8Array("eDI1NTE5") }],
    });

    contact.setPublicKey("classic:x25519", base64ToUint8Array("bmV3"));
    contact.removePublicKey("classic:x25519");

    expect(contact.id).toBe("stable-id");
    expect(contact.fingerprint).toBe("stable-fingerprint");
    await expect(contact.getAddress()).rejects.toThrow("X25519");
  });

  describe("structural Signature V2 signer adapter", () => {
    it("projects only caller-selected signing keys as Base64 and preserves the structural type", () => {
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

    it("rejects empty, duplicate, and absent selected signer keys", () => {
      const contact = createContact([
        { id: ContactKeyId.ED25519, publicKey: "ZWQ=" },
        { id: ContactKeyId.ML_DSA_87, publicKey: "bWxkc2E=" },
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
        contact.toExpectedSignerV2(["pq:future-signature-404"]),
      ).toThrow("does not contain");
    });
  });
});
