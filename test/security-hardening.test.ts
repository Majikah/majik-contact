import { describe, expect, it, vi } from "vitest";

import {
  MajikContact,
  MajikContactError,
  MajikContactGroup,
  SECURITY_LIMITS,
  normalizePhotoToBase64,
  normalizeSerializedMajikContact,
} from "../src/index.js";
import type { SerializedMajikContactV2 } from "../src/types.js";

function createContact(
  keys: readonly { id: string; publicKey: Uint8Array }[] = [
    { id: "classic:ed25519", publicKey: Uint8Array.from([1, 2, 3]) },
  ],
  meta: any = { label: "Alice" },
): MajikContact {
  return new MajikContact({
    id: "contact-001",
    fingerprint: "fingerprint-001",
    keys,
    meta,
  });
}

function createSerializedContact(): SerializedMajikContactV2 {
  return {
    schemaVersion: 2,
    id: "contact-001",
    fingerprint: "fingerprint-001",
    keys: [{ id: "classic:x25519", publicKey: "AQID" }],
    meta: { label: "Alice" },
    publicKeyBase64: "AQID",
    mlKey: "",
    edPublicKeyBase64: "",
    mlDsaPublicKeyBase64: "",
  };
}

describe("pre-release security hardening", () => {
  describe("contact key resource limits", () => {
    it("rejects too many indexed keys before storing them", () => {
      const keys = Array.from(
        { length: SECURITY_LIMITS.maxPublicKeysPerContact + 1 },
        (_, index) => ({
          id: `pq:future-key-${index}`,
          publicKey: Uint8Array.of(1),
        }),
      );

      expect(() => createContact(keys)).toThrow(/more than 64 public keys/);
    });

    it("rejects a single oversized byte key", () => {
      const bytes = new Uint8Array(SECURITY_LIMITS.maxPublicKeyBytes + 1);
      expect(() =>
        createContact([{ id: "pq:oversized", publicKey: bytes }]),
      ).toThrow(/byte limit/);
    });

    it("rejects aggregate key bytes that exceed the contact budget", () => {
      const keys = Array.from({ length: 5 }, (_, index) => ({
        id: `pq:large-key-${index}`,
        publicKey: new Uint8Array(SECURITY_LIMITS.maxPublicKeyBytes),
      }));

      expect(() => createContact(keys)).toThrow(/aggregate public-key byte limit/);
    });

    it("enforces the aggregate budget on upsert without changing the existing set", () => {
      const keys = Array.from({ length: 4 }, (_, index) => ({
        id: `pq:large-key-${index}`,
        publicKey: new Uint8Array(SECURITY_LIMITS.maxPublicKeyBytes),
      }));
      const contact = createContact(keys);

      expect(() =>
        contact.setPublicKey("pq:overflow", Uint8Array.of(1)),
      ).toThrow(/aggregate public-key byte limit/);
      expect(contact.getPublicKeys()).toHaveLength(4);
      expect(contact.hasPublicKey("pq:overflow")).toBe(false);
    });

    it("copies hostile Uint8Array subclasses without invoking overridden methods or length getters", () => {
      const hostile = Uint8Array.from([1, 2, 3]);
      Object.defineProperty(hostile, "slice", {
        value() {
          throw new Error("attacker-controlled slice invoked");
        },
      });
      Object.defineProperty(hostile, "byteLength", {
        get() {
          throw new Error("attacker-controlled byteLength invoked");
        },
      });

      const contact = createContact([
        { id: "classic:ed25519", publicKey: hostile },
      ]);

      expect(contact.getPublicKey("classic:ed25519")).toEqual(
        Uint8Array.from([1, 2, 3]),
      );
      expect(contact.getPublicKeyBase64("classic:ed25519")).toBe("AQID");
    });

    it("rejects oversized encoded keys before Base64 decoding", () => {
      const serialized = createSerializedContact();
      serialized.keys = [{
        id: "classic:x25519",
        publicKey: "A".repeat(
          4 * Math.ceil(SECURITY_LIMITS.maxPublicKeyBytes / 3) + 4,
        ),
      }];
      serialized.publicKeyBase64 = serialized.keys[0]!.publicKey;

      expect(() => normalizeSerializedMajikContact(serialized)).toThrow(
        /canonical Base64/,
      );
    });

    it("rejects oversized contact IDs and fingerprints", () => {
      expect(() =>
        new MajikContact({
          id: "x".repeat(SECURITY_LIMITS.maxContactIdLength + 1),
          fingerprint: "fingerprint",
          keys: [{ id: "classic:ed25519", publicKey: Uint8Array.of(1) }],
        }),
      ).toThrow(/Contact ID/);

      expect(() =>
        new MajikContact({
          id: "valid-id",
          fingerprint: "f".repeat(SECURITY_LIMITS.maxFingerprintLength + 1),
          keys: [{ id: "classic:ed25519", publicKey: Uint8Array.of(1) }],
        }),
      ).toThrow(/Fingerprint/);
    });

    it("rejects sparse key arrays and accessor-backed key entries without executing getters", () => {
      const sparse = new Array(1);
      expect(() =>
        new MajikContact({
          id: "contact-sparse",
          fingerprint: "fingerprint-sparse",
          keys: sparse as never,
        }),
      ).toThrow(/dense array/);

      let getterCalls = 0;
      const entry = {};
      Object.defineProperty(entry, "id", {
        enumerable: true,
        get() {
          getterCalls += 1;
          return "classic:ed25519";
        },
      });
      Object.defineProperty(entry, "publicKey", {
        enumerable: true,
        value: Uint8Array.of(1),
      });

      expect(() =>
        new MajikContact({
          id: "contact-accessor",
          fingerprint: "fingerprint-accessor",
          keys: [entry] as never,
        }),
      ).toThrow(/plain data object/);
      expect(getterCalls).toBe(0);
    });
  });

  describe("metadata and parser hardening", () => {
    it("rejects prototype-pollution property names without polluting objects", () => {
      const payload = JSON.parse(
        '{"label":"Alice","__proto__":{"polluted":true}}',
      );

      expect(() => createContact(undefined, payload)).toThrow(/forbidden property/);
      expect(({} as { polluted?: boolean }).polluted).toBeUndefined();
    });

    it("rejects constructor and prototype metadata keys", () => {
      expect(() =>
        createContact(undefined, {
          label: "Alice",
          nested: {
            constructor: { prototype: { polluted: true } },
          },
        }),
      ).toThrow(/forbidden property/);
    });

    it("rejects circular, deeply nested, and oversized metadata", () => {
      const circular: Record<string, unknown> = { label: "Alice" };
      circular.self = circular;
      expect(() => createContact(undefined, circular)).toThrow(/circular reference/);

      let deeplyNested: unknown = "value";
      for (let i = 0; i < SECURITY_LIMITS.maxMetadataDepth + 2; i += 1) {
        deeplyNested = { nested: deeplyNested };
      }
      expect(() =>
        createContact(undefined, { nested: deeplyNested }),
      ).toThrow(/nesting depth/);

      expect(() =>
        createContact(undefined, {
          label: "x".repeat(SECURITY_LIMITS.maxMetadataStringLength + 1),
        }),
      ).toThrow(/per-value size limit/);
    });

    it("rejects metadata accessors without invoking them", () => {
      let getterCalls = 0;
      const meta = { label: "Alice" };
      Object.defineProperty(meta, "secret", {
        enumerable: true,
        get() {
          getterCalls += 1;
          return "side effect";
        },
      });

      expect(() => createContact(undefined, meta)).toThrow(/plain data object/);
      expect(getterCalls).toBe(0);
    });

    it("revalidates public mutable metadata at serialization time", async () => {
      const contact = createContact();
      contact.meta = JSON.parse(
        '{"label":"Alice","__proto__":{"polluted":true}}',
      );

      await expect(contact.toJSON()).rejects.toThrow(/forbidden property/);
    });

    it("rejects serialized payload accessors before reading their values", () => {
      let getterCalls = 0;
      const payload = createSerializedContact();
      Object.defineProperty(payload, "id", {
        enumerable: true,
        get() {
          getterCalls += 1;
          return "attacker-controlled";
        },
      });

      expect(() => normalizeSerializedMajikContact(payload)).toThrow(
        /plain data object/,
      );
      expect(getterCalls).toBe(0);
    });

    it("rejects non-JSON metadata values", () => {
      expect(() =>
        createContact(undefined, {
          label: "Alice",
          callback: (() => "not JSON") as unknown as string,
        }),
      ).toThrow(/JSON-compatible/);
    });
  });

  describe("group resource limits and photo safety", () => {
    it("rejects groups with too many members and sparse member arrays", () => {
      const ids = Array.from(
        { length: SECURITY_LIMITS.maxGroupMembers + 1 },
        (_, index) => `contact-${index}`,
      );

      expect(() =>
        MajikContactGroup.create("oversized-group", "Oversized", {}, ids),
      ).toThrow(/more than 10000 members/);

      const sparse = new Array(2) as string[];
      sparse[1] = "contact-1";
      expect(() =>
        new MajikContactGroup({
          id: "sparse-group",
          meta: { name: "Sparse" },
          memberIds: sparse,
        }),
      ).toThrow(/dense array/);
    });

    it("rejects oversized contact IDs and descriptions in groups", () => {
      const group = MajikContactGroup.create("team", "Team");
      expect(() =>
        group.addMember("x".repeat(SECURITY_LIMITS.maxContactIdLength + 1)),
      ).toThrow(/must not exceed 256 characters/);

      expect(() =>
        group.updateDescription(
          "x".repeat(SECURITY_LIMITS.maxGroupDescriptionLength + 1),
        ),
      ).toThrow(/must not exceed 4096 characters/);
    });

    it("keeps batch membership updates atomic when input is oversized", () => {
      const group = MajikContactGroup.create("team", "Team", {}, ["existing"]);
      const oversized = Array.from(
        { length: SECURITY_LIMITS.maxGroupMembers + 1 },
        (_, index) => `contact-${index}`,
      );

      expect(() => group.addMembers(oversized)).toThrow(/more than 10000 members/);
      expect(group.listMemberIds()).toEqual(["existing"]);
    });

    it("rejects active SVG data URLs and remote photo URLs", async () => {
      await expect(
        normalizePhotoToBase64(
          "data:image/svg+xml;base64,PHN2Zz48L3N2Zz4=",
        ),
      ).rejects.toThrow(/raster image/);

      const fetchSpy = vi.spyOn(globalThis, "fetch");
      await expect(
        normalizePhotoToBase64("https://example.com/avatar.png"),
      ).rejects.toThrow(/not fetched automatically/);
      expect(fetchSpy).not.toHaveBeenCalled();
      fetchSpy.mockRestore();
    });

    it("rejects photo bytes and data URLs over the configured limit", async () => {
      const tooLarge = new Uint8Array(SECURITY_LIMITS.maxGroupPhotoBytes + 1);
      await expect(normalizePhotoToBase64(tooLarge)).rejects.toThrow(/5 MiB/);

      const tooLargeBase64 = "A".repeat(
        4 * Math.ceil(SECURITY_LIMITS.maxGroupPhotoBytes / 3) + 4,
      );
      await expect(
        normalizePhotoToBase64(`data:image/png;base64,${tooLargeBase64}`),
      ).rejects.toThrow(/exceeds the photo-size limit/);
    });

    it("uses only the supplied typed-array view, not the entire backing buffer", async () => {
      const backing = Uint8Array.from([255, 1, 2, 3, 255]);
      const view = backing.subarray(1, 4);

      await expect(normalizePhotoToBase64(view)).resolves.toBe(
        "data:image/jpeg;base64,AQID",
      );
    });

    it("invalidates stale asynchronous photo reads after clearPhoto", async () => {
      const group = MajikContactGroup.create("photo-race", "Photo race");
      const blob = new Blob([Uint8Array.from([1, 2, 3])], {
        type: "image/png",
      });
      let finishRead!: (value: ArrayBuffer) => void;
      Object.defineProperty(blob, "arrayBuffer", {
        value: () =>
          new Promise<ArrayBuffer>((resolve) => {
            finishRead = resolve;
          }),
      });

      const pending = group.setPhoto(blob);
      group.clearPhoto();
      finishRead(Uint8Array.from([1, 2, 3]).buffer);
      await pending;

      expect(group.hasPhoto()).toBe(false);
      expect(group.toJSON().meta.photoBase64).toBeNull();
    });

    it("revalidates a group's publicly mutable photo metadata before serialization", () => {
      const group = MajikContactGroup.create("photo-meta", "Photo metadata");
      group.meta.photoBase64 = "data:image/svg+xml;base64,PHN2Zz4=";

      expect(() => group.toJSON()).toThrow(/raster image/);
    });

    it("keeps intersection membership unchanged when a later group argument is invalid", () => {
      const group = MajikContactGroup.create(
        "intersection-source",
        "Intersection source",
        {},
        ["alice", "bob"],
      );
      const valid = MajikContactGroup.create("valid", "Valid", {}, ["alice"]);

      expect(() =>
        group.intersectWith(valid, {} as MajikContactGroup),
      ).toThrow(/not a MajikContactGroup/);
      expect(group.listMemberIds()).toEqual(["alice", "bob"]);
    });
  });
});
