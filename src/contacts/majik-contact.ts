/* -------------------------------
 * Types
 * ------------------------------- */

import { MajikContactError } from "../errors.js";
import { ContactKeyId } from "../key-id.js";
import {
  ContactPublicKeyEntry,
  ContactExpectedSignerV2,
  SerializedContactPublicKeyEntry,
  MajikContactCardV2,
  MajikContactData,
  MajikContactDataV2,
  MajikContactMeta,
  MajikMessageIdentityJSON,
  MajikKeyAddress,
  SerializedMajikContactV1,
  SerializedMajikContactV2,
  X25519RawKey,
} from "../types.js";
import {
  normalizeMajikContactCard,
  normalizeSerializedMajikContact,
} from "../serialization.js";
import { arrayToBase64, base64ToArrayBuffer, base64ToUint8Array } from "../utils.js";
import { SECURITY_LIMITS } from "../security-limits.js";
import {
  assertBoundedIdentityString,
  cloneContactMetadata,
  copyUint8Array,
  estimateBase64DecodedBytes,
  isDenseDataArray,
  isPlainDataRecord,
} from "../security.js";

/* -------------------------------
 * MajikContact Class
 * ------------------------------- */

const CONTACT_KEY_ID_PATTERN =
  /^[a-z][a-z0-9-]{0,31}:[a-z0-9][a-z0-9._-]{0,95}$/;

function isContactKeyId(value: string): boolean {
  return value.length <= 128 && CONTACT_KEY_ID_PATTERN.test(value);
}

/** Returns true only for non-empty canonical RFC 4648 Base64 strings. */
function isCanonicalBase64(value: string): boolean {
  try {
    if (value.length === 0) return false;
    const bytes = new Uint8Array(base64ToArrayBuffer(value));
    return bytes.byteLength > 0 && arrayToBase64(bytes) === value;
  } catch {
    return false;
  }
}

/**
 * Represents a cryptographic contact identity.
 *
 * `MajikContact` stores the public identity material required to identify and
 * communicate with a peer, together with user-defined metadata and contact
 * status.
 *
 * A contact is identified by its application-level `id`, public-key
 * fingerprint, and an algorithm-indexed collection of public keys. Known and
 * future namespaced key identifiers can be represented without changing the
 * contact model. Live instances store public keys as raw `Uint8Array` bytes;
 * Base64 is used only at serialized and explicitly encoded API boundaries.
 * Contact does not implement cryptographic operations or validate whether a
 * stored key is trusted.
 *
 * @typeParam TMeta - Metadata shape associated with the contact. It must extend
 * {@link MajikContactMeta} and may contain additional application-specific
 * fields.
 *
 * @remarks
 * The class is intentionally mutable at the metadata/status level so that
 * consumers can update labels, notes, and blocking state without replacing
 * the contact instance.
 *
 * Static and instance method surfaces are frozen after the class definition.
 *
 * @example
 * ```ts
 * import { ContactKeyId, MajikContact } from "@majikah/majik-contact";
 *
 * const contact = new MajikContact({
 *   id: "user-uuid",
 *   fingerprint: "existing-identity-fingerprint",
 *   keys: [
 *     { id: ContactKeyId.X25519, publicKey: x25519PublicKeyBytes },
 *     { id: ContactKeyId.ML_KEM_768, publicKey: mlKem768PublicKeyBytes },
 *     { id: ContactKeyId.ED25519, publicKey: ed25519PublicKeyBytes },
 *     { id: ContactKeyId.ML_DSA_87, publicKey: mlDsa87PublicKeyBytes },
 *   ],
 *   meta: { label: "Alice", notes: "Met at the conference" },
 * });
 *
 * contact.updateLabel("Alice (Lead Engineer)");
 * contact.block();
 * ```
 */
export class MajikContact<TMeta extends MajikContactMeta = MajikContactMeta> {
  /**
   * Application-level identifier for the contact.
   *
   * This value is required to be a non-empty string and is independent of the
   * cryptographic public-key material.
   */
  public readonly id: string;

  /**
   * Canonical algorithm-indexed public-key collection.
   *
   * Raw key bytes are the single source of truth. Base64 is produced only
   * when data crosses a serialization or explicitly encoded API boundary.
   */
  #publicKeys = new Map<string, Uint8Array>();

  /**
   * Human- or application-readable fingerprint identifying the contact's
   * cryptographic identity.
   *
   * This value is required to be a non-empty string.
   */
  public readonly fingerprint: string;

  /**
   * Legacy X25519 public-key wrapper.
   *
   * @deprecated Use `getPublicKey(ContactKeyId.X25519)`.
   */
  get publicKey(): X25519RawKey {
    const raw = this.getPublicKeyBytes(ContactKeyId.X25519);
    if (!raw) {
      throw new MajikContactError(
        "Contact does not contain an X25519 public key",
      );
    }
    return { raw };
  }

  /**
   * Legacy Base64 ML-KEM-768 public-key accessor.
   *
   * @deprecated Use `getPublicKeyBase64(ContactKeyId.ML_KEM_768)` when
   * the legacy Base64 representation is required.
   */
  get mlKey(): string {
    return this.getPublicKeyBase64(ContactKeyId.ML_KEM_768) ?? "";
  }

  /**
   * Legacy Base64 Ed25519 public-key accessor.
   *
   * @deprecated Use `getPublicKeyBase64(ContactKeyId.ED25519)` when
   * the legacy Base64 representation is required.
   */
  get edPublicKeyBase64(): string {
    return this.getPublicKeyBase64(ContactKeyId.ED25519) ?? "";
  }

  /**
   * Legacy Base64 ML-DSA-87 public-key accessor.
   *
   * @deprecated Use `getPublicKeyBase64(ContactKeyId.ML_DSA_87)` when
   * the legacy Base64 representation is required.
   */
  get mlDsaPublicKeyBase64(): string {
    return this.getPublicKeyBase64(ContactKeyId.ML_DSA_87) ?? "";
  }

  /**
   * Mutable metadata attached to the contact.
   *
   * The metadata includes the base contact fields defined by
   * {@link MajikContactMeta} and may contain application-specific properties
   * through `TMeta`.
   */
  public meta: TMeta;

  /**
   * Cached Majikah registration state.
   *
   * `undefined` means that the registration state has not been established,
   * `true` means the contact is registered, and `false` means the contact is
   * known not to be registered.
   *
   * @internal
   */
  private majikah_registered?: boolean;

  /**
   * Creates a new contact from validated contact data.
   *
   * Metadata defaults are applied automatically for omitted fields.
   *
   * @param data - Raw-byte algorithm-indexed V2 data or legacy fixed-field V1 constructor data.
   *
   * @throws {@link MajikContactError}
   * Thrown when identity fields or supplied public-key entries are invalid.
   *
   * @remarks
   * The legacy {@link MajikContactData} constructor path remains available for
   * Majik Key and existing applications. New code should pass
   * {@link MajikContactDataV2}, whose indexed keys contain raw Uint8Array bytes.
   *
   * @example
   * ```ts
   * const contact = new MajikContact({
   *   id: "user-uuid",
   *   publicKey,
   *   mlKey: "ml-kem-public-key",
   *   fingerprint: "fingerprint",
   *   meta: {
   *     label: "Alice",
   *   },
   * });
   * ```
   */
  constructor(
    data: MajikContactData<TMeta> | MajikContactDataV2<TMeta>,
  ) {
    if (!isPlainDataRecord(data)) {
      throw new MajikContactError("Contact input must be a plain data object");
    }
    const contactData =
      data as MajikContactData<TMeta> | MajikContactDataV2<TMeta>;
    this.assertId(contactData.id);
    this.assertFingerprint(contactData.fingerprint);

    if ("keys" in contactData) {
      this.initializePublicKeys(contactData.keys);
    } else {
      const x25519 = this.assertPublicKey(contactData.publicKey);
      this.assertMLKey(contactData.mlKey);

      this.#publicKeys.set(ContactKeyId.X25519, copyUint8Array(x25519));
      this.addInitialPublicKey(ContactKeyId.ML_KEM_768, contactData.mlKey);

      if (contactData.edPublicKeyBase64) {
        this.addInitialPublicKey(
          ContactKeyId.ED25519,
          contactData.edPublicKeyBase64,
        );
      }
      if (contactData.mlDsaPublicKeyBase64) {
        this.addInitialPublicKey(
          ContactKeyId.ML_DSA_87,
          contactData.mlDsaPublicKeyBase64,
        );
      }
    }

    if (
      contactData.majikah_registered !== undefined &&
      typeof contactData.majikah_registered !== "boolean"
    ) {
      throw new MajikContactError("Majikah registration status must be a boolean");
    }

    this.id = contactData.id;
    this.fingerprint = contactData.fingerprint;
    this.majikah_registered = contactData.majikah_registered;

    const suppliedMeta = cloneContactMetadata<TMeta>(contactData.meta);
    this.meta = {
      label: "",
      notes: "",
      blocked: false,
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString(),
      ...suppliedMeta,
    } as TMeta;
  }

  /**
   * Validates and copies a V2 collection into the contact's canonical map.
   * Duplicate identifiers are rejected rather than silently overwritten.
   */
  private initializePublicKeys(entries: readonly ContactPublicKeyEntry[]): void {
    if (!isDenseDataArray(entries)) {
      this.fail(
        "Contact public keys must be provided as a dense array",
        "INVALID_PUBLIC_KEYS",
        "keys",
      );
    }
    if (entries.length > SECURITY_LIMITS.maxPublicKeysPerContact) {
      this.fail(
        `Contact cannot contain more than ${SECURITY_LIMITS.maxPublicKeysPerContact} public keys`,
        "TOO_MANY_PUBLIC_KEYS",
        "keys",
      );
    }

    let totalBytes = 0;
    for (const entry of entries) {
      if (!entry || typeof entry !== "object") {
        this.fail(
          "Each contact public key must be an object",
          "INVALID_PUBLIC_KEY_ENTRY",
          "keys",
        );
      }
      if (!isPlainDataRecord(entry)) {
        this.fail(
          "Each contact public-key entry must be a plain data object",
          "INVALID_PUBLIC_KEY_ENTRY",
          "keys",
        );
      }
      const publicKey = this.validatePublicKeyBytes(entry.id, entry.publicKey);
      totalBytes += publicKey.byteLength;
      if (totalBytes > SECURITY_LIMITS.maxTotalPublicKeyBytes) {
        this.fail(
          "Contact exceeds the aggregate public-key byte limit",
          "PUBLIC_KEYS_TOO_LARGE",
          "keys",
        );
      }
      if (this.#publicKeys.has(entry.id)) {
        this.fail(
          `Duplicate public-key identifier: ${entry.id}`,
          "DUPLICATE_PUBLIC_KEY",
          "keys",
        );
      }
      this.#publicKeys.set(entry.id, publicKey);
    }
  }

  /** Decode legacy fixed-field Base64 data into the byte-native key map. */
  private addInitialPublicKey(id: string, publicKeyBase64: string): void {
    this.#publicKeys.set(id, this.decodePublicKeyBase64(id, publicKeyBase64));
  }

  /** Validate a namespaced identifier and non-empty raw public-key bytes. */
  private validatePublicKeyBytes(id: string, publicKey: Uint8Array): Uint8Array {
    if (typeof id !== "string" || !isContactKeyId(id)) {
      this.fail(
        "Public-key identifier must be a valid namespaced string",
        "INVALID_PUBLIC_KEY_ID",
        "keys",
      );
    }

    let copied: Uint8Array;
    try {
      copied = copyUint8Array(publicKey);
    } catch {
      this.fail(
        `Public key for ${id} must be a non-empty Uint8Array`,
        "INVALID_PUBLIC_KEY_VALUE",
        "keys",
      );
    }

    if (copied.byteLength > SECURITY_LIMITS.maxPublicKeyBytes) {
      this.fail(
        `Public key for ${id} exceeds the ${SECURITY_LIMITS.maxPublicKeyBytes}-byte limit`,
        "PUBLIC_KEY_TOO_LARGE",
        "keys",
      );
    }
    return copied;
  }

  /** Validate and decode a serialized Base64 key before storing it in memory. */
  private decodePublicKeyBase64(id: string, publicKeyBase64: string): Uint8Array {
    if (typeof id !== "string" || !isContactKeyId(id)) {
      this.fail(
        "Public-key identifier must be a valid namespaced string",
        "INVALID_PUBLIC_KEY_ID",
        "keys",
      );
    }
    if (
      typeof publicKeyBase64 !== "string" ||
      publicKeyBase64.length === 0 ||
      publicKeyBase64.length > 4 * Math.ceil(SECURITY_LIMITS.maxPublicKeyBytes / 3) ||
      estimateBase64DecodedBytes(publicKeyBase64) > SECURITY_LIMITS.maxPublicKeyBytes
    ) {
      this.fail(
        `Public key for ${id} must be a non-empty Base64 string within the size limit`,
        "INVALID_PUBLIC_KEY_VALUE",
        "keys",
      );
    }
    if (!isCanonicalBase64(publicKeyBase64)) {
      this.fail(
        `Public key for ${id} must be canonical Base64`,
        "INVALID_PUBLIC_KEY_ENCODING",
        "keys",
      );
    }
    return base64ToUint8Array(publicKeyBase64);
  }

  /**
   * Returns a defensive copy of the raw public-key bytes for an identifier.
   *
   * The returned bytes are suitable for cryptographic APIs. Base64 conversion
   * is explicit through `getPublicKeyBase64()`.
   *
   * @param id - Known or future namespaced key identifier.
   * @returns A fresh byte array, or `undefined` when the key is absent.
   */
  getPublicKey(id: string): Uint8Array | undefined {
    if (typeof id !== "string" || !isContactKeyId(id)) {
      throw new MajikContactError(
        "Public-key identifier must be a valid namespaced string",
      );
    }
    const stored = this.#publicKeys.get(id);
    return stored === undefined ? undefined : copyUint8Array(stored);
  }

  /**
   * Returns a Base64-encoded public key for an identifier.
   *
   * Use this at JSON, wire, or other string-encoding boundaries. In-memory
   * cryptographic operations should use `getPublicKey()`.
   *
   * @param id - Known or future namespaced key identifier.
   * @returns Canonical Base64, or `undefined` when the key is absent.
   */
  getPublicKeyBase64(id: string): string | undefined {
    const bytes = this.getPublicKey(id);
    return bytes === undefined ? undefined : arrayToBase64(bytes);
  }

  /**
   * Returns all raw public keys in deterministic identifier order.
   *
   * The returned list, entry objects, and byte arrays are defensive copies.
   */
  getPublicKeys(): ContactPublicKeyEntry[] {
    return [...this.#publicKeys.entries()]
      .sort(([left], [right]) =>
        left < right ? -1 : left > right ? 1 : 0,
      )
      .map(([id, publicKey]) => ({
        id: id as ContactPublicKeyEntry["id"],
        publicKey: copyUint8Array(publicKey),
      }));
  }

  /**
   * Returns all public keys encoded as canonical Base64 strings.
   *
   * This representation is intended for serialization and wire formats.
   */
  getPublicKeysBase64(): SerializedContactPublicKeyEntry[] {
    return [...this.#publicKeys.entries()]
      .sort(([left], [right]) =>
        left < right ? -1 : left > right ? 1 : 0,
      )
      .map(([id, publicKey]) => ({ id, publicKey: arrayToBase64(publicKey) }));
  }

  /**
   * Build a structural V2 expected-signer descriptor for caller-selected
   * signature algorithms.
   *
   * The return shape is intentionally compatible with Majik Signature's
   * `ExpectedSignerV2` without importing Majik Signature or Majik Key into
   * this package. Pass the algorithm IDs supported by your Signature version
   * (for example, `KeyId.ED25519` and `KeyId.ML_DSA_87`).
   *
   * Only the requested IDs are projected. Contact keys used for KEM,
   * key-agreement, wallet, or unrelated purposes are not selected implicitly.
   * The contact itself is not a trust authority: call this on a contact whose
   * fingerprint and public keys came from a source your application trusts.
   *
   * @typeParam TKeyId - The caller's key identifier type, such as Majik Key's
   * `KeyId` union. The generic is retained for structural TypeScript
   * compatibility with the caller's expected-signer type.
   * @param algorithms - Non-empty, unique algorithm identifiers to include.
   * @returns A detached descriptor with sorted Base64 public-key entries.
   * @throws {@link MajikContactError} When an identifier is invalid or
   * duplicated, the list is empty, or a requested key is missing or malformed.
   *
   * @example
   * ```ts
   * import { KeyId } from "@majikah/majik-key";
   * import type { ExpectedSignerV2 } from "@majikah/majik-signature";
   *
   * const expectedSigner: ExpectedSignerV2 = contact.toExpectedSignerV2([
   *   KeyId.ED25519,
   *   KeyId.ML_DSA_87,
   * ]);
   *
   * const result = await MajikSignature.verify(content, signature, expectedSigner);
   * ```
   */
  toExpectedSignerV2<TKeyId extends string>(
    algorithms: readonly TKeyId[],
  ): ContactExpectedSignerV2<TKeyId> {
    if (
      !isDenseDataArray(algorithms) ||
      algorithms.length === 0 ||
      algorithms.length > SECURITY_LIMITS.maxPublicKeysPerContact
    ) {
      throw new MajikContactError(
        "At least one expected-signer algorithm identifier is required",
      );
    }

    const seen = new Set<string>();
    const keys: Array<{ id: TKeyId; publicKey: string }> = [];

    for (const id of algorithms) {
      if (typeof id !== "string" || !isContactKeyId(id)) {
        throw new MajikContactError(
          "Expected-signer algorithm identifiers must be valid namespaced strings",
        );
      }
      if (seen.has(id)) {
        throw new MajikContactError(
          `Duplicate expected-signer algorithm identifier: ${id}`,
        );
      }

      const publicKey = this.getPublicKeyBase64(id);
      if (publicKey === undefined) {
        throw new MajikContactError(
          `Contact does not contain the requested signer public key: ${id}`,
        );
      }

      seen.add(id);
      keys.push({ id: id as TKeyId, publicKey });
    }

    keys.sort((left, right) =>
      left.id < right.id ? -1 : left.id > right.id ? 1 : 0,
    );

    return {
      signerId: this.fingerprint,
      keys,
    };
  }

  /** Returns whether this contact contains the specified public-key identifier. */
  hasPublicKey(id: string): boolean {
    if (typeof id !== "string" || !isContactKeyId(id)) {
      throw new MajikContactError(
        "Public-key identifier must be a valid namespaced string",
      );
    }
    return this.#publicKeys.has(id);
  }

  /**
   * Returns the raw public-key bytes for an identifier.
   *
   * @deprecated `getPublicKey()` now returns the same defensive byte-array
   * representation directly.
   */
  getPublicKeyBytes(id: string): Uint8Array | undefined {
    return this.getPublicKey(id);
  }

  /**
   * Adds or replaces a public key using raw bytes.
   *
   * The supplied bytes are copied into the contact. Existing identifiers are
   * updated in place, and the contact fingerprint and ID are not recalculated.
   *
   * @returns The same contact instance for chaining.
   */
  setPublicKey(id: string, publicKey: Uint8Array): this {
    const copied = this.validatePublicKeyBytes(id, publicKey);
    const existingBytes = this.#publicKeys.get(id)?.byteLength ?? 0;
    const nextTotal =
      this.getTotalPublicKeyBytes() - existingBytes + copied.byteLength;
    if (nextTotal > SECURITY_LIMITS.maxTotalPublicKeyBytes) {
      throw new MajikContactError("Contact exceeds the aggregate public-key byte limit");
    }
    this.#publicKeys.set(id, copied);
    return this;
  }

  /**
   * Adds or replaces a public key supplied as canonical Base64.
   *
   * Prefer `setPublicKey()` when the caller already has raw key bytes.
   *
   * @returns The same contact instance for chaining.
   */
  setPublicKeyBase64(id: string, publicKeyBase64: string): this {
    return this.setPublicKey(
      id,
      this.decodePublicKeyBase64(id, publicKeyBase64),
    );
  }

  /**
   * Removes one public key without changing the contact ID or fingerprint.
   *
   * @returns `true` when an entry was removed; otherwise `false`.
   */
  /** @internal Returns the current aggregate key byte count. */
  private getTotalPublicKeyBytes(): number {
    let total = 0;
    for (const key of this.#publicKeys.values()) total += key.byteLength;
    return total;
  }

  removePublicKey(id: string): boolean {
    if (typeof id !== "string" || !isContactKeyId(id)) {
      throw new MajikContactError(
        "Public-key identifier must be a valid namespaced string",
      );
    }
    return this.#publicKeys.delete(id);
  }

  /**
   * Creates a contact from the algorithm-indexed data model.
   *
   * @typeParam TMeta - Application-specific contact metadata.
   * @param data - Identity fields and the indexed public-key collection.
   */
  static create<TMeta extends MajikContactMeta = MajikContactMeta>(
    data: MajikContactDataV2<TMeta>,
  ): MajikContact<TMeta>;

  /**
   * Creates a contact through the legacy fixed-field factory.
   *
   * @deprecated Prefer the object-based `create(data)` overload.
   */
  static create<TMeta extends MajikContactMeta = MajikContactMeta>(
    id: string,
    publicKey: X25519RawKey,
    mlKey: string,
    fingerprint: string,
    meta?: Partial<TMeta>,
    edPublicKeyBase64?: string,
    mlDsaPublicKeyBase64?: string,
  ): MajikContact<TMeta>;

  static create<TMeta extends MajikContactMeta = MajikContactMeta>(
    dataOrId: MajikContactDataV2<TMeta> | string,
    publicKey?: X25519RawKey,
    mlKey?: string,
    fingerprint?: string,
    meta?: Partial<TMeta>,
    edPublicKeyBase64?: string,
    mlDsaPublicKeyBase64?: string,
  ): MajikContact<TMeta> {
    if (typeof dataOrId !== "string") {
      return new MajikContact<TMeta>(dataOrId);
    }

    if (!publicKey || typeof mlKey !== "string" || typeof fingerprint !== "string") {
      throw new MajikContactError(
        "Legacy create() requires id, publicKey, mlKey, and fingerprint",
      );
    }

    return new MajikContact<TMeta>({
      id: dataOrId,
      publicKey,
      mlKey,
      fingerprint,
      meta,
      edPublicKeyBase64,
      mlDsaPublicKeyBase64,
    });
  }

  /**
   * Throws a contact-specific error.
   *
   * This hook exists so subclasses can customize validation failure handling.
   *
   * @param message - Human-readable validation error message.
   * @param _code - Validation error code reserved for the error-handling layer.
   * @param _field - Optional field associated with the validation failure.
   *
   * @throws {@link MajikContactError}
   */
  protected fail(message: string, _code: string, _field?: string): never {
    throw new MajikContactError(message);
  }

  /**
   * Validates a contact identifier.
   *
   * @param id - Identifier to validate.
   *
   * @throws {@link MajikContactError}
   * Thrown when the identifier is not a non-empty string.
   */
  protected assertId(id: string) {
    try {
      assertBoundedIdentityString(
        id,
        "Contact ID",
        SECURITY_LIMITS.maxContactIdLength,
      );
    } catch (error) {
      this.fail(
        error instanceof Error ? error.message : "Contact ID is invalid",
        "INVALID_ID",
        "id",
      );
    }
  }

  /**
   * Validates post-quantum ML key material.
   *
   * @param key - ML key value to validate.
   *
   * @throws {@link MajikContactError}
   * Thrown when the key is not a non-empty string.
   */
  protected assertMLKey(key: string) {
    if (
      !key ||
      typeof key !== "string" ||
      key.length > 4 * Math.ceil(SECURITY_LIMITS.maxPublicKeyBytes / 3)
    ) {
      this.fail(
        "ML Key must be a non-empty string within the Base64 size limit",
        "INVALID_ML_KEY",
        "mlKey",
      );
    }
  }

  /**
   * Validates X25519 public-key material.
   *
   * The legacy constructor requires a non-empty `{ raw: Uint8Array }` value.
   * A type-only CryptoKey marker is not sufficient because Contact stores and
   * serializes portable public-key bytes rather than live CryptoKey objects.
   *
   * @param key - Public-key wrapper to validate.
   *
   * @throws {@link MajikContactError}
   * Thrown when the supplied value is not a supported public-key structure.
   */
  protected assertPublicKey(key: X25519RawKey): Uint8Array {
    if (!isPlainDataRecord(key)) {
      this.fail(
        "Invalid public key: expected a plain { raw: Uint8Array } object",
        "INVALID_PUBLIC_KEY",
        "publicKey",
      );
    }

    const descriptor = Object.getOwnPropertyDescriptor(key, "raw");
    const raw = descriptor && "value" in descriptor ? descriptor.value : undefined;
    if (!(raw instanceof Uint8Array)) {
      this.fail(
        "Invalid public key: expected a non-empty raw Uint8Array",
        "INVALID_PUBLIC_KEY",
        "publicKey",
      );
    }

    let copied: Uint8Array;
    try {
      copied = copyUint8Array(raw);
    } catch {
      this.fail(
        "Invalid public key: expected a non-empty raw Uint8Array",
        "INVALID_PUBLIC_KEY",
        "publicKey",
      );
    }
    if (copied.byteLength > SECURITY_LIMITS.maxPublicKeyBytes) {
      this.fail(
        `X25519 public key exceeds the ${SECURITY_LIMITS.maxPublicKeyBytes}-byte limit`,
        "PUBLIC_KEY_TOO_LARGE",
        "publicKey",
      );
    }
    return copied;
  }

  /**
   * Validates a contact fingerprint.
   *
   * @param fingerprint - Fingerprint to validate.
   *
   * @throws {@link MajikContactError}
   * Thrown when the fingerprint is not a non-empty string.
   */
  protected assertFingerprint(fingerprint: string) {
    try {
      assertBoundedIdentityString(
        fingerprint,
        "Fingerprint",
        SECURITY_LIMITS.maxFingerprintLength,
      );
    } catch (error) {
      this.fail(
        error instanceof Error ? error.message : "Fingerprint is invalid",
        "INVALID_FINGERPRINT",
        "fingerprint",
      );
    }
  }

  /**
   * Updates the metadata timestamp to the current time.
   *
   * @internal
   */
  private updateTimestamp() {
    this.meta.updatedAt = new Date().toISOString();
  }

  /**
   * Partially updates the contact's metadata.
   *
   * Existing metadata is preserved and only the supplied fields are replaced.
   * Custom fields defined by `TMeta` are supported as well.
   *
   * @param updates - Partial metadata changes to merge into the contact.
   *
   * @returns The same contact instance for method chaining.
   *
   * @throws {@link MajikContactError}
   * Thrown when `updates` is not a valid object.
   *
   * @example
   * ```ts
   * contact.updateMeta({
   *   label: "Alice",
   *   notes: "Verified in person",
   * });
   * ```
   */
  updateMeta(updates: Partial<TMeta>): this {
    if (!updates || typeof updates !== "object" || Array.isArray(updates)) {
      throw new MajikContactError(
        "Metadata updates must be provided as a valid object",
      );
    }

    const currentMeta = cloneContactMetadata<TMeta>(
      this.meta,
      "Current contact metadata",
    ) ?? {};
    const safeUpdates = cloneContactMetadata<Partial<TMeta>>(
      updates,
      "Metadata updates",
    ) ?? {};
    this.meta = cloneContactMetadata<TMeta>({
      ...currentMeta,
      ...safeUpdates,
    }) as TMeta;

    this.updateTimestamp();
    return this;
  }

  /**
   * Updates the contact's display label.
   *
   * @param label - New label for the contact.
   *
   * @returns The same contact instance for method chaining.
   *
   * @throws {@link MajikContactError}
   * Thrown when `label` is not a string.
   *
   * @example
   * ```ts
   * contact.updateLabel("Alice (Lead Engineer)");
   * ```
   */
  updateLabel(label: string): this {
    if (
      typeof label !== "string" ||
      label.length > SECURITY_LIMITS.maxMetadataStringLength
    ) {
      throw new MajikContactError(
        typeof label !== "string"
          ? "Label must be a string"
          : "Label exceeds the maximum metadata string length",
      );
    }
    this.meta = cloneContactMetadata<TMeta>({
      ...cloneContactMetadata<TMeta>(this.meta),
      label,
    }) as TMeta;
    this.updateTimestamp();
    return this;
  }

  /**
   * Updates the contact's notes.
   *
   * @param notes - New notes associated with the contact.
   *
   * @returns The same contact instance for method chaining.
   *
   * @throws {@link MajikContactError}
   * Thrown when `notes` is not a string.
   *
   * @example
   * ```ts
   * contact.updateNotes("Met at the conference");
   * ```
   */
  updateNotes(notes: string): this {
    if (
      typeof notes !== "string" ||
      notes.length > SECURITY_LIMITS.maxMetadataStringLength
    ) {
      throw new MajikContactError(
        typeof notes !== "string"
          ? "Notes must be a string"
          : "Notes exceeds the maximum metadata string length",
      );
    }
    this.meta = cloneContactMetadata<TMeta>({
      ...cloneContactMetadata<TMeta>(this.meta),
      notes,
    }) as TMeta;
    this.updateTimestamp();
    return this;
  }

  /**
   * Returns whether the contact is currently blocked.
   *
   * @returns `true` when the contact is blocked; otherwise `false`.
   */
  isBlocked(): boolean {
    return this.meta.blocked || false;
  }

  /**
   * Sets the contact's blocked state.
   *
   * @param blocked - Whether the contact should be blocked.
   *
   * @returns The same contact instance for method chaining.
   *
   * @throws {@link MajikContactError}
   * Thrown when `blocked` is not a boolean.
   *
   * @example
   * ```ts
   * contact.setBlocked(true);
   * ```
   */
  setBlocked(blocked: boolean): this {
    if (typeof blocked !== "boolean")
      throw new MajikContactError("Blocked must be boolean");
    this.meta.blocked = blocked;
    this.updateTimestamp();
    return this;
  }

  /**
   * Blocks the contact.
   *
   * This operation is idempotent: calling `block()` repeatedly leaves the
   * contact in the same blocked state.
   *
   * @returns The same contact instance for method chaining.
   *
   * @example
   * ```ts
   * contact.block();
   * ```
   */
  block(): this {
    if (!this.isBlocked()) this.setBlocked(true);
    return this;
  }

  /**
   * Unblocks the contact.
   *
   * This operation is idempotent: calling `unblock()` repeatedly leaves the
   * contact in the same unblocked state.
   *
   * @returns The same contact instance for method chaining.
   *
   * @example
   * ```ts
   * contact.unblock();
   * ```
   */
  unblock(): this {
    if (this.isBlocked()) this.setBlocked(false);
    return this;
  }

  /**
   * Indicates whether the Majikah registration state has been checked.
   *
   * This differs from {@link isMajikahRegistered}: a contact can be checked
   * and known to be unregistered.
   *
   * @returns `true` when a registration status has been explicitly set,
   * otherwise `false`.
   */
  isMajikahIdentityChecked(): boolean {
    return this.majikah_registered !== undefined;
  }

  /**
   * Returns the known Majikah registration state.
   *
   * An unchecked contact is treated as `false` by this method. Use
   * {@link isMajikahIdentityChecked} when you need to distinguish "unknown"
   * from "not registered".
   *
   * @returns `true` when the contact is marked as registered; otherwise
   * `false`.
   */
  isMajikahRegistered(): boolean {
    return this.majikah_registered || false;
  }

  /**
   * Sets the cached Majikah registration state.
   *
   * @param status - Registration state to store.
   *
   * @returns The same contact instance for method chaining.
   */
  setMajikahStatus(status: boolean): this {
    if (typeof status !== "boolean") {
      throw new MajikContactError("Majikah registration status must be a boolean");
    }
    this.majikah_registered = status;
    return this;
  }

  /**
   * Resolves the most appropriate display name for the contact.
   *
   * The explicit metadata label is preferred. When no label is present, the
   * contact's cryptographic address is used as the fallback.
   *
   * @returns A displayable contact name or address.
   *
   * @example
   * ```ts
   * const name = await contact.getDisplayName();
   * ```
   */
  async getDisplayName(): Promise<string> {
    return this.meta.label || (await this.getAddress());
  }

  /**
   * Returns the Base64-encoded address representation of the contact's public
   * key.
   *
   * @returns A `MajikKeyAddress` derived from the contact's public key bytes.
   *
   * @remarks
   * This method uses the raw public-key bytes exposed by `publicKey`.
   *
   * @example
   * ```ts
   * const address = await contact.getAddress();
   * ```
   */
  async getAddress(): Promise<MajikKeyAddress> {
    const address = this.getPublicKeyBase64(ContactKeyId.X25519);
    if (address === undefined) {
      throw new MajikContactError(
        "Contact does not contain an X25519 public key",
      );
    }
    return address;
  }

  /**
   * Converts the contact into a shareable contact card.
   *
   * The returned card contains the public identity material and display label,
   * but does not include mutable metadata such as notes or timestamps.
   *
   * @returns A normalized {@link MajikContactCardV2} representation.
   *
   * @remarks
   * The V2 card contains the canonical `keys` array and dual-writes the
   * historical flat aliases. When X25519 is absent, the legacy `publicKey`
   * alias is an empty string; use `getAddress()` when an X25519 address is
   * specifically required.
   *
   * @example
   * ```ts
   * const card = await contact.toContactCard();
   * ```
   */
  async toContactCard(): Promise<MajikContactCardV2> {
    const safeMeta =
      (cloneContactMetadata<TMeta>(this.meta) ?? {}) as TMeta;
    return normalizeMajikContactCard({
      schemaVersion: 2,
      id: this.id,
      label: safeMeta.label || "",
      fingerprint: this.fingerprint,
      keys: this.getPublicKeysBase64(),
      publicKey: this.getPublicKeyBase64(ContactKeyId.X25519) ?? "",
      mlKey: this.getPublicKeyBase64(ContactKeyId.ML_KEM_768) ?? "",
      edPublicKeyBase64: this.getPublicKeyBase64(ContactKeyId.ED25519) ?? "",
      mlDsaPublicKeyBase64: this.getPublicKeyBase64(ContactKeyId.ML_DSA_87) ?? "",
    });
  }

  /**
   * Serializes the contact into its persistent JSON-compatible form.
   *
   * The serialized representation includes identity material, metadata,
   * registration state, and supported public keys.
   *
   * @returns A {@link SerializedMajikContactV2} representation.
   *
   * @remarks
   * This method remains asynchronous for API compatibility. It always emits
   * schema version 2 and includes the legacy fixed-field aliases during the
   * migration compatibility window.
   *
   * @example
   * ```ts
   * const serialized = await contact.toJSON();
   * localStorage.setItem("contact", JSON.stringify(serialized));
   * ```
   */
  async toJSON(): Promise<SerializedMajikContactV2<TMeta>> {
    const safeMeta =
      (cloneContactMetadata<TMeta>(this.meta) ?? {}) as TMeta;
    return normalizeSerializedMajikContact({
      schemaVersion: 2,
      id: this.id,
      fingerprint: this.fingerprint,
      keys: this.getPublicKeysBase64(),
      meta: safeMeta as TMeta,
      majikah_registered: this.majikah_registered,
      publicKeyBase64: this.getPublicKeyBase64(ContactKeyId.X25519) ?? "",
      mlKey: this.getPublicKeyBase64(ContactKeyId.ML_KEM_768) ?? "",
      edPublicKeyBase64: this.getPublicKeyBase64(ContactKeyId.ED25519) ?? "",
      mlDsaPublicKeyBase64: this.getPublicKeyBase64(ContactKeyId.ML_DSA_87) ?? "",
    });
  }

  /**
   * Reconstructs a {@link MajikContact} from a V1 or V2 serialized record.
   *
   * Unversioned legacy V1 records are mapped to the canonical key collection.
   * Explicit V2 records are validated and normalized before construction.
   * Both versions produce the same version-neutral runtime class.
   *
   * @typeParam TMeta - Metadata shape contained in the serialized contact.
   *
   * @param serialized - Serialized contact data.
   *
   * @returns A reconstructed {@link MajikContact} instance.
   *
   * @throws {@link MajikContactError}
   * Thrown when the serialized data cannot be decoded or used to construct a
   * valid contact.
   *
   * @example
   * ```ts
   * const contact = MajikContact.fromJSON(serializedContact);
   * ```
   */
  static fromJSON<TMeta extends MajikContactMeta = MajikContactMeta>(
    serialized:
      | SerializedMajikContactV1<TMeta>
      | SerializedMajikContactV2<TMeta>,
  ): MajikContact<TMeta> {
    const hasExplicitSchemaVersion =
      isPlainDataRecord(serialized) &&
      Object.getOwnPropertyDescriptor(serialized, "schemaVersion")?.value !==
        undefined;

    try {
      const normalized = normalizeSerializedMajikContact(serialized);

      return new MajikContact<TMeta>({
        id: normalized.id,
        fingerprint: normalized.fingerprint,
        keys: normalized.keys.map(({ id, publicKey }) => ({
          id,
          publicKey: base64ToUint8Array(publicKey),
        })),
        meta: normalized.meta,
        majikah_registered: normalized.majikah_registered,
      });
    } catch (err) {
      // Explicit versions should fail with their actionable version/validation
      // message instead of being mistaken for a legacy record.
      if (hasExplicitSchemaVersion && err instanceof MajikContactError) {
        throw err;
      }

      throw new MajikContactError("Failed to deserialize MajikContact", err);
    }
  }

  /**
   * Creates a contact from a {@link MajikMessageIdentityJSON} identity payload.
   *
   * This adapter is intended for interoperability with Majik Message-style
   * identity objects and derives the contact metadata from the identity
   * payload.
   *
   * @param identityJSON - Serialized message identity information.
   *
   * @returns A newly constructed {@link MajikContact}.
   *
   * @throws {@link MajikContactError}
   * Thrown when the identity payload cannot be decoded or converted into a
   * valid contact.
   *
   * @remarks
   * This is a deliberate projection, not a lossless conversion of every
   * `MajikMessageIdentityJSON` field:
   * - `id` is used for both the Contact `id` and `fingerprint`.
   * - `public_key` maps to `classic:x25519`; `ml_key` maps to
   *   `pq:ml-kem-768`.
   * - `label`, `timestamp`, and `restricted` map to Contact metadata.
   * - The result is marked Majikah-registered.
   * - `user_id`, `phash`, and any signing-key material are not imported
   *   because they have no corresponding fields in this identity adapter.
   *
   * @example
   * ```ts
   * const contact = await MajikContact.fromIdentityJSON(identity);
   * ```
   */
  static async fromIdentityJSON(
    identityJSON: MajikMessageIdentityJSON,
  ): Promise<MajikContact<MajikContactMeta>> {
    try {
      if (!isPlainDataRecord(identityJSON)) {
        throw new MajikContactError(
          "Majik Message identity must be a plain data object",
        );
      }
      if (
        typeof identityJSON?.public_key !== "string" ||
        identityJSON.public_key.length >
          4 * Math.ceil(SECURITY_LIMITS.maxPublicKeyBytes / 3) ||
        !isCanonicalBase64(identityJSON.public_key)
      ) {
        throw new MajikContactError("Identity X25519 key exceeds the encoded size limit");
      }
      const publicKeyRaw = new Uint8Array(
        base64ToArrayBuffer(identityJSON.public_key),
      );

      const contactData: MajikContactData<MajikContactMeta> = {
        id: identityJSON.id,
        publicKey: { raw: publicKeyRaw },
        fingerprint: identityJSON.id,
        meta: {
          label: identityJSON.label,
          createdAt: identityJSON.timestamp,
          updatedAt: identityJSON.timestamp,
          blocked: identityJSON.restricted,
        },
        majikah_registered: true,
        mlKey: identityJSON.ml_key,
      };

      return new MajikContact(contactData);
    } catch (err) {
      throw new MajikContactError(
        "Failed to create MajikContact from MajikMessageIdentityJSON",
        err,
      );
    }
  }

  /**
   * Checks whether a contact is blocked.
   *
   * This static form is useful when working with a contact reference without
   * needing to invoke the instance method.
   *
   * @param contact - Contact to inspect.
   *
   * @returns `true` when the contact's metadata marks it as blocked.
   *
   * @example
   * ```ts
   * if (MajikContact.isBlocked(contact)) {
   *   // Handle blocked contact
   * }
   * ```
   */
  static isBlocked(contact: MajikContact): boolean {
    return !!contact.meta.blocked;
  }
}

// Freeze static methods
Object.freeze(MajikContact);

// Freeze instance methods
Object.freeze(MajikContact.prototype);
