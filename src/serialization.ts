import { MajikContactError } from "./errors.js";
import {
  MajikContactCardV1,
  MajikContactCardV2,
  MajikContactMeta,
  SerializedContactPublicKeyEntry,
  SerializedMajikContactV1,
  SerializedMajikContactV2,
} from "./types.js";
import { arrayToBase64, base64ToArrayBuffer } from "./utils.js";
import { SECURITY_LIMITS } from "./security-limits.js";
import {
  assertBoundedIdentityString,
  cloneContactMetadata,
  estimateBase64DecodedBytes,
  isDenseDataArray,
  isPlainDataRecord,
} from "./security.js";

const CONTACT_KEY_ID_PATTERN =
  /^[a-z][a-z0-9-]{0,31}:[a-z0-9][a-z0-9._-]{0,95}$/;

const LEGACY_KEY_ALIASES = [
  ["classic:x25519", "publicKeyBase64"],
  ["pq:ml-kem-768", "mlKey"],
  ["classic:ed25519", "edPublicKeyBase64"],
  ["pq:ml-dsa-87", "mlDsaPublicKeyBase64"],
] as const;

const LEGACY_CARD_ALIASES = [
  ["classic:x25519", "publicKey"],
  ["pq:ml-kem-768", "mlKey"],
  ["classic:ed25519", "edPublicKeyBase64"],
  ["pq:ml-dsa-87", "mlDsaPublicKeyBase64"],
] as const;

function isRecord(value: unknown): value is Record<string, unknown> {
  return isPlainDataRecord(value);
}

function isContactKeyId(value: unknown): value is string {
  return (
    typeof value === "string" &&
    value.length <= 128 &&
    CONTACT_KEY_ID_PATTERN.test(value)
  );
}

function isCanonicalBase64(value: unknown): value is string {
  if (
    typeof value !== "string" ||
    value.length === 0 ||
    value.length > 4 * Math.ceil(SECURITY_LIMITS.maxPublicKeyBytes / 3) ||
    estimateBase64DecodedBytes(value) > SECURITY_LIMITS.maxPublicKeyBytes
  ) {
    return false;
  }

  try {
    const bytes = new Uint8Array(base64ToArrayBuffer(value));
    return (
      bytes.byteLength > 0 &&
      bytes.byteLength <= SECURITY_LIMITS.maxPublicKeyBytes &&
      arrayToBase64(bytes) === value
    );
  } catch {
    return false;
  }
}

function compareEntries(
  left: SerializedContactPublicKeyEntry,
  right: SerializedContactPublicKeyEntry,
): number {
  return left.id < right.id ? -1 : left.id > right.id ? 1 : 0;
}

function normalizeEntries(
  value: unknown,
  context: string,
): SerializedContactPublicKeyEntry[] {
  if (!isDenseDataArray(value)) {
    throw new MajikContactError(`${context} keys must be a dense array of plain entries`);
  }
  if (value.length > SECURITY_LIMITS.maxPublicKeysPerContact) {
    throw new MajikContactError(
      `${context} exceeds the maximum of ${SECURITY_LIMITS.maxPublicKeysPerContact} public keys`,
    );
  }

  const seen = new Set<string>();
  const entries: SerializedContactPublicKeyEntry[] = [];
  let totalBytes = 0;

  for (let index = 0; index < value.length; index += 1) {
    const entry = value[index];
    if (!isRecord(entry)) {
      throw new MajikContactError(
        `${context} key entry at index ${index} must be an object`,
      );
    }

    if (!isContactKeyId(entry.id)) {
      throw new MajikContactError(
        `${context} key entry at index ${index} has an invalid namespaced identifier`,
      );
    }

    if (seen.has(entry.id)) {
      throw new MajikContactError(
        `${context} contains duplicate public-key identifier: ${entry.id}`,
      );
    }

    if (!isCanonicalBase64(entry.publicKey)) {
      throw new MajikContactError(
        `${context} public key for ${entry.id} must be non-empty canonical Base64 within the per-key size limit`,
      );
    }
    totalBytes += estimateBase64DecodedBytes(entry.publicKey);
    if (totalBytes > SECURITY_LIMITS.maxTotalPublicKeyBytes) {
      throw new MajikContactError(
        `${context} exceeds the aggregate public-key byte limit`,
      );
    }

    seen.add(entry.id);
    entries.push({ id: entry.id, publicKey: entry.publicKey });
  }

  return entries.sort(compareEntries);
}

function assertIdentityFields(
  value: Record<string, unknown>,
  context: string,
): void {
  assertBoundedIdentityString(
    value.id,
    `${context} ID`,
    SECURITY_LIMITS.maxContactIdLength,
  );
  assertBoundedIdentityString(
    value.fingerprint,
    `${context} fingerprint`,
    SECURITY_LIMITS.maxFingerprintLength,
  );
}

function normalizeMetadata(
  value: unknown,
  context: string,
): Record<string, unknown> | undefined {
  return cloneContactMetadata<Record<string, unknown>>(
    value,
    `${context} metadata`,
  );
}

function assertRegistration(value: Record<string, unknown>, context: string): void {
  if (
    value.majikah_registered !== undefined &&
    typeof value.majikah_registered !== "boolean"
  ) {
    throw new MajikContactError(
      `${context} majikah_registered must be a boolean when provided`,
    );
  }
}

function getAliasValue(
  value: Record<string, unknown>,
  field: string,
  context: string,
): string {
  const alias = value[field];
  if (
    typeof alias !== "string" ||
    alias.length > 4 * Math.ceil(SECURITY_LIMITS.maxPublicKeyBytes / 3)
  ) {
    throw new MajikContactError(
      `${context} compatibility alias ${field} must be a bounded string`,
    );
  }
  return alias;
}

function assertAliasesMatchKeys(
  entries: readonly SerializedContactPublicKeyEntry[],
  value: Record<string, unknown>,
  aliases: readonly (readonly [string, string])[],
  context: string,
): void {
  const byId = new Map(entries.map(({ id, publicKey }) => [id, publicKey]));

  for (const [id, field] of aliases) {
    const alias = getAliasValue(value, field, context);
    const canonical = byId.get(id) ?? "";
    if (alias !== canonical) {
      throw new MajikContactError(
        `${context} compatibility alias ${field} conflicts with canonical key ${id}`,
      );
    }
  }
}

function buildLegacyEntries(
  value: Record<string, unknown>,
  aliases: readonly (readonly [string, string])[],
  context: string,
): SerializedContactPublicKeyEntry[] {
  const entries: SerializedContactPublicKeyEntry[] = [];

  for (const [id, field] of aliases) {
    const raw = value[field];

    const required = field === "publicKeyBase64" || field === "publicKey" || field === "mlKey";
    if ((raw === undefined || raw === "") && !required) {
      continue;
    }
    if (typeof raw !== "string" || raw.length === 0) {
      throw new MajikContactError(
        `${context} legacy key field ${field} must be a non-empty Base64 string`,
      );
    }
    if (!isCanonicalBase64(raw)) {
      throw new MajikContactError(
        `${context} legacy key field ${field} must be canonical Base64 before V2 migration`,
      );
    }
    entries.push({ id, publicKey: raw });
  }

  return entries.sort(compareEntries);
}

/**
 * Converts an unversioned V1 contact JSON record into the canonical V2 shape.
 *
 * Key strings, identity fields, metadata, and registration state are copied
 * without decoding or re-encoding the key material. V1 fields that represent
 * public keys must already contain canonical Base64.
 *
 * @throws {@link MajikContactError} When the V1 record is malformed.
 */
export function migrateMajikContactV1ToV2<
  TMeta extends MajikContactMeta = MajikContactMeta,
>(
  serialized: SerializedMajikContactV1<TMeta>,
): SerializedMajikContactV2<TMeta> {
  if (!isRecord(serialized)) {
    throw new MajikContactError("V1 serialized contact must be an object");
  }
  if ((serialized as unknown as Record<string, unknown>).schemaVersion !== undefined) {
    throw new MajikContactError(
      "V1 migration requires an unversioned contact record",
    );
  }

  const legacy = serialized as unknown as Record<string, unknown>;
  assertIdentityFields(legacy, "V1 contact");
  const meta = normalizeMetadata(legacy.meta, "V1 contact");
  assertRegistration(legacy, "V1 contact");

  const keys = buildLegacyEntries(
    legacy,
    LEGACY_KEY_ALIASES,
    "V1 contact",
  );
  const byId = new Map(keys.map(({ id, publicKey }) => [id, publicKey]));

  return {
    schemaVersion: 2,
    id: legacy.id as string,
    fingerprint: legacy.fingerprint as string,
    keys,
    ...(meta !== undefined ? { meta: meta as TMeta } : {}),
    ...(legacy.majikah_registered !== undefined
      ? { majikah_registered: legacy.majikah_registered as boolean }
      : {}),
    publicKeyBase64: byId.get("classic:x25519") ?? "",
    mlKey: byId.get("pq:ml-kem-768") ?? "",
    edPublicKeyBase64: byId.get("classic:ed25519") ?? "",
    mlDsaPublicKeyBase64: byId.get("pq:ml-dsa-87") ?? "",
  };
}

/**
 * Validates and normalizes either a V1 or V2 contact record into V2.
 *
 * This operation is idempotent for valid V2 input: repeated normalization
 * yields the same schema, aliases, key values, and deterministic key order.
 *
 * @throws {@link MajikContactError} When the schema version or record is invalid.
 */
export function normalizeSerializedMajikContact<
  TMeta extends MajikContactMeta = MajikContactMeta,
>(
  serialized:
    | SerializedMajikContactV1<TMeta>
    | SerializedMajikContactV2<TMeta>,
): SerializedMajikContactV2<TMeta> {
  if (!isRecord(serialized)) {
    throw new MajikContactError("Serialized contact must be a plain data object");
  }

  if ((serialized as unknown as Record<string, unknown>).schemaVersion === undefined) {
    return migrateMajikContactV1ToV2(
      serialized as unknown as SerializedMajikContactV1<TMeta>,
    );
  }

  if ((serialized as unknown as Record<string, unknown>).schemaVersion !== 2) {
    throw new MajikContactError(
      `Unsupported MajikContact schemaVersion: ${String((serialized as unknown as Record<string, unknown>).schemaVersion)}`,
    );
  }

  const v2 = serialized as SerializedMajikContactV2<TMeta>;
  const v2Record = v2 as unknown as Record<string, unknown>;
  assertIdentityFields(v2Record, "V2 contact");
  const meta = normalizeMetadata(v2Record.meta, "V2 contact");
  assertRegistration(v2Record, "V2 contact");

  const keys = normalizeEntries(v2Record.keys, "V2 contact");
  assertAliasesMatchKeys(keys, v2Record, LEGACY_KEY_ALIASES, "V2 contact");

  return {
    schemaVersion: 2,
    id: v2.id,
    fingerprint: v2.fingerprint,
    keys,
    ...(meta !== undefined ? { meta: meta as TMeta } : {}),
    ...(v2.majikah_registered !== undefined
      ? { majikah_registered: v2.majikah_registered }
      : {}),
    publicKeyBase64: getAliasValue(v2Record, "publicKeyBase64", "V2 contact"),
    mlKey: getAliasValue(v2Record, "mlKey", "V2 contact"),
    edPublicKeyBase64: getAliasValue(v2Record, "edPublicKeyBase64", "V2 contact"),
    mlDsaPublicKeyBase64: getAliasValue(v2Record, "mlDsaPublicKeyBase64", "V2 contact"),
  };
}

/**
 * Converts an unversioned V1 contact card into its canonical V2 shape.
 *
 * The identity fields, label, and encoded key strings are preserved exactly.
 *
 * @throws {@link MajikContactError} When the V1 card is malformed.
 */
export function migrateMajikContactCardV1ToV2(
  card: MajikContactCardV1,
): MajikContactCardV2 {
  if (!isRecord(card)) {
    throw new MajikContactError("V1 contact card must be an object");
  }
  if ((card as unknown as Record<string, unknown>).schemaVersion !== undefined) {
    throw new MajikContactError(
      "V1 card migration requires an unversioned contact card",
    );
  }
  assertBoundedIdentityString(
    card.id,
    "V1 contact card ID",
    SECURITY_LIMITS.maxContactIdLength,
  );
  assertBoundedIdentityString(
    card.fingerprint,
    "V1 contact card fingerprint",
    SECURITY_LIMITS.maxFingerprintLength,
  );
  if (
    typeof card.label !== "string" ||
    card.label.length > SECURITY_LIMITS.maxMetadataStringLength
  ) {
    throw new MajikContactError("V1 contact card label must be a bounded string");
  }

  const legacy = card as unknown as Record<string, unknown>;
  const keys = buildLegacyEntries(legacy, LEGACY_CARD_ALIASES, "V1 contact card");
  const byId = new Map(keys.map(({ id, publicKey }) => [id, publicKey]));

  return {
    schemaVersion: 2,
    id: card.id,
    fingerprint: card.fingerprint,
    label: card.label,
    keys,
    publicKey: byId.get("classic:x25519") ?? "",
    mlKey: byId.get("pq:ml-kem-768") ?? "",
    edPublicKeyBase64: byId.get("classic:ed25519") ?? "",
    mlDsaPublicKeyBase64: byId.get("pq:ml-dsa-87") ?? "",
  };
}

/**
 * Validates and normalizes either a V1 or V2 card into V2.
 *
 * Unknown key identifiers are retained, duplicate identifiers are rejected,
 * and all legacy aliases must agree with the canonical key collection.
 */
export function normalizeMajikContactCard(
  card: MajikContactCardV1 | MajikContactCardV2,
): MajikContactCardV2 {
  if (!isRecord(card)) {
    throw new MajikContactError("Contact card must be an object");
  }

  if ((card as unknown as Record<string, unknown>).schemaVersion === undefined) {
    return migrateMajikContactCardV1ToV2(
      card as unknown as MajikContactCardV1,
    );
  }

  if ((card as unknown as Record<string, unknown>).schemaVersion !== 2) {
    throw new MajikContactError(
      `Unsupported MajikContactCard schemaVersion: ${String((card as unknown as Record<string, unknown>).schemaVersion)}`,
    );
  }
  assertBoundedIdentityString(
    card.id,
    "V2 contact card ID",
    SECURITY_LIMITS.maxContactIdLength,
  );
  assertBoundedIdentityString(
    card.fingerprint,
    "V2 contact card fingerprint",
    SECURITY_LIMITS.maxFingerprintLength,
  );
  if (
    typeof card.label !== "string" ||
    card.label.length > SECURITY_LIMITS.maxMetadataStringLength
  ) {
    throw new MajikContactError("V2 contact card label must be a bounded string");
  }

  const v2 = card as MajikContactCardV2;
  const v2Record = v2 as unknown as Record<string, unknown>;
  const keys = normalizeEntries(v2Record.keys, "V2 contact card");
  assertAliasesMatchKeys(keys, v2Record, LEGACY_CARD_ALIASES, "V2 contact card");

  return {
    schemaVersion: 2,
    id: v2.id,
    fingerprint: v2.fingerprint,
    label: v2.label,
    keys,
    publicKey: getAliasValue(v2Record, "publicKey", "V2 contact card"),
    mlKey: getAliasValue(v2Record, "mlKey", "V2 contact card"),
    edPublicKeyBase64: getAliasValue(v2Record, "edPublicKeyBase64", "V2 contact card"),
    mlDsaPublicKeyBase64: getAliasValue(v2Record, "mlDsaPublicKeyBase64", "V2 contact card"),
  };
}
