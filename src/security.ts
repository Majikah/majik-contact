import { MajikContactError } from "./errors.js";
import { SECURITY_LIMITS } from "./security-limits.js";

const FORBIDDEN_METADATA_KEYS = new Set([
  "__proto__",
  "prototype",
  "constructor",
]);

/**
 * Returns true only for ordinary record objects with enumerable data
 * properties. Accessors, symbols, class instances, and exotic prototypes are
 * rejected so validation never invokes attacker-supplied getters.
 */
export function isPlainDataRecord(value: unknown): value is Record<string, unknown> {
  if (value === null || typeof value !== "object") return false;

  try {
    if (Array.isArray(value)) return false;
    const prototype = Object.getPrototypeOf(value);
    if (prototype !== Object.prototype && prototype !== null) return false;

    for (const key of Reflect.ownKeys(value)) {
      if (typeof key !== "string") return false;
      const descriptor = Object.getOwnPropertyDescriptor(value, key);
      if (
        !descriptor ||
        !("value" in descriptor) ||
        !descriptor.enumerable
      ) {
        return false;
      }
    }
    return true;
  } catch {
    return false;
  }
}

/** Ensures an array is dense, ordinary, and has no custom/accessor properties. */
export function isDenseDataArray(value: unknown): value is unknown[] {
  try {
    if (!Array.isArray(value)) return false;
    if (Object.getPrototypeOf(value) !== Array.prototype) return false;
    const keys = Reflect.ownKeys(value);
    if (keys.length !== value.length + 1 || !keys.includes("length")) return false;

    for (let index = 0; index < value.length; index += 1) {
      const descriptor = Object.getOwnPropertyDescriptor(value, String(index));
      if (!descriptor || !("value" in descriptor) || !descriptor.enumerable) {
        return false;
      }
    }
    return true;
  } catch {
    return false;
  }
}

/** Validates and returns a bounded identity string without silently rewriting it. */
export function assertBoundedIdentityString(
  value: unknown,
  field: string,
  maxLength: number,
): asserts value is string {
  if (
    typeof value !== "string" ||
    value.length === 0 ||
    value.length > maxLength ||
    /[\u0000-\u001f\u007f]/.test(value)
  ) {
    throw new MajikContactError(
      `${field} must be a non-empty string of at most ${maxLength} characters without control characters`,
    );
  }
}

interface MetadataBudget {
  nodes: number;
  properties: number;
  stringLength: number;
  active: WeakSet<object>;
}

function cloneMetadataValue(
  value: unknown,
  path: string,
  depth: number,
  budget: MetadataBudget,
  insideArray = false,
): unknown {
  budget.nodes += 1;
  if (budget.nodes > SECURITY_LIMITS.maxMetadataNodes) {
    throw new MajikContactError("Contact metadata exceeds the aggregate value-count limit");
  }
  if (depth > SECURITY_LIMITS.maxMetadataDepth) {
    throw new MajikContactError(
      `Contact metadata exceeds maximum nesting depth at ${path}`,
    );
  }

  if (
    value === null ||
    typeof value === "boolean" ||
    (typeof value === "number" && Number.isFinite(value))
  ) {
    return value;
  }

  if (typeof value === "string") {
    if (value.length > SECURITY_LIMITS.maxMetadataStringLength) {
      throw new MajikContactError(
        `Contact metadata string at ${path} exceeds the per-value size limit`,
      );
    }
    budget.stringLength += value.length;
    if (budget.stringLength > SECURITY_LIMITS.maxMetadataTotalStringLength) {
      throw new MajikContactError(
        "Contact metadata exceeds the aggregate string-size limit",
      );
    }
    return value;
  }

  if (value === undefined && !insideArray) return undefined;

  if (typeof value !== "object" || value === undefined) {
    throw new MajikContactError(
      `Contact metadata at ${path} must contain JSON-compatible values only`,
    );
  }

  if (budget.active.has(value)) {
    throw new MajikContactError(
      `Contact metadata contains a circular reference at ${path}`,
    );
  }
  budget.active.add(value);

  try {
    if (Array.isArray(value)) {
      if (
        !isDenseDataArray(value) ||
        value.length > SECURITY_LIMITS.maxMetadataArrayLength
      ) {
        throw new MajikContactError(
          `Contact metadata array at ${path} is sparse, exotic, or exceeds the item limit`,
        );
      }
      const clone: unknown[] = [];
      for (let index = 0; index < value.length; index += 1) {
        const descriptor = Object.getOwnPropertyDescriptor(value, String(index));
        if (!descriptor || !("value" in descriptor)) {
          throw new MajikContactError(
            `Contact metadata array at ${path} contains an accessor`,
          );
        }
        clone.push(
          cloneMetadataValue(
            descriptor.value,
            `${path}[${index}]`,
            depth + 1,
            budget,
            true,
          ),
        );
      }
      return clone;
    }

    if (!isPlainDataRecord(value)) {
      throw new MajikContactError(
        `Contact metadata object at ${path} must be a plain data object`,
      );
    }

    const keys = Object.keys(value);
    budget.properties += keys.length;
    if (budget.properties > SECURITY_LIMITS.maxMetadataProperties) {
      throw new MajikContactError(
        "Contact metadata exceeds the aggregate property-count limit",
      );
    }

    const clone: Record<string, unknown> = {};
    for (const key of keys) {
      if (FORBIDDEN_METADATA_KEYS.has(key)) {
        throw new MajikContactError(
          `Contact metadata contains a forbidden property name at ${path}.${key}`,
        );
      }
      const descriptor = Object.getOwnPropertyDescriptor(value, key);
      if (!descriptor || !("value" in descriptor)) {
        throw new MajikContactError(
          `Contact metadata property at ${path}.${key} is not a data property`,
        );
      }
      Object.defineProperty(clone, key, {
        value: cloneMetadataValue(
          descriptor.value,
          `${path}.${key}`,
          depth + 1,
          budget,
        ),
        enumerable: true,
        configurable: true,
        writable: true,
      });
    }
    return clone;
  } finally {
    budget.active.delete(value);
  }
}

/**
 * Deep-copies and validates custom contact metadata as bounded JSON data.
 * The input is never mutated and getters are rejected rather than invoked.
 */
export function cloneContactMetadata<TMeta>(
  value: unknown,
  context = "Contact metadata",
): Partial<TMeta> | undefined {
  if (value === undefined) return undefined;
  if (!isPlainDataRecord(value)) {
    throw new MajikContactError(`${context} must be a plain data object`);
  }

  return cloneMetadataValue(
    value,
    "meta",
    0,
    {
      nodes: 0,
      properties: 0,
      stringLength: 0,
      active: new WeakSet<object>(),
    },
  ) as Partial<TMeta>;
}

export function estimateBase64DecodedBytes(value: string): number {
  if (value.length === 0 || value.length % 4 !== 0) return -1;
  const padding = value.endsWith("==") ? 2 : value.endsWith("=") ? 1 : 0;
  return Math.max(0, (value.length / 4) * 3 - padding);
}
