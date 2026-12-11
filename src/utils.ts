/* ================================
 * Utilities
 * ================================ */

import { SYSTEM_GROUP_IDS, SystemGroupId } from "./constants.js";
import { MajikContactGroupError } from "./errors.js";
import { SECURITY_LIMITS } from "./security-limits.js";

const BASE64_CHUNK_SIZE = 0x8000;
const SAFE_IMAGE_MIME_TYPES = new Set([
  "image/jpeg",
  "image/png",
  "image/webp",
  "image/gif",
  "image/avif",
  "image/bmp",
]);
const MAX_PHOTO_BASE64_LENGTH =
  4 * Math.ceil(SECURITY_LIMITS.maxGroupPhotoBytes / 3);

/** Encodes byte input in bounded chunks to avoid argument and string-growth spikes. */
function bytesToBase64(bytes: Uint8Array): string {
  let binary = "";
  for (let offset = 0; offset < bytes.byteLength; offset += BASE64_CHUNK_SIZE) {
    binary += String.fromCharCode(
      ...bytes.subarray(offset, Math.min(offset + BASE64_CHUNK_SIZE, bytes.byteLength)),
    );
  }
  return btoa(binary);
}

export function arrayToBase64(data: Uint8Array): string {
  return bytesToBase64(data);
}

export function base64ToUint8Array(base64: string): Uint8Array {
  return new Uint8Array(base64ToArrayBuffer(base64));
}

export function arrayBufferToBase64(buffer: ArrayBuffer): string {
  return bytesToBase64(new Uint8Array(buffer));
}

export function base64ToArrayBuffer(base64: string): ArrayBuffer {
  const binary = atob(base64);
  const bytes = new Uint8Array(binary.length);

  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }

  return bytes.buffer;
}

export function base64ToUtf8(base64: string): string {
  const buf = base64ToArrayBuffer(base64);
  return new TextDecoder().decode(new Uint8Array(buf));
}

export function utf8ToBase64(str: string): string {
  const bytes = new TextEncoder().encode(str);
  return arrayBufferToBase64(bytes.buffer);
}

export function concatArrayBuffers(
  a: ArrayBuffer,
  b: ArrayBuffer,
): ArrayBuffer {
  const tmp = new Uint8Array(a.byteLength + b.byteLength);
  tmp.set(new Uint8Array(a), 0);
  tmp.set(new Uint8Array(b), a.byteLength);
  return tmp.buffer;
}

export function concatUint8Arrays(a: Uint8Array, b: Uint8Array): Uint8Array {
  const out = new Uint8Array(a.byteLength + b.byteLength);
  out.set(a, 0);
  out.set(b, a.byteLength);
  return out;
}

function assertSafeImageMimeType(value: string): string {
  const mime = value.toLowerCase();
  if (!SAFE_IMAGE_MIME_TYPES.has(mime)) {
    throw new MajikContactGroupError(
      "Photo MIME type must be a supported raster image type",
    );
  }
  return mime;
}

function decodePhotoBase64(value: string): Uint8Array {
  if (
    typeof value !== "string" ||
    value.length === 0 ||
    value.length > MAX_PHOTO_BASE64_LENGTH ||
    !/^[A-Za-z0-9+/_-]*={0,2}$/.test(value)
  ) {
    throw new MajikContactGroupError(
      "Photo Base64 is malformed or exceeds the photo-size limit",
    );
  }

  const normalized = value.replace(/-/g, "+").replace(/_/g, "/");
  const unpadded = normalized.replace(/=+$/, "");
  const padded = unpadded + "=".repeat((4 - (unpadded.length % 4)) % 4);

  let bytes: Uint8Array;
  try {
    bytes = base64ToUint8Array(padded);
  } catch (error) {
    throw new MajikContactGroupError("Photo Base64 is invalid", error);
  }

  if (
    bytes.byteLength === 0 ||
    bytes.byteLength > SECURITY_LIMITS.maxGroupPhotoBytes ||
    bytesToBase64(bytes) !== padded
  ) {
    throw new MajikContactGroupError(
      "Photo is empty, non-canonical, or exceeds the photo-size limit",
    );
  }
  return bytes;
}

/**
 * Validates a serialized raster-image data URL and enforces the photo byte cap.
 * SVG is deliberately excluded because it is an active document format.
 */
export function validatePhotoDataUrl(value: unknown): asserts value is string {
  if (typeof value !== "string" || value.length > MAX_PHOTO_BASE64_LENGTH + 64) {
    throw new MajikContactGroupError("Photo data URL is invalid or too large");
  }
  const match = /^data:(image\/[a-z0-9.+-]+);base64,([A-Za-z0-9+/_=-]+)$/i.exec(value);
  if (!match) {
    throw new MajikContactGroupError(
      "Invalid photo data URL. Expected a supported raster image with Base64 data",
    );
  }
  assertSafeImageMimeType(match[1]);
  decodePhotoBase64(match[2]);
}

/**
 * Normalizes local photo bytes to a bounded raster-image data URL.
 *
 * Remote URLs are intentionally not fetched here. Fetching untrusted URLs in a
 * library can expose server-side consumers to SSRF, redirect abuse, and DNS
 * rebinding. Applications should fetch through their own egress policy and
 * pass the resulting Blob or bytes.
 */
export async function normalizePhotoToBase64(input: unknown): Promise<string> {
  if (input === null || input === undefined) {
    throw new MajikContactGroupError(
      "Photo input must not be null or undefined",
    );
  }

  if (typeof input === "string" && /^https?:\/\//i.test(input)) {
    throw new MajikContactGroupError(
      "Remote photo URLs are not fetched automatically; retrieve the image using an application-controlled network policy and pass its bytes",
    );
  }

  if (typeof input === "string" && input.startsWith("data:")) {
    validatePhotoDataUrl(input);
    const separator = input.indexOf(",");
    const header = input.slice(5, input.indexOf(";"));
    const bytes = decodePhotoBase64(input.slice(separator + 1));
    return `data:${assertSafeImageMimeType(header)};base64,${bytesToBase64(bytes)}`;
  }

  if (typeof input === "string") {
    const bytes = decodePhotoBase64(input);
    return `data:image/jpeg;base64,${bytesToBase64(bytes)}`;
  }

  if (typeof Blob !== "undefined" && input instanceof Blob) {
    if (
      input.size === 0 ||
      input.size > SECURITY_LIMITS.maxGroupPhotoBytes
    ) {
      throw new MajikContactGroupError(
        "Photo Blob is empty or exceeds the 5 MiB size limit",
      );
    }
    const mime = input.type
      ? assertSafeImageMimeType(input.type)
      : "image/jpeg";
    const buffer = await input.arrayBuffer();
    if (
      !(buffer instanceof ArrayBuffer) ||
      buffer.byteLength === 0 ||
      buffer.byteLength > SECURITY_LIMITS.maxGroupPhotoBytes
    ) {
      throw new MajikContactGroupError(
        "Photo Blob returned empty or oversized bytes",
      );
    }
    const bytes = new Uint8Array(buffer);
    return `data:${mime};base64,${bytesToBase64(bytes)}`;
  }

  if (input instanceof ArrayBuffer) {
    return arrayBufferToBase64DataUrl(new Uint8Array(input));
  }

  if (ArrayBuffer.isView(input)) {
    // Respect byteOffset and byteLength; never accidentally serialize unrelated
    // data from the backing buffer outside the supplied view.
    return arrayBufferToBase64DataUrl(
      new Uint8Array(input.buffer, input.byteOffset, input.byteLength),
    );
  }

  throw new MajikContactGroupError(
    `Unsupported photo input type: ${typeof input}. Expected Base64, an image data URL, Blob, ArrayBuffer, or typed-array view.`,
  );
}

function arrayBufferToBase64DataUrl(bytes: Uint8Array): string {
  if (
    bytes.byteLength === 0 ||
    bytes.byteLength > SECURITY_LIMITS.maxGroupPhotoBytes
  ) {
    throw new MajikContactGroupError(
      "Photo bytes are empty or exceed the 5 MiB size limit",
    );
  }
  const copy = Uint8Array.from(bytes);
  return `data:image/jpeg;base64,${bytesToBase64(copy)}`;
}

export function isSystemGroupId(id: string): id is SystemGroupId {
  return Object.values(SYSTEM_GROUP_IDS).includes(id as SystemGroupId);
}
