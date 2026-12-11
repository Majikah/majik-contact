/**
 * Resource limits enforced at the Contact package's untrusted-data boundaries.
 *
 * These defaults bound CPU and memory amplification without prescribing
 * algorithm-specific public-key sizes.
 */
export const SECURITY_LIMITS = Object.freeze({
  maxContactIdLength: 256,
  maxFingerprintLength: 512,
  maxPublicKeysPerContact: 64,
  maxPublicKeyBytes: 1_048_576,
  maxTotalPublicKeyBytes: 4_194_304,
  maxMetadataDepth: 8,
  maxMetadataProperties: 1_024,
  maxMetadataNodes: 4_096,
  maxMetadataArrayLength: 256,
  maxMetadataStringLength: 16_384,
  maxMetadataTotalStringLength: 262_144,
  maxGroupIdLength: 256,
  maxGroupMembers: 10_000,
  maxGroupsPerSetOperation: 64,
  maxGroupDescriptionLength: 4_096,
  maxGroupColorLength: 64,
  maxGroupPhotoBytes: 5 * 1_024 * 1_024,
} as const);
